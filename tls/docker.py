"""Private endpoint lifetimes; all Docker operands are owned IDs or fixed controls."""

import ipaddress
import os
import re
import sys
import time

from tls.contracts import ContractError, decode
from tls.resources import OWNER_LABEL, Resource, cleanup_owned, command


class Endpoints:
    def __init__(self, image, run_id, network, *, identity=None, trust="run_ca"):
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
            raise ContractError("runtime requires a local immutable image ID")
        if not re.fullmatch(r"[0-9a-f]{32}", run_id):
            raise ContractError("invalid resource owner")
        if set(network["capabilities"]) - {"NET_ADMIN", "NET_RAW"}:
            raise ContractError("unsupported endpoint capability")
        if ("NET_RAW" in network["capabilities"]) != network["capture"]:
            raise ContractError("raw capture capability must match capture use")
        self.image = image
        self.run_id = run_id
        self.network = network
        self.identity = identity
        self.trust = trust
        self.native_user = identity.user if identity else None
        self.resources = []
        self.containers = {}
        self.addresses = {}
        self.network_id = None
        self.deadline = None
        self.cleanup = None
        self.host = None
        self.creation_started = False
        self.cleanup_deadline = None
        self.creation_pending = False

    def call(self, arguments, *, data=None, input_file=None):
        remaining = self.deadline - time.monotonic()
        target = ["--host", self.host] if self.host else []
        return command(
            ["docker", *target, *arguments], remaining, data=data, input_file=input_file
        )[0]

    def preflight(self):
        if sys.platform != "linux":
            raise ContractError("the controller requires Linux")
        if os.environ.get("DOCKER_CONTEXT"):
            raise ContractError(
                "select the local Docker context before starting; do not override it through the environment"
            )
        host = os.environ.get("DOCKER_HOST")
        if host is None:
            contexts = decode(self.call(["context", "inspect"]))
            host = contexts[0]["Endpoints"]["docker"]["Host"]
        if not host.startswith("unix://"):
            raise ContractError("remote Docker endpoints are outside the pilot")
        self.host = host
        metadata = decode(
            self.call(
                ["image", "inspect", "--format", "{{json .Config.Volumes}}", self.image]
            )
        )
        if metadata:
            raise ContractError("runtime images cannot create anonymous volumes")

    def start(self):
        self.deadline = time.monotonic() + 5
        self.preflight()
        name = "qntls-" + self.run_id
        self.creation_started = True
        self.creation_pending = True
        identifier = (
            self.call(
                [
                    "network",
                    "create",
                    "--internal",
                    "--driver",
                    "bridge",
                    "--label",
                    OWNER_LABEL + "=" + self.run_id,
                    name,
                ]
            )
            .decode()
            .strip()
        )
        resource = Resource("network", identifier, self.run_id)
        self.resources.append(resource)
        self.creation_pending = False
        self.network_id = identifier
        internal = decode(
            self.call(
                ["network", "inspect", "--format", "{{json .Internal}}", identifier]
            )
        )
        if internal is not True:
            raise ContractError("owned network is not internal")
        for role in ("server", "client"):
            arguments = [
                "container",
                "create",
                "--pull",
                "never",
                "--init",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--pids-limit",
                "64",
                "--memory",
                "256m",
                "--cpus",
                "1",
                "--network",
                identifier,
                "--label",
                OWNER_LABEL + "=" + self.run_id,
                "--tmpfs",
                "/run:rw,nosuid,nodev,noexec,size=16m",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,noexec,size=16m",
            ]
            if "NET_ADMIN" in self.network["capabilities"]:
                arguments += ["--cap-add", "NET_ADMIN"]
            if role == "server" and self.network["capture"]:
                arguments += ["--cap-add", "NET_RAW"]
            if self.identity:
                directory = (
                    self.identity.server
                    if role == "server"
                    else self.identity.clients[self.trust]
                )
                arguments += [
                    "--mount",
                    "type=bind,source="
                    + str(directory)
                    + ",target=/run/pilot,readonly",
                ]
            arguments += [self.image, "sleep", "45"]
            self.creation_pending = True
            container_id = self.call(arguments).decode().strip()
            self.resources.append(Resource("container", container_id, self.run_id))
            self.creation_pending = False
            self.containers[role] = container_id
            self.call(["container", "start", container_id])
            attached = decode(
                self.call(
                    [
                        "container",
                        "inspect",
                        "--format",
                        "{{json .NetworkSettings.Networks}}",
                        container_id,
                    ]
                )
            )
            if len(attached) != 1 or attached[name]["NetworkID"] != identifier:
                raise ContractError("endpoint escaped its owned network")
            address = ipaddress.IPv4Address(attached[name]["IPAddress"])
            if not address.is_private or address.is_loopback or address.is_unspecified:
                raise ContractError("endpoint lacks a private network address")
            self.addresses[role] = str(address)
        return self

    def begin_cleanup(self):
        if self.cleanup_deadline is None:
            self.cleanup_deadline = time.monotonic() + 5
        self.deadline = self.cleanup_deadline

    def close(self):
        if self.cleanup is not None:
            return self.cleanup
        if not self.creation_started:
            self.cleanup = {"complete": True, "resources": []}
            return self.cleanup
        self.begin_cleanup()
        discovery_complete = not self.creation_pending
        # A timed-out create may have succeeded without returning its ID. Discover
        # that exact owner's objects once; never repeat the uncertain creation.
        known = {(resource.kind, resource.id) for resource in self.resources}
        for kind in ("container", "network"):
            arguments = [
                kind,
                "ls",
                "--no-trunc",
                "--filter",
                "label=" + OWNER_LABEL + "=" + self.run_id,
                "--format",
                "{{.ID}}",
            ]
            if kind == "container":
                arguments.append("--all")
            try:
                for identifier in self.call(arguments).decode().splitlines():
                    resource = Resource(kind, identifier, self.run_id)
                    if (kind, identifier) not in known:
                        self.resources.append(resource)
                        known.add((kind, identifier))
            except (RuntimeError, OSError, ValueError):
                discovery_complete = False
        ordered = sorted(
            self.resources, key=lambda resource: resource.kind != "network"
        )
        self.cleanup = cleanup_owned(
            self.run_id,
            ordered,
            max(0, self.deadline - time.monotonic()),
            docker_host=self.host,
        )
        self.cleanup["complete"] = self.cleanup["complete"] and discovery_complete
        return self.cleanup

    def __enter__(self):
        try:
            return self.start()
        except BaseException:
            self.close()
            raise

    def __exit__(self, *_):
        self.close()
