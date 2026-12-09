"""One run's unchanged disposable trust, held in private Linux memory storage."""

from datetime import datetime
import os
import time
from pathlib import Path
import re
import shutil

from tls.contracts import ContractError, decode
from tls.resources import OWNER_LABEL, Resource, cleanup_owned, command


class Identity:
    def __init__(self, image, run_id, fixture, docker_host):
        if not re.fullmatch(r"[0-9a-f]{32}", run_id) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", image
        ):
            raise ContractError("invalid identity setup provenance")
        if not docker_host.startswith("unix://"):
            raise ContractError("identity setup requires local Docker")
        self.image = image
        self.run_id = run_id
        self.fixture = Path(fixture)
        self.host = docker_host
        self.user = str(os.getuid()) + ":" + str(os.getgid())
        self.root = Path("/dev/shm") / ("qntls-" + run_id)
        self.server = self.root / "identity"
        self.clients = {}
        self.metadata = None
        self.created = False
        self.container_name = "qntls-identity-" + run_id
        self.cleanup = None

    def start(self):
        filesystem = command(
            ["findmnt", "--noheadings", "--output", "FSTYPE", "--target", "/dev/shm"]
        )[0].strip()
        if filesystem != b"tmpfs":
            raise ContractError("ephemeral identity storage must be memory-backed")
        self.root.mkdir(mode=0o700)
        self.created = True
        arguments = [
            "docker",
            "--host",
            self.host,
            "run",
            "--rm",
            "--pull",
            "never",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--user",
            self.user,
            "--pids-limit",
            "32",
            "--memory",
            "128m",
            "--cpus",
            "1",
            "--label",
            OWNER_LABEL + "=" + self.run_id,
            "--name",
            self.container_name,
            "--mount",
            "type=bind,source=" + str(self.root) + ",target=/private",
            self.image,
            "tls-certificates",
            "/private/identity",
        ]
        before = time.time()
        self.metadata = decode(command(arguments, timeout=5)[0])
        generated = datetime.fromisoformat(self.metadata["generated_at"]).timestamp()
        if not before - 1 <= generated <= time.time() + 1:
            raise ContractError("identity_clock_mismatch")
        self.verify_public_identity()
        shutil.copyfile(self.fixture, self.server / "payload.txt")
        (self.server / "payload.txt").chmod(0o600)
        for trust, certificate in (("run_ca", "ca.pem"), ("wrong_ca", "wrong-ca.pem")):
            directory = self.root / trust
            directory.mkdir(mode=0o700)
            for source, target in (
                (self.server / certificate, "ca.pem"),
                (self.fixture, "payload.txt"),
            ):
                shutil.copyfile(source, directory / target)
                (directory / target).chmod(0o600)
            self.clients[trust] = directory
        return self

    def verify_public_identity(self):
        public = self.root / "public"
        public.mkdir(mode=0o700)
        for name in ("ca.pem", "wrong-ca.pem", "leaf.pem"):
            shutil.copyfile(self.server / name, public / name)
            (public / name).chmod(0o600)
        checks = {}
        for label, authority, name in (
            ("valid", "ca.pem", "server.pilot.invalid"),
            ("wrong_ca", "wrong-ca.pem", "server.pilot.invalid"),
            ("wrong_name", "ca.pem", "wrong.pilot.invalid"),
        ):
            arguments = [
                "docker",
                "--host",
                self.host,
                "run",
                "--rm",
                "--pull",
                "never",
                "--network",
                "none",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--user",
                self.user,
                "--pids-limit",
                "32",
                "--memory",
                "128m",
                "--cpus",
                "1",
                "--label",
                OWNER_LABEL + "=" + self.run_id,
                "--name",
                self.container_name + "-" + label,
                "--mount",
                "type=bind,source=" + str(public) + ",target=/identity,readonly",
                self.image,
                "/opt/pilot/openssl/bin/openssl",
                "verify",
                "-no-CApath",
                "-no-CAstore",
                "-CAfile",
                "/identity/" + authority,
                "-verify_hostname",
                name,
                "-purpose",
                "sslserver",
                "/identity/leaf.pem",
            ]
            output, diagnosis, status = command(arguments, timeout=5, check=False)
            expected_error = {"wrong_ca": 20, "wrong_name": 62}.get(label)
            if label == "valid":
                valid = status == 0
            else:
                valid = (
                    status == 2
                    and re.search(
                        rb"error "
                        + str(expected_error).encode()
                        + rb" at 0 depth lookup",
                        diagnosis,
                    )
                    is not None
                )
            if not valid:
                raise ContractError("independent_certificate_verification_failed")
            checks[label] = {
                "exit": status,
                "stdout": output.decode(),
                "stderr": diagnosis.decode(),
            }
        self.metadata["independent_verification"] = checks

    def public_certificates(self):
        return {
            name: (self.server / name).read_bytes()
            for name in ("ca.pem", "wrong-ca.pem", "leaf.pem")
        }

    def close(self):
        if not self.created:
            return
        try:
            identifiers = (
                command(
                    [
                        "docker",
                        "--host",
                        self.host,
                        "container",
                        "ls",
                        "--all",
                        "--no-trunc",
                        "--filter",
                        "label=" + OWNER_LABEL + "=" + self.run_id,
                        "--filter",
                        "name=" + self.container_name,
                        "--format",
                        "{{.ID}}",
                    ]
                )[0]
                .decode()
                .splitlines()
            )
            resources = [
                Resource("container", identifier, self.run_id)
                for identifier in identifiers
            ]
            self.cleanup = cleanup_owned(self.run_id, resources, docker_host=self.host)
            if not self.cleanup["complete"]:
                raise ContractError("identity generator cleanup failed")
        finally:
            shutil.rmtree(self.root)
            self.created = False

    def __enter__(self):
        try:
            return self.start()
        except BaseException:
            self.close()
            raise

    def __exit__(self, *_):
        self.close()
