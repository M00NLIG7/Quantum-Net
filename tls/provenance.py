"""Bind runtime observations to a clean source version and the locked local image."""

import re
import signal
import time

from tls.contracts import ContractError, ROOT, decode, read_json, sha256_file
from tls.resources import (
    OWNER_LABEL,
    Resource,
    cleanup_owned,
    command,
    discover_owned_containers,
)

QUERY = """import hashlib,json,pathlib,subprocess
root=pathlib.Path('/opt/pilot')
value=json.loads((root/'build.json').read_text())
value['actual_binaries']={name:hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest() for name in ('tls-go','tls-openssl','tls-certificates','tc')}
value['actual_libraries']={name:hashlib.sha256(pathlib.Path(name).read_bytes()).hexdigest() for name in value['library_sha256']}
value['actual_descriptions']={name:json.loads(subprocess.check_output([str(root/'bin'/('tls-'+name)),'describe'],timeout=2)) for name in ('go','openssl')}
print(json.dumps(value))
"""


def inspect(image, run_id, docker_host, *, cleanup=None):
    if cleanup is None:
        cleanup = {"state": "not_created", "complete": True, "resources": []}
    deadline = time.monotonic() + 5

    def invoke(arguments):
        return command(arguments, deadline - time.monotonic())[0]

    source = invoke(["git", "-C", str(ROOT), "rev-parse", "HEAD"]).decode().strip()
    if (
        not re.fullmatch(r"[0-9a-f]{40}", source)
        or invoke(
            ["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=all"]
        ).strip()
    ):
        raise ContractError("source_tree_not_clean")
    prefix = ["docker", "--host", docker_host]
    template = '[{{json .Id}},{{json .Architecture}},{{json .Os}},{{json (index .Config.Labels "quantum-net.tls.source")}},{{json (index .Config.Labels "quantum-net.tls.lock")}},{{json (index .Config "Volumes")}}]'
    identity, architecture, system, label_source, label_lock, volumes = decode(
        invoke([*prefix, "image", "inspect", "--format", template, image])
    )
    lock_path = ROOT / "tls/dependencies.lock.json"
    lock = read_json(lock_path)
    if (
        label_source != source
        or label_lock != sha256_file(lock_path)
        or system != "linux"
        or volumes
        or architecture not in ("arm64", "amd64")
    ):
        raise ContractError("image does not match committed source and dependency lock")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", identity):
        raise ContractError("image identity is not immutable")
    name = "qntls-provenance-" + run_id
    resources = []
    creation_pending = True
    cleanup.update(state="cleanup_failed", complete=False, resources=[])
    try:
        identifier = (
            invoke(
                [
                    *prefix,
                    "container",
                    "create",
                    "--pull",
                    "never",
                    "--network",
                    "none",
                    "--read-only",
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges",
                    "--pids-limit",
                    "32",
                    "--memory",
                    "128m",
                    "--cpus",
                    "1",
                    "--label",
                    OWNER_LABEL + "=" + run_id,
                    "--name",
                    name,
                    identity,
                    "python3",
                    "-c",
                    QUERY,
                ]
            )
            .decode()
            .strip()
        )
        resources.append(Resource("container", identifier, run_id))
        creation_pending = False
        metadata = decode(
            invoke([*prefix, "container", "start", "--attach", identifier])
        )
    finally:
        # Defer cancellation until discovery, removal and their receipt are complete.
        previous_mask = signal.pthread_sigmask(
            signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM}
        )
        try:
            cleanup_deadline = time.monotonic() + 5
            try:
                if creation_pending:
                    resources = discover_owned_containers(
                        run_id,
                        name,
                        cleanup_deadline - time.monotonic(),
                        docker_host=docker_host,
                    )
                cleanup.update(
                    cleanup_owned(
                        run_id,
                        resources,
                        cleanup_deadline - time.monotonic(),
                        docker_host=docker_host,
                    )
                )
                if creation_pending and not resources:
                    cleanup["complete"] = False
                cleanup["state"] = (
                    "removed" if cleanup["complete"] else "cleanup_failed"
                )
            except (RuntimeError, OSError, ValueError):
                cleanup.update(state="cleanup_failed", complete=False)
            if not cleanup["complete"]:
                raise ContractError("provenance_helper_cleanup_failed")
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
    if (
        metadata["schema"] != "quantum-net.tls-build/v1"
        or metadata["flags"] != lock["build"]
    ):
        raise ContractError("build settings differ from the lock")
    if (
        metadata["actual_binaries"] != metadata["binaries"]
        or metadata["actual_libraries"] != metadata["library_sha256"]
        or metadata["actual_descriptions"] != metadata["descriptions"]
    ):
        raise ContractError("runtime artifacts differ from build identities")
    sources = {
        str(path.relative_to(ROOT / "tls")): sha256_file(path)
        for path in sorted((ROOT / "tls").rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts
    }
    if sources != metadata["source_files"] or metadata["schema_sha256"] != sha256_file(
        ROOT / "schemas/tls-v1.json"
    ):
        raise ContractError("image source inventory differs from the controller")
    if (
        metadata["go_version"]
        != "go version " + lock["build"]["go_version"] + " linux/" + architecture
    ):
        raise ContractError("Go build architecture or toolchain differs")
    expected_openssl = next(
        item["root"].removeprefix("openssl-")
        for item in lock["sources"]
        if item["name"] == "openssl"
    )
    descriptions = metadata["descriptions"]
    if (
        descriptions["go"]["version"] != lock["build"]["go_version"]
        or descriptions["openssl"]["version"].split()[1] != expected_openssl
    ):
        raise ContractError("adapter versions differ from pins")
    info = decode(
        invoke(
            [
                *prefix,
                "info",
                "--format",
                "[{{json .KernelVersion}},{{json .ServerVersion}},{{json .Architecture}},{{json .OSType}}]",
            ]
        )
    )
    if info[3] != "linux":
        raise ContractError("Docker runtime is not Linux")
    adapters = {}
    for name, description in descriptions.items():
        adapters[name] = {
            key: description[key]
            for key in (
                "version",
                "initial_share_control",
                "group_observation",
                "hrr_observation",
            )
        }
        adapters[name].update(
            binary_sha256=metadata["binaries"]["tls-" + name],
            godebug=description.get("godebug"),
            linked_libraries=metadata["linked_libraries"][name],
            providers=description.get("providers", []),
        )
    metadata["source_commit"] = label_source
    metadata["image"] = {
        "id": identity,
        "architecture": architecture,
        "os": system,
        "kernel": info[0],
        "docker_version": info[1],
    }
    metadata["runtime"] = {
        "kernel": info[0],
        "docker_version": info[1],
        "host_architecture": info[2],
        "image_architecture": architecture,
    }
    return (
        source,
        {
            "id": identity,
            "architecture": architecture,
            "os": system,
            "kernel": info[0],
            "docker_version": info[1],
        },
        adapters,
        metadata,
    )
