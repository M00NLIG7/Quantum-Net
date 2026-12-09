"""Compile the locked native endpoints inside the dependency image."""

import hashlib
import json
import os
import re
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def run(arguments, *, env=None):
    return subprocess.run(
        arguments,
        cwd=ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=300,
    ).stdout


def main():
    lock = json.loads((ROOT / "dependencies.lock.json").read_text())
    environment = dict(os.environ, **lock["build"]["go_environment"], GOWORK="off")
    version = run(["go", "version"], env=environment)
    if version.split()[2] != lock["build"]["go_version"]:
        raise RuntimeError("Go toolchain does not match the lock")
    if run(["gofmt", "-l", "adapters/go", "certificates"], env=environment).strip():
        raise RuntimeError("Go source is not formatted")
    run(["go", "vet", "-mod=readonly", "./..."], env=environment)
    print(run(["go", "test", "-mod=readonly", "./..."], env=environment), end="")
    output = Path("/opt/pilot/bin")
    output.mkdir(parents=True, exist_ok=True)
    for name, package in (
        ("tls-go", "./adapters/go"),
        ("tls-certificates", "./certificates"),
    ):
        run(
            [
                "go",
                "build",
                "-mod=readonly",
                "-trimpath",
                "-buildvcs=false",
                "-o",
                str(output / name),
                package,
            ],
            env=environment,
        )
    run(
        [
            "gcc",
            *lock["build"]["c_flags"],
            "-I/opt/pilot/openssl/include",
            "adapters/openssl/main.c",
            "-L/opt/pilot/openssl/lib",
            "-lssl",
            "-lcrypto",
            "-ljson-c",
            "-ldl",
            "-pthread",
            "-o",
            str(output / "tls-openssl"),
        ]
    )
    metadata = {
        "schema": "quantum-net.tls-build/v1",
        "go_version": version.strip(),
        "compiler": run(["gcc", "--version"]).splitlines()[0],
        "flags": lock["build"],
        "binaries": {},
        "source_files": {},
    }
    for name in ("tls-go", "tls-openssl", "tls-certificates", "tc"):
        metadata["binaries"][name] = hashlib.sha256(
            (output / name).read_bytes()
        ).hexdigest()
    for path in sorted(ROOT.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            metadata["source_files"][str(path.relative_to(ROOT))] = hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
    metadata["descriptions"] = {
        name: json.loads(run([str(output / ("tls-" + name)), "describe"]))
        for name in ("go", "openssl")
    }
    linked = run(["ldd", str(output / "tls-openssl")])
    if "not found" in linked:
        raise RuntimeError("native adapter has an unresolved shared library")
    libraries = sorted(set(re.findall(r"(/[^\s()]+)", linked)))
    metadata["linked_libraries"] = {"go": [], "openssl": libraries}
    metadata["library_sha256"] = {
        name: hashlib.sha256(Path(name).read_bytes()).hexdigest() for name in libraries
    }
    metadata["go_build_info"] = run(
        ["go", "version", "-m", str(output / "tls-go")], env=environment
    )
    metadata["openssl_build_info"] = run(
        ["/opt/pilot/openssl/bin/openssl", "version", "-a"]
    )
    metadata["schema_sha256"] = hashlib.sha256(
        (ROOT.parent / "schemas/tls-v1.json").read_bytes()
    ).hexdigest()
    metadata["fixture_sha256"] = hashlib.sha256(
        (ROOT.parent / "fixtures/payload.txt").read_bytes()
    ).hexdigest()
    (output.parent / "build.json").write_text(json.dumps(metadata, indent=2) + "\n")


if __name__ == "__main__":
    main()
