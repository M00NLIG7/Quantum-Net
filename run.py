#!/usr/bin/env python3
"""Run finite research experiments without modifying host network interfaces."""

import argparse
import json
from pathlib import Path
import signal
import shutil
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parent


def interrupt(signum, frame):
    raise KeyboardInterrupt()


def docker(*args, **kwargs):
    return subprocess.run(
        ["docker", *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
        **kwargs,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", choices=("python", "rust", "go"), default="python")
    parser.add_argument("--server", choices=("python", "rust", "go"), default="python")
    parser.add_argument("--suite", choices=("mlkem", "x25519"), default="mlkem")
    parser.add_argument(
        "--profile",
        choices=("baseline", "loss-5-delay-20", "loss-100"),
        default="baseline",
    )
    parser.add_argument("--count", type=int, default=1)
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--capture", action="store_true")
    parser.add_argument("--payload", type=Path, default=ROOT / "fixtures/payload.txt")
    parser.add_argument("--output-root", type=Path, default=ROOT / "results")
    parser.add_argument("--image", default="quantum-net:local")
    args = parser.parse_args()
    if not 1 <= args.count <= 100 or not 0 < args.timeout <= 30:
        parser.error("count must be in [1, 100] and timeout in (0, 30]")
    with args.payload.open("rb") as stream:
        payload = stream.read((1 << 20) + 1)
    if len(payload) > 1 << 20:
        parser.error("payload exceeds 1 MiB")
    run_id = uuid.uuid4().hex
    name = f"quantum-net-{run_id}"
    output = args.output_root.resolve() / run_id
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    data = output / "work"
    data.mkdir()
    # A private parent keeps group access confined to this run's container bind mount.
    data.chmod(0o770)
    (data / "payload.bin").write_bytes(payload)
    request = vars(args).copy()
    request.update(run_id=run_id, container=name)
    request = {
        key: str(value) if isinstance(value, Path) else value
        for key, value in request.items()
    }
    with (output / "request.json").open("x", encoding="utf-8") as stream:
        json.dump(request, stream, indent=2)
    signal.signal(signal.SIGTERM, interrupt)
    created = False
    attached = None
    status = 1
    cleanup = {"container": name, "removed": False}
    try:
        image = docker(
            "image", "inspect", "--format", "{{.Id}}", args.image
        ).stdout.strip()
        (output / "image-id.txt").write_text(image + "\n")
        command = [
            "create",
            "--name",
            name,
            "--label",
            f"quantum-net.run={run_id}",
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            "--group-add",
            str(data.stat().st_gid),
            "--read-only",
            "--pids-limit",
            "128",
            "--security-opt",
            "no-new-privileges",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev",
            "--mount",
            f"type=bind,source={data},target=/results",
        ]
        if args.profile != "baseline":
            command += ["--cap-add", "NET_ADMIN"]
        if args.capture:
            command += ["--cap-add", "NET_RAW"]
        command += [
            image,
            "python",
            "/app/tools/experiment.py",
            "--client",
            args.client,
            "--server",
            args.server,
            "--suite",
            args.suite,
            "--profile",
            args.profile,
            "--count",
            str(args.count),
            "--timeout",
            str(args.timeout),
        ]
        if args.capture:
            command.append("--capture")
        created = True
        docker(*command)
        with (
            (output / "container.stdout").open("xb") as stdout,
            (output / "container.stderr").open("xb") as stderr,
        ):
            attached = subprocess.Popen(
                ["docker", "start", "--attach", name], stdout=stdout, stderr=stderr
            )
            attached.wait(timeout=2 * args.count * args.timeout + 40)
        state = json.loads(
            docker("inspect", "--format", "{{json .State}}", name).stdout
        )
        status = state["ExitCode"] if not state["Running"] else 1
    except KeyboardInterrupt:
        status = 130
    except Exception as exc:
        cleanup["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if created:
            try:
                identity = (
                    docker(
                        "inspect",
                        "--format",
                        '{{.Id}} {{index .Config.Labels "quantum-net.run"}}',
                        name,
                    )
                    .stdout.strip()
                    .split()
                )
                if len(identity) != 2 or identity[1] != run_id:
                    raise RuntimeError(
                        "container ownership label mismatch; refusing cleanup"
                    )
                container_id = identity[0]
                docker("stop", "--timeout", "7", container_id)
                try:
                    # Docker exports root-owned peer files as the invoking user, preserving modes.
                    docker("cp", f"{container_id}:/results/.", str(output / "data"))
                    shutil.rmtree(data)
                except Exception as exc:
                    cleanup["results_error"] = f"{type(exc).__name__}: {exc}"
                    if status == 0:
                        status = 1
                finally:
                    docker("rm", container_id)
                    cleanup["removed"] = True
            except Exception as exc:
                cleanup["cleanup_error"] = f"{type(exc).__name__}: {exc}"
                if status == 0:
                    status = 1
        if attached is not None:
            try:
                attached.wait(timeout=10)
            except subprocess.TimeoutExpired:
                attached.terminate()
                attached.wait(timeout=5)
        with (output / "cleanup.json").open("x", encoding="utf-8") as stream:
            json.dump(cleanup, stream, indent=2)
        print(
            json.dumps(
                {
                    "run_id": run_id,
                    "output": str(output),
                    "exit": status,
                    "cleanup": cleanup,
                }
            )
        )
    return status


if __name__ == "__main__":
    sys.exit(main())
