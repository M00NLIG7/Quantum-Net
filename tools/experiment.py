"""One bounded experiment inside a disposable, network-isolated Linux container."""

import argparse
import json
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time

from quantum_net.results import summarize

ROOT = Path(__file__).resolve().parents[1]
COMMANDS = {
    "python": [sys.executable, "-m", "quantum_net"],
    "go": ["/usr/local/bin/qnet-go"],
    "rust": ["/usr/local/bin/qnet-rust"],
}


def stop(process):
    if process is None:
        return
    if process.poll() is None:
        process.terminate()
    try:
        process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()


def interrupted(signum, frame):
    raise KeyboardInterrupt()


def ready(process, timeout, capture=False):
    expires = time.monotonic() + timeout
    diagnostics = []
    with selectors.DefaultSelector() as selector:
        selector.register(process.stderr, selectors.EVENT_READ)
        while True:
            left = expires - time.monotonic()
            if left <= 0 or not selector.select(left):
                raise TimeoutError("server did not signal readiness")
            line = process.stderr.readline()
            if not line:
                raise RuntimeError(
                    "server exited before readiness: "
                    + b"".join(diagnostics).decode(errors="replace")
                )
            diagnostics.append(line)
            if capture:
                if b"listening on lo," in line:
                    return b"".join(diagnostics)
                continue
            try:
                if json.loads(line).get("event") == "ready":
                    return b"".join(diagnostics)
            except (json.JSONDecodeError, AttributeError):
                continue


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", choices=COMMANDS, required=True)
    parser.add_argument("--server", choices=COMMANDS, required=True)
    parser.add_argument("--suite", choices=("mlkem", "x25519"), required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--count", type=int, default=1)
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--capture", action="store_true")
    parser.add_argument("--output", type=Path, default=Path("/results"))
    args = parser.parse_args()
    profiles = json.loads((ROOT / "scenarios/profiles.json").read_text())["profiles"]
    if (
        args.profile not in profiles
        or not 1 <= args.count <= 100
        or not 0 < args.timeout <= 30
    ):
        parser.error("invalid profile, count or timeout")
    profile = profiles[args.profile]
    loss, delay = profile["loss_percent"], profile["delay_ms"]
    if (
        not isinstance(loss, int)
        or not 0 <= loss <= 100
        or not isinstance(delay, int)
        or not 0 <= delay <= 1000
    ):
        parser.error("invalid profile values")
    signal.signal(signal.SIGTERM, interrupted)
    server = client = capture = None
    configured = False
    diagnostics = capture_diagnostics = b""
    result = 1
    metadata = {
        "schema_version": 1,
        "client": args.client,
        "server": args.server,
        "suite": args.suite,
        "count": args.count,
        "timeout_seconds": args.timeout,
        "profile": args.profile,
        "network": profile,
        "capture": args.capture,
        "status": "failure",
        "cleanup": {},
    }
    try:
        if loss or delay:
            subprocess.run(
                [
                    "tc",
                    "qdisc",
                    "add",
                    "dev",
                    "lo",
                    "root",
                    "netem",
                    "loss",
                    f"{loss}%",
                    "delay",
                    f"{delay}ms",
                ],
                check=True,
                timeout=5,
            )
            configured = True
        metadata["effective_qdisc"] = json.loads(
            subprocess.run(
                ["tc", "-j", "qdisc", "show", "dev", "lo"],
                check=True,
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout
        )
        if args.capture:
            capture = subprocess.Popen(
                [
                    "tcpdump",
                    "--immediate-mode",
                    "-Z",
                    "root",
                    "-p",
                    "-i",
                    "lo",
                    "-U",
                    "-w",
                    str(args.output / "capture.pcap"),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                bufsize=0,
            )
            # Stay inside the existing capability boundary; no user-changing capabilities are granted.
            capture_diagnostics = ready(capture, 5, capture=True)
        common = [
            "--suite",
            args.suite,
            "--count",
            str(args.count),
            "--timeout",
            str(args.timeout),
        ]
        server = subprocess.Popen(
            [
                *COMMANDS[args.server],
                "serve",
                *common,
                "--output",
                str(args.output / "server.jsonl"),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        diagnostics = ready(server, 10)
        # Expose readiness before waits so callers can synchronize cancellation without sleeps.
        sys.stderr.buffer.write(diagnostics)
        sys.stderr.buffer.flush()
        client = subprocess.Popen(
            [
                *COMMANDS[args.client],
                "exchange",
                *common,
                "--payload",
                str(args.output / "payload.bin"),
                "--output",
                str(args.output / "client.jsonl"),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        _, client_errors = client.communicate(timeout=args.count * args.timeout + 10)
        _, server_errors = server.communicate(timeout=args.count * args.timeout + 10)
        (args.output / "client.stderr").write_bytes(client_errors)
        (args.output / "server.stderr").write_bytes(diagnostics + server_errors)
        metadata["client_exit"], metadata["server_exit"] = (
            client.returncode,
            server.returncode,
        )
        if client.returncode == 0 and server.returncode == 0:
            metadata["status"] = "success"
            result = 0
    except KeyboardInterrupt:
        metadata["status"] = "cancelled"
        metadata["reason"] = "interrupted"
        result = 130
    except Exception as exc:
        metadata["reason"] = f"{type(exc).__name__}: {exc}"
    finally:
        stop(client)
        stop(server)
        metadata["cleanup"]["peers_stopped"] = True
        if capture is not None:
            if capture.poll() is None:
                capture.send_signal(signal.SIGINT)
            try:
                _, capture_errors = capture.communicate(timeout=5)
                (args.output / "capture.stderr").write_bytes(
                    capture_diagnostics + capture_errors
                )
            except subprocess.TimeoutExpired:
                stop(capture)
            metadata["cleanup"]["capture_stopped"] = True
            if capture.returncode not in (0, -signal.SIGINT):
                metadata["capture_exit"] = capture.returncode
                if result == 0:
                    metadata["status"], result = "failure", 1
        if configured:
            cleaned = subprocess.run(
                ["tc", "qdisc", "del", "dev", "lo", "root"],
                capture_output=True,
                timeout=5,
            )
            metadata["cleanup"]["qdisc_removed"] = cleaned.returncode == 0
            if cleaned.returncode != 0:
                metadata["cleanup"]["qdisc_error"] = cleaned.stderr.decode(
                    errors="replace"
                )
                if result == 0:
                    metadata["status"], result = "failure", 1
        records = []
        for name in ("client.jsonl", "server.jsonl"):
            path = args.output / name
            if path.exists():
                records.extend(
                    json.loads(line) for line in path.read_text().splitlines()
                )
        with (args.output / "summary.csv").open(
            "x", encoding="utf-8", newline=""
        ) as stream:
            summarize(records, stream)
        with (args.output / "experiment.json").open("x", encoding="utf-8") as stream:
            json.dump(metadata, stream, indent=2)
    return result


if __name__ == "__main__":
    sys.exit(main())
