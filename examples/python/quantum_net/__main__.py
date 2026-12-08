"""Finite research examples with structured terminal results."""

import argparse
from contextlib import nullcontext
import json
from pathlib import Path
import signal
import socket
import sys

from . import crypto
from . import transport as t
from .results import Recorder


def positive(value):
    number = int(value)
    if not 1 <= number <= 1000:
        raise argparse.ArgumentTypeError("count must be in [1, 1000]")
    return number


def read_file(path, limit):
    with Path(path).open("rb") as stream:
        body = stream.read(limit + 1)
    if len(body) > limit:
        raise ValueError("file exceeds profile limit")
    return body


def interrupt(signum, frame):
    raise KeyboardInterrupt()


def arguments():
    parser = argparse.ArgumentParser(
        description="Research only. Network peers are NOT authenticated."
    )
    parser.add_argument(
        "command", choices=("serve", "kem", "exchange", "sign", "verify")
    )
    parser.add_argument("--suite", choices=("mlkem", "x25519"), default="mlkem")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=65432)
    parser.add_argument("--count", type=positive, default=1)
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--attempts", type=int, default=5)
    parser.add_argument("--payload", help="public input file, at most 1 MiB")
    parser.add_argument(
        "--key",
        help="separately trusted public key for verify; new public key path for sign",
    )
    parser.add_argument("--signature", help="detached signature frame path")
    parser.add_argument("--output", help="new JSONL result file; defaults to stdout")
    args = parser.parse_args()
    try:
        t.endpoint(args.host, args.port)
        t.Deadline.after(args.timeout)
        if not 1 <= args.attempts <= 100:
            raise ValueError("attempts must be in [1, 100]")
        if args.command in ("sign", "verify") and (
            not args.key or not args.signature or args.count != 1
        ):
            raise ValueError("sign/verify require --key, --signature and count 1")
        if args.command == "kem" and args.payload:
            raise ValueError(
                "kem confirms keys with an empty payload; use exchange for application data"
            )
    except ValueError as exc:
        parser.error(str(exc))
    return args


def execute(args, stream):
    suite = t.ML_KEM if args.suite == "mlkem" else t.X25519
    algorithm = "ML-KEM-768" if suite == t.ML_KEM else "X25519"
    if args.command in ("sign", "verify"):
        algorithm = "ML-DSA-65"
    if algorithm != "X25519":
        crypto.load_oqs()
    recorder = Recorder(stream, "python", crypto.versions())
    if args.command == "serve":
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(t.endpoint(args.host, args.port))
            listener.listen()
            for index in range(args.count):
                with recorder.trial(algorithm, "exchange", "server", 0) as trial:
                    deadline = t.Deadline.after(args.timeout)
                    if index == 0:
                        print(
                            json.dumps(
                                {"event": "ready", "host": args.host, "port": args.port}
                            ),
                            file=sys.stderr,
                            flush=True,
                        )
                    with trial.measure("transport"):
                        listener.settimeout(deadline.remaining())
                        conn, _ = listener.accept()
                    with conn:
                        crypto.Exchange(
                            t.Channel(conn, suite, "server", deadline), trial
                        ).server()
    else:
        for _ in range(args.count):
            role = "local" if args.command in ("sign", "verify") else "client"
            with recorder.trial(algorithm, args.command, role, 0) as trial:
                payload = (
                    read_file(args.payload, t.MAX_PAYLOAD) if args.payload else b""
                )
                trial.record["payload_bytes"] = len(payload)
                if args.command == "sign":
                    key, signature = crypto.sign(payload, trial)
                    with Path(args.key).open("xb") as output:
                        output.write(key)
                    with Path(args.signature).open("xb") as output:
                        output.write(signature)
                    trial.success()
                elif args.command == "verify":
                    crypto.verify(
                        payload,
                        read_file(args.signature, t.HEADER.size + 3309),
                        read_file(args.key, 1952),
                        trial,
                    )
                    trial.success()
                else:
                    deadline = t.Deadline.after(args.timeout)
                    with trial.measure("transport"):
                        conn = t.connect(args.host, args.port, args.attempts, deadline)
                    with conn:
                        crypto.Exchange(
                            t.Channel(conn, suite, "client", deadline), trial
                        ).client(payload)
    return int(recorder.failures != 0)


def main():
    args = arguments()
    signal.signal(signal.SIGTERM, interrupt)
    try:
        context = (
            Path(args.output).open("x", encoding="utf-8")
            if args.output
            else nullcontext(sys.stdout)
        )
        with context as stream:
            return execute(args, stream)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
