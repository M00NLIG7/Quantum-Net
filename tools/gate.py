"""Deterministic lint, schema, unit and regression gate; five-minute maximum."""

import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def main():
    started = time.monotonic()
    commands = [
        [
            "ruff",
            "check",
            "--no-cache",
            "examples/python",
            "tools",
            "run.py",
            "tls_pilot.py",
            "tests",
            "tls",
        ],
        [
            "ruff",
            "format",
            "--check",
            "--no-cache",
            "examples/python",
            "tools",
            "run.py",
            "tls_pilot.py",
            "tests",
            "tls",
        ],
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
    ]
    for command in commands:
        left = 300 - (time.monotonic() - started)
        if left <= 0:
            raise TimeoutError("deterministic gate exceeded five minutes")
        subprocess.run(command, cwd=ROOT, check=True, timeout=left)
    print(json.dumps({"gate": "passed", "elapsed_seconds": time.monotonic() - started}))


if __name__ == "__main__":
    main()
