"""Connect failures retain workload, deadline and cancellation semantics from docs/results.md.

Run only in a disposable Docker container with network none and NET_ADMIN.
"""

from contextlib import contextmanager
import json
from pathlib import Path
import socket
import subprocess
import sys
import time
import unittest

COMMANDS = {
    "python": [sys.executable, "-m", "quantum_net"],
    "go": ["/usr/local/bin/qnet-go"],
    "rust": ["/usr/local/bin/qnet-rust"],
}
PAYLOAD = Path("/app/fixtures/payload.txt")


class ConnectingClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not Path("/.dockerenv").is_file():
            raise RuntimeError("requires a disposable network-none Docker container")

    @contextmanager
    def loss(self):
        subprocess.run(
            ["tc", "qdisc", "add", "dev", "lo", "root", "netem", "loss", "100%"],
            check=True,
            timeout=5,
        )
        try:
            yield
        finally:
            subprocess.run(
                ["tc", "qdisc", "del", "dev", "lo", "root"], check=True, timeout=5
            )

    def start(self, language, timeout):
        # Keep the port reserved but not listening: no peer can race this refusal/pending connect.
        reservation = socket.socket()
        reservation.bind(("127.0.0.1", 0))
        self.addCleanup(reservation.close)
        port = reservation.getsockname()[1]
        process = subprocess.Popen(
            [
                *COMMANDS[language],
                "exchange",
                "--suite",
                "x25519",
                "--port",
                str(port),
                "--attempts",
                "1",
                "--timeout",
                str(timeout),
                "--payload",
                str(PAYLOAD),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(self.stop, process)
        return process, port

    @staticmethod
    def stop(process):
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=5)

    def record(self, process, expected_exit, outcome):
        stdout, stderr = process.communicate(timeout=3)
        print(
            json.dumps(
                {"exit": process.returncode, "stdout": stdout, "stderr": stderr}
            ),
            flush=True,
        )
        self.assertEqual(process.returncode, expected_exit, stderr)
        row = json.loads(stdout)
        self.assertEqual(row["outcome"], outcome)
        self.assertEqual(row["payload_bytes"], PAYLOAD.stat().st_size)
        return row

    def test_refused_nonempty_workload(self):
        for language in COMMANDS:
            with self.subTest(language=language):
                process, _ = self.start(language, 1)
                self.record(process, 1, "failure")

    def test_single_attempt_timeout_keeps_deadline_and_workload(self):
        with self.loss():
            for language in COMMANDS:
                with self.subTest(language=language):
                    process, _ = self.start(language, 0.5)
                    row = self.record(process, 1, "timeout")
                    self.assertGreaterEqual(row["elapsed_ns"], 450_000_000)

    def test_pending_connection_cancels_with_terminal_record(self):
        with self.loss():
            for language in COMMANDS:
                with self.subTest(language=language):
                    process, port = self.start(language, 20)
                    deadline = time.monotonic() + 3
                    while True:
                        rows = [
                            line.split()
                            for line in Path("/proc/net/tcp")
                            .read_text()
                            .splitlines()[1:]
                        ]
                        if any(
                            row[2].endswith(f":{port:04X}") and row[3] == "02"
                            for row in rows
                        ):
                            break
                        if process.poll() is not None or time.monotonic() >= deadline:
                            self.fail("client never entered kernel SYN_SENT state")
                    process.terminate()
                    self.record(process, 130, "cancelled")


if __name__ == "__main__":
    unittest.main()
