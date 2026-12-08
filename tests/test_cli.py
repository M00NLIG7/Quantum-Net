"""The approved finite commands must expose real success, failure and cancellation."""

import json
from pathlib import Path
import selectors
import socket
import subprocess
import sys
import tempfile
import unittest


class CLITests(unittest.TestCase):
    def run_cli(self, *arguments):
        return subprocess.run(
            [sys.executable, "-m", "quantum_net", *arguments],
            capture_output=True,
            text=True,
            timeout=10,
        )

    def ready_server(self, *arguments):
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "quantum_net",
                "serve",
                "--port",
                str(port),
                *arguments,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self.addCleanup(self.stop, process)
        with selectors.DefaultSelector() as selector:
            selector.register(process.stderr, selectors.EVENT_READ)
            for _ in range(10):
                self.assertTrue(selector.select(5), "server did not signal readiness")
                line = process.stderr.readline()
                self.assertTrue(line, "server exited before readiness")
                if b'"event": "ready"' in line:
                    return process, port
        self.fail("no readiness event")

    @staticmethod
    def stop(process):
        if process.poll() is None:
            process.terminate()
        process.communicate(timeout=5)

    def test_finite_network_commands_and_failed_trial_exit(self):
        process, port = self.ready_server("--suite", "x25519")
        result = self.run_cli("exchange", "--suite", "x25519", "--port", str(port))
        output, _ = process.communicate(timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["outcome"], "success")
        self.assertEqual(json.loads(output)["outcome"], "success")
        failure = self.run_cli(
            "kem", "--port", str(port), "--attempts", "1", "--timeout", "0.2"
        )
        self.assertEqual(failure.returncode, 1)
        self.assertEqual(json.loads(failure.stdout)["outcome"], "failure")

    def test_signature_cli_uses_separate_trusted_key(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            payload, key, signature = (
                root / name for name in ("message", "trusted.pub", "signature")
            )
            payload.write_bytes(b"public CLI test message")
            options = [
                "--payload",
                str(payload),
                "--key",
                str(key),
                "--signature",
                str(signature),
            ]
            signed = self.run_cli("sign", *options)
            self.assertEqual(signed.returncode, 0, signed.stderr)
            self.assertEqual(json.loads(signed.stdout)["outcome"], "success")
            verified = self.run_cli("verify", *options)
            self.assertEqual(verified.returncode, 0, verified.stderr)
            payload.write_bytes(b"changed public CLI test message")
            rejected = self.run_cli("verify", *options)
            self.assertEqual(rejected.returncode, 1)
            self.assertEqual(json.loads(rejected.stdout)["outcome"], "failure")

    def test_interruption_records_cancelled_attempt(self):
        process, _ = self.ready_server("--suite", "x25519")
        process.terminate()
        output, _ = process.communicate(timeout=5)
        self.assertEqual(process.returncode, 130)
        record = json.loads(output)
        self.assertEqual(record["outcome"], "cancelled")
        self.assertEqual(record["trial_id"], 1)


if __name__ == "__main__":
    unittest.main()
