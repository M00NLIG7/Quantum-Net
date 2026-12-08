"""All nine language directions for the approved shared research formats."""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

from quantum_net import crypto
from quantum_net import transport as t
from tools.experiment import ready, stop
from tools.validate_results import validate

COMMANDS = {
    "python": [sys.executable, "-m", "quantum_net"],
    "go": [os.environ.get("QNET_GO", "/usr/local/bin/qnet-go")],
    "rust": [os.environ.get("QNET_RUST", "/usr/local/bin/qnet-rust")],
}


class InteroperabilityTests(unittest.TestCase):
    def command(self, language, *arguments):
        result = subprocess.run(
            [*COMMANDS[language], *arguments], capture_output=True, timeout=15
        )
        for line in result.stdout.splitlines():
            validate(json.loads(line))
        return result

    def server(self, language, suite, count=None, timeout=5):
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        server = subprocess.Popen(
            [
                *COMMANDS[language],
                "serve",
                "--suite",
                suite,
                "--port",
                str(port),
                "--timeout",
                str(timeout),
                *([] if count is None else ["--count", str(count)]),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self.addCleanup(stop, server)
        ready(server, 5)
        return server, port

    def test_all_nine_network_directions(self):
        with tempfile.TemporaryDirectory() as directory:
            payload = Path(directory) / "payload"
            payload.write_bytes(b"Quantum-Net cross-language public payload\n")
            for suite, operation in (
                ("mlkem", "kem"),
                ("mlkem", "exchange"),
                ("x25519", "exchange"),
            ):
                for source in COMMANDS:
                    for target in COMMANDS:
                        with self.subTest(
                            suite=suite,
                            operation=operation,
                            client=source,
                            server=target,
                        ):
                            server, port = self.server(target, suite)
                            options = [
                                operation,
                                "--suite",
                                suite,
                                "--port",
                                str(port),
                                "--timeout",
                                "5",
                            ]
                            if operation == "exchange":
                                options += ["--payload", str(payload)]
                            client = self.command(source, *options)
                            output, errors = server.communicate(timeout=10)
                            self.assertEqual(client.returncode, 0, client.stderr)
                            self.assertEqual(server.returncode, 0, errors)
                            client_record, server_record = (
                                json.loads(client.stdout),
                                json.loads(output),
                            )
                            validate(server_record)
                            self.assertEqual(client_record["outcome"], "success")
                            self.assertEqual(server_record["outcome"], "success")
                            expected_size = (
                                0 if operation == "kem" else len(payload.read_bytes())
                            )
                            self.assertEqual(
                                client_record["payload_bytes"], expected_size
                            )
                            self.assertEqual(
                                server_record["payload_bytes"], expected_size
                            )
                            print(
                                json.dumps(
                                    {
                                        "journey": "network",
                                        "client": client_record,
                                        "server": server_record,
                                    }
                                ),
                                flush=True,
                            )

    def test_bounded_terminal_accounting(self):
        for language in COMMANDS:
            for count in range(2, 5):
                with self.subTest(language=language, count=count):
                    server, port = self.server(
                        language, "x25519", count=count, timeout=1
                    )
                    client = self.command(
                        language, "exchange", "--suite", "x25519", "--port", str(port)
                    )
                    output, errors = server.communicate(timeout=count + 5)
                    refused = self.command(
                        language,
                        "exchange",
                        "--suite",
                        "x25519",
                        "--port",
                        str(port),
                        "--count",
                        str(count),
                        "--attempts",
                        "1",
                        "--timeout",
                        "1",
                    )
                    print(
                        json.dumps(
                            {
                                "journey": "bounded-accounting",
                                "language": language,
                                "count": count,
                                "server_stdout": output.decode(),
                                "client_stdout": client.stdout.decode(),
                                "refused_stdout": refused.stdout.decode(),
                            }
                        ),
                        flush=True,
                    )
                    self.assertEqual(client.returncode, 0, client.stderr)
                    self.assertEqual(server.returncode, 1, errors)
                    self.assertEqual(refused.returncode, 1, refused.stderr)
                    served = [json.loads(line) for line in output.splitlines()]
                    for record in served:
                        validate(record)
                        self.assertGreater(record["timings_ns"]["transport"], 0)
                    failed = [json.loads(line) for line in refused.stdout.splitlines()]
                    self.assertEqual(
                        [row["trial_id"] for row in served], list(range(1, count + 1))
                    )
                    self.assertEqual(
                        [row["outcome"] for row in served],
                        ["success"] + ["timeout"] * (count - 1),
                    )
                    self.assertEqual(
                        [row["trial_id"] for row in failed], list(range(1, count + 1))
                    )
                    self.assertEqual(
                        [row["outcome"] for row in failed], ["failure"] * count
                    )

            with self.subTest(language=language, interruption=True):
                server, _ = self.server(language, "x25519", count=4)
                server.terminate()
                output, errors = server.communicate(timeout=5)
                print(
                    json.dumps(
                        {
                            "journey": "cancelled-accounting",
                            "language": language,
                            "stdout": output.decode(),
                        }
                    ),
                    flush=True,
                )
                self.assertEqual(server.returncode, 130, errors)
                rows = [json.loads(line) for line in output.splitlines()]
                for row in rows:
                    validate(row)
                self.assertEqual(
                    [(row["trial_id"], row["outcome"]) for row in rows],
                    [(1, "cancelled")],
                )

    def test_all_nine_signature_directions_and_negatives(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            message = root / "message"
            changed = root / "changed"
            message.write_bytes(b"Quantum-Net signed public interoperability message")
            changed.write_bytes(b"Changed Quantum-Net public message")
            for language in COMMANDS:
                result = self.command(
                    language,
                    "sign",
                    "--payload",
                    str(message),
                    "--key",
                    str(root / (language + ".pub")),
                    "--signature",
                    str(root / (language + ".sig")),
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["outcome"], "success")
            languages = list(COMMANDS)
            for source in COMMANDS:
                key = root / (source + ".pub")
                signature = root / (source + ".sig")
                modified = root / (source + ".changed.sig")
                raw = signature.read_bytes()
                modified.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
                wrong_key = root / (
                    languages[(languages.index(source) + 1) % 3] + ".pub"
                )
                for target in COMMANDS:
                    for payload, sig, trusted, expected in (
                        (message, signature, key, 0),
                        (changed, signature, key, 1),
                        (message, modified, key, 1),
                        (message, signature, wrong_key, 1),
                    ):
                        with self.subTest(
                            source=source,
                            verifier=target,
                            expected=expected,
                            payload=payload.name,
                            signature=sig.name,
                            trusted=trusted.name,
                        ):
                            result = self.command(
                                target,
                                "verify",
                                "--payload",
                                str(payload),
                                "--signature",
                                str(sig),
                                "--key",
                                str(trusted),
                            )
                            print(
                                json.dumps(
                                    {
                                        "journey": "signature",
                                        "source": source,
                                        "target": target,
                                        "expected_exit": expected,
                                        "stdout": result.stdout.decode(),
                                    }
                                ),
                                flush=True,
                            )
                            self.assertEqual(result.returncode, expected, result.stderr)
                            self.assertEqual(
                                json.loads(result.stdout)["outcome"],
                                "success" if expected == 0 else "failure",
                            )

    def test_corrupted_same_length_ciphertext_never_confirms(self):
        oqs = crypto.load_oqs()
        for language in COMMANDS:
            with self.subTest(client=language), socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                listener.settimeout(5)
                errors = []

                def adversary():
                    try:
                        conn, _ = listener.accept()
                        with conn, oqs.KeyEncapsulation("ML-KEM-768") as key:
                            deadline = t.Deadline.after(5)
                            hello = t.receive(conn, 1, t.HELLO, deadline)
                            response, secret = key.encap_secret(hello)
                            damaged = bytes([response[0] ^ 1]) + response[1:]
                            t.send(conn, 1, t.RESPONSE, damaged, deadline)
                            traffic = crypto.Traffic(1, hello, damaged)
                            traffic.derive(secret)
                            t.send(
                                conn,
                                1,
                                t.SERVER_CONFIRM,
                                traffic.seal(2, t.SERVER_CONFIRM, b""),
                                deadline,
                            )
                    except BaseException as exc:
                        errors.append(exc)

                peer = threading.Thread(target=adversary)
                peer.start()
                result = self.command(
                    language,
                    "kem",
                    "--port",
                    str(listener.getsockname()[1]),
                    "--timeout",
                    "5",
                )
                peer.join(6)
                self.assertFalse(peer.is_alive())
                self.assertEqual(errors, [])
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(json.loads(result.stdout)["outcome"], "failure")


if __name__ == "__main__":
    unittest.main()
