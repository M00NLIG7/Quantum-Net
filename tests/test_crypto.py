"""Real-library checks of the approved confirmation and trusted-signature boundaries."""

import io
import json
import socket
import threading
import unittest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from quantum_net import crypto
from quantum_net import transport as t
from quantum_net.results import Recorder


class CryptoTests(unittest.TestCase):
    def exchange(self, suite, corrupt_kind=None):
        client_sock, server_sock = socket.socketpair()
        client_log, server_log = io.StringIO(), io.StringIO()
        client = Recorder(client_log, "python", crypto.versions())
        server = Recorder(server_log, "python", crypto.versions())
        delivered = []

        class FaultChannel(t.Channel):
            def send(self, kind, body):
                if kind == corrupt_kind:
                    body = bytes([body[0] ^ 1]) + body[1:]
                super().send(kind, body)

        def serve():
            with server_sock:
                with server.trial(
                    "ML-KEM-768" if suite == 1 else "X25519", "exchange", "server", 0
                ) as trial:
                    channel = FaultChannel(
                        server_sock, suite, "server", t.Deadline.after(2)
                    )
                    delivered.append(crypto.Exchange(channel, trial).server())

        worker = threading.Thread(target=serve)
        worker.start()
        with client_sock:
            with client.trial(
                "ML-KEM-768" if suite == 1 else "X25519", "exchange", "client", 29
            ) as trial:
                channel = FaultChannel(
                    client_sock, suite, "client", t.Deadline.after(2)
                )
                crypto.Exchange(channel, trial).client(
                    b"Quantum-Net public test bytes."
                )
        worker.join(3)
        self.assertFalse(worker.is_alive())
        return (
            json.loads(client_log.getvalue()),
            json.loads(server_log.getvalue()),
            delivered,
        )

    def test_confirmed_exchange_and_classical_baseline(self):
        for suite in (t.ML_KEM, t.X25519):
            client, server, delivered = self.exchange(suite)
            self.assertEqual(client["outcome"], "success", client)
            self.assertEqual(server["outcome"], "success", server)
            self.assertEqual(delivered, [b"Quantum-Net public test bytes."])
            self.assertGreater(client["timings_ns"]["keygen"], 0)
            self.assertGreater(client["timings_ns"]["transport"], 0)

    def test_failed_partial_frame_keeps_transferred_bytes(self):
        # Failed trials retain actual wire sizes under docs/results.md, not only complete frames.
        hello = crypto.public_bytes(X25519PrivateKey.generate().public_key())
        wire = t.frame(t.X25519, t.HELLO, hello)
        for cut in (1, 12, len(wire) - 1):
            with self.subTest(cut=cut):
                output = io.StringIO()
                recorder = Recorder(output, "python", crypto.versions())
                reader, writer = socket.socketpair()
                with reader, writer:
                    writer.sendall(wire[:cut])
                    writer.shutdown(socket.SHUT_WR)
                    with recorder.trial("X25519", "exchange", "server", 0) as trial:
                        channel = t.Channel(
                            reader, t.X25519, "server", t.Deadline.after(1)
                        )
                        crypto.Exchange(channel, trial).server()
                record = json.loads(output.getvalue())
                self.assertEqual(record["outcome"], "failure")
                self.assertEqual(record["wire_bytes"], cut)

    def test_corrupted_ciphertext_confirmation_and_data_fail(self):
        for kind in (t.RESPONSE, t.SERVER_CONFIRM, t.CLIENT_CONFIRM, t.DATA):
            client, server, delivered = self.exchange(t.ML_KEM, kind)
            self.assertNotEqual(client["outcome"], "success")
            self.assertNotEqual(server["outcome"], "success")
            self.assertEqual(delivered, [])

    def test_signature_needs_trusted_key_and_exact_message(self):
        recorder = Recorder(io.StringIO(), "python", crypto.versions())
        with recorder.trial("ML-DSA-65", "sign", "local", 6) as trial:
            key, signature = crypto.sign(b"public", trial)
            other_key, _ = crypto.sign(b"public", trial)
            crypto.verify(b"public", signature, key, trial)
            for message, sig, expected in (
                (b"changed", signature, key),
                (b"public", signature, other_key),
                (b"public", signature[:-1] + bytes([signature[-1] ^ 1]), key),
                (b"public", signature + b"extra", key),
                (b"public", signature, key[:-1]),
            ):
                with self.assertRaises(t.ProtocolError):
                    crypto.verify(message, sig, expected, trial)
            trial.success()
        self.assertEqual(recorder.failures, 0)

    def test_repeated_nonce_and_cross_direction_rejected(self):
        left, right = X25519PrivateKey.generate(), X25519PrivateKey.generate()
        hello, response = (
            crypto.public_bytes(left.public_key()),
            crypto.public_bytes(right.public_key()),
        )
        secret = left.exchange(right.public_key())
        sender = crypto.Traffic(t.X25519, hello, response)
        receiver = crypto.Traffic(t.X25519, hello, response)
        sender.derive(secret)
        receiver.derive(secret)
        confirmation = sender.seal(1, t.CLIENT_CONFIRM, b"")
        self.assertEqual(receiver.open(1, t.CLIENT_CONFIRM, confirmation), b"")
        with self.assertRaises(t.ProtocolError):
            sender.seal(1, t.CLIENT_CONFIRM, b"")
        self.assertTrue(sender.failed)
        wrong_direction = crypto.Traffic(t.X25519, hello, response)
        wrong_direction.derive(secret)
        with self.assertRaises(InvalidTag):
            wrong_direction.open(2, t.SERVER_CONFIRM, confirmation)
        self.assertTrue(wrong_direction.failed)


if __name__ == "__main__":
    unittest.main()
