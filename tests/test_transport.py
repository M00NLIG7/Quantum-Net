"""The overhaul contract owns bounded framing, order and whole-exchange deadlines."""

from contextlib import contextmanager
import json
from pathlib import Path
import socket
import struct
import threading
import time
import unittest
from unittest.mock import patch

from quantum_net import transport as t

FIXTURE = json.loads(
    (Path(__file__).parents[1] / "fixtures/transport.json").read_text()
)


class ObservedSocket:
    def __init__(self, sock, split, consumed):
        self.sock, self.split, self.consumed = sock, split, consumed
        self.total = 0

    def settimeout(self, timeout):
        self.sock.settimeout(timeout)

    def recv(self, size):
        data = self.sock.recv(size)
        self.total += len(data)
        if self.total == self.split:
            self.consumed.set()
        return data


class TransportTests(unittest.TestCase):
    def test_every_record_split(self):
        records = [
            (t.ML_KEM, t.HELLO, "kem_public_hex"),
            (t.ML_KEM, t.RESPONSE, "kem_ciphertext_hex"),
            (t.ML_DSA, t.SIGNATURE, "signature_hex"),
        ]
        for suite, kind, field in records:
            body = bytes.fromhex(FIXTURE[field])
            wire = t.frame(suite, kind, body)
            for split in range(1, len(wire)):
                consumed = threading.Event()
                output = []
                with self.socket_pair() as pair:
                    reader, writer = pair
                    observed = ObservedSocket(reader, split, consumed)

                    def read():
                        try:
                            output.append(
                                t.receive(observed, suite, kind, t.Deadline.after(10))
                            )
                        except BaseException as exc:
                            output.append(exc)

                    worker = threading.Thread(target=read)
                    worker.start()
                    writer.sendall(wire[:split])
                    prefix_read = consumed.wait(2)
                    writer.sendall(wire[split:])
                    worker.join(2)
                    self.assertFalse(worker.is_alive())
                    self.assertTrue(prefix_read, (field, split))
                    self.assertEqual(output, [body], (field, split))

    @staticmethod
    @contextmanager
    def socket_pair():
        reader, writer = socket.socketpair()
        with reader, writer:
            yield reader, writer

    def test_coalesced_records_and_eof(self):
        body = bytes.fromhex(FIXTURE["kem_public_hex"])
        wire = t.frame(t.ML_KEM, t.HELLO, body)
        with self.socket_pair() as (reader, writer):
            writer.sendall(wire + wire)
            writer.shutdown(socket.SHUT_WR)
            for _ in range(2):
                self.assertEqual(
                    t.receive(reader, t.ML_KEM, t.HELLO, t.Deadline.after(1)), body
                )
            with self.assertRaisesRegex(t.ProtocolError, "EOF"):
                t.receive(reader, t.ML_KEM, t.HELLO, t.Deadline.after(1))
        for cut in (1, 11, 12, len(wire) - 1):
            with self.socket_pair() as (reader, writer):
                writer.sendall(wire[:cut])
                writer.shutdown(socket.SHUT_WR)
                with self.assertRaisesRegex(t.ProtocolError, "EOF"):
                    t.receive(reader, t.ML_KEM, t.HELLO, t.Deadline.after(1))

    def test_header_domain_and_limits(self):
        for version in range(256):
            wire = struct.pack(">4sBBHI", b"QNET", version, 1, 1, 1184)
            if version == 1:
                self.assertEqual(t.parse_header(wire), (1, 1, 1184))
            else:
                with self.assertRaises(t.ProtocolError):
                    t.parse_header(wire)
        for suite in range(65536):
            if suite not in (1, 2, 3):
                self.assertFalse(t.valid_length(suite, 1, 1184))
        for kind in range(256):
            if kind not in range(1, 7):
                self.assertFalse(t.valid_length(1, kind, 16))
        for size in (0, 15, (1 << 20) + 17, 2**32 - 1):
            with self.assertRaises(t.ProtocolError):
                t.parse_header(struct.pack(">4sBBHI", b"QNET", 1, 5, 1, size))
        for size in (16, (1 << 20) + 16):
            self.assertEqual(
                t.parse_header(struct.pack(">4sBBHI", b"QNET", 1, 5, 1, size)),
                (1, 5, size),
            )
        with self.socket_pair() as (reader, writer):
            writer.sendall(struct.pack(">4sBBHI", b"QNET", 1, 1, 1, 2**32 - 1))
            with self.assertRaises(t.ProtocolError):
                t.receive(reader, 1, 1, t.Deadline.after(1))

    def test_stalled_and_trickling_peer(self):
        for trickle in (False, True):
            with self.socket_pair() as (reader, writer):
                started = threading.Event()
                finished = threading.Event()
                errors = []

                def read():
                    deadline = t.Deadline.after(0.12)
                    started.set()
                    try:
                        t.read_exact(reader, 1184, deadline)
                    except BaseException as exc:
                        errors.append(exc)
                    finally:
                        finished.set()

                worker = threading.Thread(target=read)
                worker.start()
                self.assertTrue(started.wait(1))
                if trickle:
                    # Paced traffic is the stimulus; readiness comes from the event above.
                    for _ in range(20):
                        if finished.wait(0.025):
                            break
                        writer.sendall(b"Q")
                self.assertTrue(finished.wait(1))
                worker.join()
                self.assertEqual(len(errors), 1)
                self.assertIsInstance(errors[0], t.ExchangeTimeout)

    def test_exact_attempts_and_send_failure(self):
        calls = []
        real_socket = socket.socket

        class RefusedSocket(real_socket):
            def connect(self, address):
                calls.append(address)
                raise ConnectionRefusedError("controlled failed connect")

        with patch.object(t.socket, "socket", RefusedSocket):
            with self.assertRaises(ConnectionError):
                t.connect("127.0.0.1", 65432, 5, t.Deadline.after(1))
        self.assertEqual(calls, [("127.0.0.1", 65432)] * 5)
        with self.socket_pair() as (reader, writer):
            reader.close()
            channel = t.Channel(writer, 1, "client", t.Deadline.after(1))
            with self.assertRaises(OSError):
                channel.send(t.HELLO, bytes.fromhex(FIXTURE["kem_public_hex"]))
            self.assertFalse(channel.complete)
            with self.assertRaises(t.ProtocolError):
                channel.send(t.HELLO, bytes.fromhex(FIXTURE["kem_public_hex"]))

    def test_all_state_action_pairs(self):
        # docs/protocol.md's six ordered messages, with each endpoint's permitted action.
        permitted = {
            ("client", 1, 1, True),
            ("client", 2, 2, False),
            ("client", 3, 3, False),
            ("client", 4, 4, True),
            ("client", 5, 5, True),
            ("client", 6, 6, False),
            ("server", 1, 1, False),
            ("server", 2, 2, True),
            ("server", 3, 3, True),
            ("server", 4, 4, False),
            ("server", 5, 5, False),
            ("server", 6, 6, True),
        }
        for role in ("client", "server"):
            for state in range(1, 8):
                for kind in range(256):
                    for sending in (False, True):
                        for failed in (False, True):
                            channel = t.Channel(None, 1, role, t.Deadline.after(1))
                            channel.step, channel.failed = state, failed
                            allowed = (
                                not failed and (role, state, kind, sending) in permitted
                            )
                            if allowed:
                                channel._check(kind, sending)
                            else:
                                with self.assertRaises(t.ProtocolError):
                                    channel._check(kind, sending)
                                self.assertTrue(channel.failed)
                                self.assertFalse(channel.complete)

    def test_nonce_domain(self):
        seen = set()
        for direction in (1, 2):
            for counter in range(65536):
                value = t.nonce(direction, counter)
                self.assertEqual(len(value), 12)
                self.assertNotIn(value, seen)
                seen.add(value)
        self.assertEqual(t.nonce(2, 2**64 - 1), b"\x00\x00\x00\x02" + b"\xff" * 8)
        for direction, counter in ((0, 0), (3, 0), (1, -1), (2, 2**64)):
            with self.assertRaises(t.ProtocolError):
                t.nonce(direction, counter)

    def test_configuration(self):
        self.assertEqual(t.endpoint("127.0.0.1", 65432), ("127.0.0.1", 65432))
        for host, port in (("localhost", 1), ("127.0.0.1", 0), ("127.0.0.1", 65536)):
            with self.assertRaises(ValueError):
                t.endpoint(host, port)
        for timeout in (0, -1, float("nan"), float("inf"), 301):
            with self.assertRaises(ValueError):
                t.Deadline.after(timeout)
        with self.assertRaises(t.ExchangeTimeout):
            t.Deadline(time.monotonic() - 1).remaining()


if __name__ == "__main__":
    unittest.main()
