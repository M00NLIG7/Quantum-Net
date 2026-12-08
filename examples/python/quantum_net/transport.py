"""The version-one wire format and finite, deadline-bound socket transport."""

import ipaddress
import math
import socket
import struct
import time
from dataclasses import dataclass

MAGIC = b"QNET"
VERSION = 1
HEADER = struct.Struct(">4sBBHI")
MAX_PAYLOAD = 1 << 20
ML_KEM = 1
X25519 = 2
ML_DSA = 3
HELLO, RESPONSE, SERVER_CONFIRM, CLIENT_CONFIRM, DATA, RECEIPT = range(1, 7)
SIGNATURE, MESSAGE = 7, 8


class ProtocolError(ValueError):
    pass


class ExchangeTimeout(TimeoutError):
    pass


def valid_length(suite: int, kind: int, size: int) -> bool:
    if suite in (ML_KEM, X25519):
        if kind == HELLO:
            return size == (1184 if suite == ML_KEM else 32)
        if kind == RESPONSE:
            return size == (1088 if suite == ML_KEM else 32)
        if kind in (SERVER_CONFIRM, CLIENT_CONFIRM):
            return size == 16
        if kind == DATA:
            return 16 <= size <= MAX_PAYLOAD + 16
        if kind == RECEIPT:
            return size == 48
    elif suite == ML_DSA:
        if kind == SIGNATURE:
            return size == 3309
        if kind == MESSAGE:
            return 0 <= size <= MAX_PAYLOAD
    return False


def header(suite: int, kind: int, size: int) -> bytes:
    if not valid_length(suite, kind, size):
        raise ProtocolError("invalid algorithm, message type or length")
    return HEADER.pack(MAGIC, VERSION, kind, suite, size)


def parse_header(raw: bytes) -> tuple[int, int, int]:
    if len(raw) != HEADER.size:
        raise ProtocolError("truncated header")
    magic, version, kind, suite, size = HEADER.unpack(raw)
    if magic != MAGIC or version != VERSION:
        raise ProtocolError("unknown wire format or version")
    if not valid_length(suite, kind, size):
        raise ProtocolError("invalid algorithm, message type or length")
    return suite, kind, size


def frame(suite: int, kind: int, body: bytes) -> bytes:
    return header(suite, kind, len(body)) + body


def nonce(direction: int, counter: int) -> bytes:
    if direction not in (1, 2) or not 0 <= counter < 2**64:
        raise ProtocolError("invalid nonce direction or exhausted counter")
    return direction.to_bytes(4, "big") + counter.to_bytes(8, "big")


@dataclass(frozen=True)
class Deadline:
    expires: float

    @classmethod
    def after(cls, seconds: float) -> "Deadline":
        if not math.isfinite(seconds) or not 0 < seconds <= 300:
            raise ValueError("timeout must be finite and in (0, 300] seconds")
        return cls(time.monotonic() + seconds)

    def remaining(self) -> float:
        left = self.expires - time.monotonic()
        if left <= 0:
            raise ExchangeTimeout("whole-exchange deadline exceeded")
        return left


def read_exact(
    sock: socket.socket, size: int, deadline: Deadline, on_transfer=None
) -> bytes:
    if not 0 <= size <= MAX_PAYLOAD + 16:
        raise ProtocolError("read exceeds maximum frame body")
    result = bytearray()
    while len(result) < size:
        sock.settimeout(deadline.remaining())
        try:
            chunk = sock.recv(size - len(result))
        except TimeoutError as exc:
            raise ExchangeTimeout("whole-exchange deadline exceeded") from exc
        if on_transfer is not None:
            on_transfer(len(chunk))
        deadline.remaining()
        if not chunk:
            raise ProtocolError("EOF before complete record")
        result.extend(chunk)
    return bytes(result)


def receive(
    sock: socket.socket, suite: int, kind: int, deadline: Deadline, on_transfer=None
) -> bytes:
    actual_suite, actual_kind, size = parse_header(
        read_exact(sock, HEADER.size, deadline, on_transfer)
    )
    if (actual_suite, actual_kind) != (suite, kind):
        raise ProtocolError("unexpected algorithm or message order")
    return read_exact(sock, size, deadline, on_transfer)


def send(
    sock: socket.socket,
    suite: int,
    kind: int,
    body: bytes,
    deadline: Deadline,
    on_transfer=None,
) -> None:
    wire = frame(suite, kind, body)
    offset = 0
    while offset < len(wire):
        sock.settimeout(deadline.remaining())
        try:
            sent = sock.send(memoryview(wire)[offset:])
        except TimeoutError as exc:
            raise ExchangeTimeout("whole-exchange deadline exceeded") from exc
        if sent == 0:
            raise ProtocolError("zero-byte socket write")
        offset += sent
        if on_transfer is not None:
            on_transfer(sent)
        deadline.remaining()


def endpoint(host: str, port: int) -> tuple[str, int]:
    # Numeric IPv4 keeps name resolution outside the exchange deadline contract.
    address = str(ipaddress.IPv4Address(host))
    if not 1 <= port <= 65535:
        raise ValueError("port must be in [1, 65535]")
    return address, port


def connect(host: str, port: int, attempts: int, deadline: Deadline) -> socket.socket:
    address = endpoint(host, port)
    if not 1 <= attempts <= 100:
        raise ValueError("attempts must be in [1, 100]")
    last_error = None
    for _ in range(attempts):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(deadline.remaining())
            sock.connect(address)
            deadline.remaining()
            return sock
        except TimeoutError as exc:
            sock.close()
            raise ExchangeTimeout("whole-exchange deadline exceeded") from exc
        except OSError as exc:
            sock.close()
            last_error = exc
        except BaseException:
            sock.close()
            raise
    raise ConnectionError(
        f"connection failed after {attempts} attempts"
    ) from last_error


class Channel:
    """One ordered exchange; any error permanently closes the protocol state."""

    CLIENT_SENDS = frozenset((HELLO, CLIENT_CONFIRM, DATA))

    def __init__(self, sock: socket.socket, suite: int, role: str, deadline: Deadline):
        if suite not in (ML_KEM, X25519) or role not in ("client", "server"):
            raise ValueError("invalid channel suite or role")
        self.sock = sock
        self.suite = suite
        self.role = role
        self.deadline = deadline
        self.wire_bytes = 0
        self.step = HELLO
        self.failed = False

    def _record_transfer(self, size: int) -> None:
        self.wire_bytes += size

    def _check(self, kind: int, sending: bool) -> None:
        client_sends = kind in self.CLIENT_SENDS
        expected_send = client_sends == (self.role == "client")
        if (
            self.failed
            or self.step != kind
            or kind > RECEIPT
            or sending != expected_send
        ):
            self.failed = True
            raise ProtocolError("illegal exchange transition")

    def send(self, kind: int, body: bytes) -> None:
        self._check(kind, True)
        try:
            send(
                self.sock, self.suite, kind, body, self.deadline, self._record_transfer
            )
        except BaseException:
            self.failed = True
            raise
        self.step += 1

    def receive(self, kind: int) -> bytes:
        self._check(kind, False)
        try:
            body = receive(
                self.sock, self.suite, kind, self.deadline, self._record_transfer
            )
        except BaseException:
            self.failed = True
            raise
        self.step += 1
        return body

    @property
    def complete(self) -> bool:
        return not self.failed and self.step == RECEIPT + 1
