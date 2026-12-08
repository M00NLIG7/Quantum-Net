"""Research-only crypto composition; the network examples do not authenticate peers."""

from contextlib import redirect_stdout
import ctypes
import hashlib
import hmac
import importlib.metadata
import os
from pathlib import Path
import sys
import threading

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import transport as t

DOMAIN = b"Quantum-Net/v1/"
_OQS_LOCK = threading.Lock()


def load_oqs():
    with _OQS_LOCK:
        return _load_oqs()


def _load_oqs():
    if importlib.metadata.version("liboqs-python") != "0.16.0.2":
        raise RuntimeError("install pinned liboqs-python 0.16.0.2")
    prefix = Path(os.environ.get("OQS_INSTALL_PATH", "/opt/oqs"))
    library = prefix / "lib" / "liboqs.so"
    if not library.is_file():
        raise RuntimeError("preinstall liboqs 0.16.0; runtime installation is disabled")
    native = ctypes.CDLL(str(library))
    native.OQS_version.restype = ctypes.c_char_p
    if native.OQS_version() != b"0.16.0":
        raise RuntimeError("preinstalled liboqs must be 0.16.0")
    # The pinned wrapper rejects this value before any fallback subprocess starts.
    os.environ["PYOQS_VERSION"] = "runtime-install-disabled"
    os.environ["OQS_INSTALL_PATH"] = str(prefix)
    # The wrapper captures stdout for diagnostics on import; reserve stdout for JSONL.
    with redirect_stdout(sys.stderr):
        import oqs
    if oqs.oqs_version() != "0.16.0":
        raise RuntimeError("loader selected a different liboqs version")
    return oqs


def versions():
    import platform

    return {
        "python": platform.python_version(),
        "liboqs": "0.16.0",
        "liboqs-python": importlib.metadata.version("liboqs-python"),
        "cryptography": importlib.metadata.version("cryptography"),
    }


def public_bytes(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class Traffic:
    def __init__(self, suite, hello, response):
        self.suite = suite
        self.transcript = hashlib.sha256(
            t.frame(suite, t.HELLO, hello) + t.frame(suite, t.RESPONSE, response)
        ).digest()
        self.keys = {}
        self.counters = {1: 0, 2: 0}
        self.failed = False

    def derive(self, secret):
        if self.keys:
            raise t.ProtocolError("traffic keys already derived")
        for direction, label in ((1, b"client"), (2, b"server")):
            self.keys[direction] = AESGCM(
                HKDF(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=self.transcript,
                    info=DOMAIN + label,
                ).derive(secret)
            )

    def _parameters(self, direction, kind, size):
        expected = {1: (t.CLIENT_CONFIRM, t.DATA), 2: (t.SERVER_CONFIRM, t.RECEIPT)}
        if self.failed or direction not in self.counters:
            raise t.ProtocolError("failed traffic state or invalid direction")
        counter = self.counters[direction]
        if counter >= 2 or expected[direction][counter] != kind:
            self.failed = True
            raise t.ProtocolError("nonce reuse or illegal encrypted message order")
        aad = DOMAIN + self.transcript + t.header(self.suite, kind, size)
        self.counters[direction] += 1
        return t.nonce(direction, counter), aad

    def seal(self, direction, kind, plaintext):
        try:
            iv, aad = self._parameters(direction, kind, len(plaintext) + 16)
            return self.keys[direction].encrypt(iv, plaintext, aad)
        except BaseException:
            self.failed = True
            raise

    def open(self, direction, kind, ciphertext):
        try:
            iv, aad = self._parameters(direction, kind, len(ciphertext))
            return self.keys[direction].decrypt(iv, ciphertext, aad)
        except BaseException:
            self.failed = True
            raise


class Exchange:
    def __init__(self, channel, trial):
        self.channel, self.trial = channel, trial

    def send(self, kind, body):
        before = self.channel.wire_bytes
        try:
            with self.trial.measure("transport"):
                self.channel.send(kind, body)
        finally:
            self.trial.record["wire_bytes"] += self.channel.wire_bytes - before

    def receive(self, kind):
        before = self.channel.wire_bytes
        try:
            with self.trial.measure("transport"):
                return self.channel.receive(kind)
        finally:
            self.trial.record["wire_bytes"] += self.channel.wire_bytes - before

    def finish_client(self, secret, hello, response, payload):
        traffic = Traffic(self.channel.suite, hello, response)
        traffic.derive(secret)
        self.channel.deadline.remaining()
        traffic.open(2, t.SERVER_CONFIRM, self.receive(t.SERVER_CONFIRM))
        self.send(t.CLIENT_CONFIRM, traffic.seal(1, t.CLIENT_CONFIRM, b""))
        self.send(t.DATA, traffic.seal(1, t.DATA, payload))
        receipt = traffic.open(2, t.RECEIPT, self.receive(t.RECEIPT))
        if not hmac.compare_digest(receipt, hashlib.sha256(payload).digest()):
            raise t.ProtocolError("receipt does not match application payload")
        self.channel.deadline.remaining()
        if not self.channel.complete:
            raise t.ProtocolError("incomplete exchange")
        self.trial.success()

    def finish_server(self, secret, hello, response):
        traffic = Traffic(self.channel.suite, hello, response)
        traffic.derive(secret)
        self.channel.deadline.remaining()
        self.send(t.SERVER_CONFIRM, traffic.seal(2, t.SERVER_CONFIRM, b""))
        traffic.open(1, t.CLIENT_CONFIRM, self.receive(t.CLIENT_CONFIRM))
        payload = traffic.open(1, t.DATA, self.receive(t.DATA))
        self.trial.record["payload_bytes"] = len(payload)
        self.send(
            t.RECEIPT, traffic.seal(2, t.RECEIPT, hashlib.sha256(payload).digest())
        )
        self.channel.deadline.remaining()
        if not self.channel.complete:
            raise t.ProtocolError("incomplete exchange")
        self.trial.success()
        return payload

    def client(self, payload):
        if len(payload) > t.MAX_PAYLOAD:
            raise ValueError("application payload exceeds 1 MiB")
        if self.channel.suite == t.ML_KEM:
            oqs = load_oqs()
            with oqs.KeyEncapsulation("ML-KEM-768") as key:
                with self.trial.measure("keygen"):
                    hello = key.generate_keypair()
                self.send(t.HELLO, hello)
                response = self.receive(t.RESPONSE)
                with self.trial.measure("decapsulation"):
                    secret = key.decap_secret(response)
                self.finish_client(secret, hello, response, payload)
        else:
            with self.trial.measure("keygen"):
                key = x25519.X25519PrivateKey.generate()
                hello = public_bytes(key.public_key())
            self.send(t.HELLO, hello)
            response = self.receive(t.RESPONSE)
            with self.trial.measure("decapsulation"):
                secret = key.exchange(
                    x25519.X25519PublicKey.from_public_bytes(response)
                )
            self.finish_client(secret, hello, response, payload)

    def server(self):
        hello = self.receive(t.HELLO)
        if self.channel.suite == t.ML_KEM:
            oqs = load_oqs()
            with oqs.KeyEncapsulation("ML-KEM-768") as key:
                with self.trial.measure("encapsulation"):
                    response, secret = key.encap_secret(hello)
        else:
            with self.trial.measure("keygen"):
                key = x25519.X25519PrivateKey.generate()
                response = public_bytes(key.public_key())
            with self.trial.measure("encapsulation"):
                secret = key.exchange(x25519.X25519PublicKey.from_public_bytes(hello))
        self.send(t.RESPONSE, response)
        return self.finish_server(secret, hello, response)


def sign(message, trial):
    encoded_message = t.frame(t.ML_DSA, t.MESSAGE, message)
    oqs = load_oqs()
    with oqs.Signature("ML-DSA-65") as signer:
        with trial.measure("keygen"):
            trusted_key = signer.generate_keypair()
        with trial.measure("sign"):
            signature = signer.sign(encoded_message)
    return trusted_key, t.frame(t.ML_DSA, t.SIGNATURE, signature)


def verify(message, signature_frame, trusted_key, trial):
    if len(trusted_key) != 1952:
        raise t.ProtocolError("trusted ML-DSA-65 public key must be exactly 1952 bytes")
    suite, kind, size = t.parse_header(signature_frame[: t.HEADER.size])
    if (suite, kind) != (t.ML_DSA, t.SIGNATURE) or len(
        signature_frame
    ) != t.HEADER.size + size:
        raise t.ProtocolError("invalid detached signature frame")
    encoded_message = t.frame(t.ML_DSA, t.MESSAGE, message)
    oqs = load_oqs()
    with oqs.Signature("ML-DSA-65") as verifier:
        with trial.measure("verify"):
            valid = verifier.verify(
                encoded_message, signature_frame[t.HEADER.size :], trusted_key
            )
    if not valid:
        raise t.ProtocolError("signature verification failed")
