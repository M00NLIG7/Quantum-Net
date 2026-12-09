"""Explicit public-only artifacts and strict offline integrity checks."""

import hashlib
import json
from pathlib import Path
import re

from tls.contracts import ContractError, read_json, safe_path, validate

PATH = re.compile(r"^(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*$")
REPORTS = {"report.html", "report.json", "junit.xml"}
PRIVATE_MARKERS = (
    b"CLIENT_RANDOM ",
    b"CLIENT_EARLY_TRAFFIC_SECRET ",
    b"EXPORTER_SECRET ",
    b"EARLY_EXPORTER_SECRET ",
    b"CLIENT_HANDSHAKE_TRAFFIC_SECRET ",
    b"SERVER_HANDSHAKE_TRAFFIC_SECRET ",
    b"CLIENT_TRAFFIC_SECRET_",
    b"SERVER_TRAFFIC_SECRET_",
)
MAX_BYTES = 1024 * 1024 * 1024


def encoded(value):
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
    ).encode()


def public_bytes(path, data):
    if not PATH.fullmatch(path) or len(path) > 512:
        raise ContractError("invalid artifact path")
    name = Path(path).name.lower()
    if (
        name.endswith(".key")
        or "keylog" in name
        or "traffic_secret" in name
        or re.search(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", data)
        or any(marker in data for marker in PRIVATE_MARKERS)
    ):
        raise ContractError("private material is forbidden in a replay bundle")
    if len(data) > 64 * 1024 * 1024:
        raise ContractError("artifact exceeds byte bound")


class Bundle:
    def __init__(self, root, run_id):
        if not re.fullmatch(r"[0-9a-f]{32}", run_id):
            raise ContractError("invalid bundle run identity")
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=False)
        self.run_id = run_id
        self.entries = {}
        self.bytes = 0

    def put(self, relative, data, origin):
        public_bytes(relative, data)
        if (
            relative in self.entries
            or relative == "evidence.json"
            or relative in REPORTS
        ):
            raise ContractError("artifact path already reserved")
        if self.bytes + len(data) > MAX_BYTES:
            raise ContractError("bundle exceeds byte bound")
        path = safe_path(self.root, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(data)
        self.entries[relative] = {
            "path": relative,
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
            "origin": origin,
            "redaction": "public_only",
        }
        self.bytes += len(data)
        return relative

    def json(self, relative, value, origin):
        return self.put(relative, encoded(value), origin)

    def finish(self, result):
        validate("result", result)
        if result["run_id"] != self.run_id:
            raise ContractError("result identity differs from bundle")
        self.json("result.json", result, "controller")
        index = validate(
            "evidence_index",
            {
                "schema": "quantum-net.tls-evidence/v1",
                "run_id": self.run_id,
                "entries": list(self.entries.values()),
            },
        )
        with safe_path(self.root, "evidence.json").open("xb") as output:
            output.write(encoded(index))


def public_file(root, relative):
    path = safe_path(root, relative)
    if (
        not path.is_file()
        or path.stat().st_nlink != 1
        or path.stat().st_size > 64 * 1024 * 1024
    ):
        raise ContractError("artifact is not a bounded regular file")
    data = path.read_bytes()
    public_bytes(relative, data)
    return data


def verified_index(root):
    root = Path(root)
    index = validate("evidence_index", read_json(safe_path(root, "evidence.json")))
    entries = {}
    size = 0
    for entry in index["entries"]:
        relative = entry["path"]
        if relative in entries or relative == "evidence.json" or relative in REPORTS:
            raise ContractError("duplicate or reserved indexed artifact")
        data = public_file(root, relative)
        if len(data) != entry["bytes"]:
            raise ContractError("indexed artifact absent or wrong size")
        size += len(data)
        if size > MAX_BYTES or hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise ContractError("bundle size or artifact digest mismatch")
        entries[relative] = entry
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ContractError("bundle contains a symlink")
        relative = path.relative_to(root).as_posix()
        if not path.is_dir() and not path.is_file():
            raise ContractError("bundle contains a special file")
        if path.is_file() and relative in REPORTS:
            size += len(public_file(root, relative))
            if size > MAX_BYTES:
                raise ContractError("bundle exceeds byte bound")
        if (
            path.is_file()
            and relative not in entries
            and relative not in REPORTS | {"evidence.json"}
        ):
            raise ContractError("bundle contains an unindexed file")
    if "result.json" not in entries:
        raise ContractError("bundle has no indexed result")
    result = validate("result", read_json(safe_path(root, "result.json")))
    if result["run_id"] != index["run_id"]:
        raise ContractError("bundle identities disagree")
    return result, entries
