"""Closed TLS contracts and non-executable, run-owned scenario controls."""

from functools import lru_cache
import hashlib
import json
import math
from pathlib import Path, PurePosixPath

import fastjsonschema

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schemas/tls-v1.json"
PROFILES = {
    "baseline": (1500, None, 0, 0, None),
    "fragmented": (1280, 512, 0, 0, None),
    "delay": (1500, None, 20, 0, None),
    "loss-1": (1500, None, 0, 1, 1),
    "loss-100": (1500, None, 0, 100, None),
}


class ContractError(ValueError):
    pass


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ContractError("duplicate JSON field: " + name)
        result[name] = value
    return result


def decode(data):
    try:
        return json.loads(
            data,
            object_pairs_hook=unique_object,
            parse_constant=bad_constant,
            parse_float=finite_float,
        )
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ContractError("invalid JSON") from error


def finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ContractError("non-finite JSON number")
    return number


def bad_constant(value):
    raise ContractError("non-finite JSON number: " + value)


def read_json(path, limit=64 * 1024 * 1024):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ContractError("JSON input absent, linked or over its size limit")
    return decode(path.read_bytes())


@lru_cache(maxsize=16)
def validator(kind):
    schema = read_json(SCHEMA)
    if kind not in schema["definitions"]:
        raise ContractError("unknown contract")
    return fastjsonschema.compile(
        {
            "$schema": schema["$schema"],
            "definitions": schema["definitions"],
            "$ref": "#/definitions/" + kind,
        }
    )


def validate(kind, value):
    try:
        validator(kind)(value)
    except fastjsonschema.JsonSchemaException as error:
        raise ContractError(str(error)) from error
    return value


def safe_path(root, relative):
    path = PurePosixPath(relative)
    if (
        path.is_absolute()
        or not path.parts
        or any(part in (".", "..") for part in path.parts)
    ):
        raise ContractError("path must stay inside its bundle")
    current = Path(root)
    if current.is_symlink():
        raise ContractError("bundle root must not be a symlink")
    for part in path.parts:
        current /= part
        if current.is_symlink():
            raise ContractError("bundle paths must not use symlinks")
    return current


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def validate_scenario(value):
    validate("scenario", value)
    names = set()
    for case in value["cases"]:
        if case["id"] in names:
            raise ContractError("duplicate case ID")
        names.add(case["id"])
        if not case["purpose"].strip() or not case["intent"].strip():
            raise ContractError("each case needs its purpose and source intent")
        network = case["network"]
        actual = tuple(
            network[key] for key in ("mtu", "mss", "delay_ms", "loss_percent", "seed")
        )
        if actual != PROFILES[network["profile"]]:
            raise ContractError(
                "network controls do not match the named bounded profile"
            )
        if network["capture"] and (
            network["profile"] != "fragmented"
            or case["client"] == "tlsfuzzer"
            or case["expected"]["handshake"] != "established"
        ):
            raise ContractError(
                "capture requires native fragmented-profile established-flow coverage"
            )
        capabilities = set()
        if network["profile"] != "baseline":
            capabilities.add("NET_ADMIN")
        if network["capture"]:
            capabilities.add("NET_RAW")
        if set(network["capabilities"]) != capabilities:
            raise ContractError(
                "capabilities exceed or omit the profile's requirements"
            )
        if network["profile"] == "fragmented" and not network["capture"]:
            raise ContractError("fragmentation requires packet evidence")
        if network["profile"] == "loss-100" and case["deadline_seconds"] != 2:
            raise ContractError("total loss requires a two-second transport deadline")
        if network["profile"] == "loss-1" and case["required"]:
            raise ContractError(
                "one-percent loss is diagnostic, not a success-rate gate"
            )
        if case["client_initial_share"] == "x25519_only" and not (
            case["client"] == "openssl" and case["client_groups"] == [4588, 29]
        ):
            raise ContractError(
                "independent initial-share control requires the OpenSSL fixture"
            )
        p256 = 23 in case["client_groups"] or 23 in case["server_groups"]
        diagnostic = (
            case["family"] == "hrr"
            and case["client"] == "go"
            and case["client_groups"] == [4588, 23]
            and case["server_groups"] == [23]
            and case["policy"] is None
            and case["expected"]["groups"] == [23]
            and case["expected"]["hrr"] is True
        )
        if p256 and not diagnostic:
            raise ContractError("P-256 is restricted to the labeled Go HRR diagnostic")
        if case["policy"] == "classical_only" and (
            case["client_groups"] != [29] or case["server_groups"] != [29]
        ):
            raise ContractError("classical-only policy constrains both peers to X25519")
        if (
            case["trust"] == "wrong_ca"
            and case["server_name"] != "server.pilot.invalid"
        ):
            raise ContractError(
                "trust and DNS rejection controls must remain independent"
            )
        if case["client"] == "tlsfuzzer":
            if case["upstream"] is None or case["family"] not in ("malformed", "hrr"):
                raise ContractError("upstream probes need their pinned conversation")
            if case["policy"] is not None or case["expected"]["trust"] != "not_checked":
                raise ContractError(
                    "upstream probes do not verify native client identity policy"
                )
            if case["client_groups"] != [4588] or case["server_groups"] != [4588]:
                raise ContractError("selected upstream coverage is X25519MLKEM768 only")
        elif case["upstream"] is not None:
            raise ContractError("native adapter cases cannot supply a probe command")
        elif (
            case["policy"] is None
            and not diagnostic
            and case["expected"]["handshake"] == "established"
        ):
            raise ContractError("native connection success requires an explicit policy")
        expected = case["expected"]
        if expected["handshake"] != "established" and case["policy"] is not None:
            raise ContractError(
                "rejection and timeout controls do not grant a connection-policy pass"
            )
        if expected["handshake"] == "established" and case["client"] != "tlsfuzzer":
            if (
                expected["trust"] != "verified"
                or expected["application"] != "verified"
                or not expected["groups"]
            ):
                raise ContractError(
                    "native success requires trust, data and a known group"
                )
        if expected["handshake"] == "timeout" and network["profile"] != "loss-100":
            raise ContractError("expected transport timeout belongs to total loss")
        if case["client"] != "tlsfuzzer" and expected["handshake"] == "rejected":
            controls = {
                "unknown_ca": case["trust"] == "wrong_ca",
                "hostname_mismatch": case["server_name"] == "wrong.pilot.invalid",
                "tls_rejected": not set(case["client_groups"])
                & set(case["server_groups"]),
            }
            if (
                not controls.get(expected["reason"], False)
                or expected["application"] != "not_sent"
            ):
                raise ContractError(
                    "rejection requires its exact isolated cause before application data"
                )
    positions = {case["id"]: index for index, case in enumerate(value["cases"])}
    for index, case in enumerate(value["cases"]):
        baseline = case["baseline"]
        if baseline is not None:
            if baseline not in positions or positions[baseline] >= index:
                raise ContractError(
                    "a comparison baseline must be an earlier scheduled case"
                )
            original = value["cases"][positions[baseline]]
            if (original["client"], original["server"]) != (
                case["client"],
                case["server"],
            ):
                raise ContractError(
                    "configuration comparisons must keep the endpoint pairing"
                )
    return value


def load_scenario(path, root=ROOT):
    value = validate_scenario(read_json(path, 1024 * 1024))
    for key in ("fixture", "lock"):
        item = value[key]
        source = safe_path(root, item["path"])
        if not source.is_file() or sha256_file(source) != item["sha256"]:
            raise ContractError(key + " identity does not match")
        if key == "fixture" and source.stat().st_size != item["bytes"]:
            raise ContractError("fixture byte count does not match")
    return value
