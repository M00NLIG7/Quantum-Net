"""Reconstruct policy outcomes from indexed observations, never from report totals."""

from pathlib import Path
import hashlib
import ssl

from tls.bundle import verified_index
from tls.capture import capture_evidence
from tls.contracts import (
    ContractError,
    load_scenario,
    read_json,
    safe_path,
    sha256_file,
    validate,
)
from tls.network import check_network_evidence
from tls.observations import native_observation, parse_events, upstream_observation
from tls.resources import cleanup_receipt
from tls.upstream import probe_report
from tls.verdicts import (
    account,
    blank_observation,
    exit_code,
    final_cleanup_outcomes,
    judge,
)

META_FIELDS = {
    "schema",
    "attempted",
    "state",
    "harness_error",
    "unsupported",
    "cancelled",
    "setup_ms",
}


def replay_record(original, current):
    value = {
        "original": original,
        "image_identity_changed": original["image"]["id"] != current["image"]["id"],
        "binary_identities_changed": sorted(
            name
            for name in current["adapters"]
            if original["adapters"][name]["binary_sha256"]
            != current["adapters"][name]["binary_sha256"]
        ),
    }
    validate("replay_record", value)
    if (
        original["source_commit"] != current["source_commit"]
        or original["manifest_sha256"] != current["manifest_sha256"]
        or original["image"]["architecture"] != current["image"]["architecture"]
        or original["run_id"] == current["run_id"]
    ):
        raise ContractError("replay identities disagree with the resolved run")
    if any(item is None for item in original["image"].values()) or any(
        adapter["binary_sha256"] is None or adapter["version"] is None
        for adapter in original["adapters"].values()
    ):
        raise ContractError("replay original lacks required provenance")
    return value


def receipt(value):
    if (
        not isinstance(value, dict)
        or set(value) != META_FIELDS
        or value["schema"] != "quantum-net.tls-execution/v1"
    ):
        raise ContractError("invalid execution receipt")
    if any(
        type(value[key]) is not bool
        for key in ("attempted", "unsupported", "cancelled")
    ):
        raise ContractError("invalid execution flags")
    if value["state"] not in ("not_started", "terminal", "missing") or value[
        "attempted"
    ] != (value["state"] != "not_started"):
        raise ContractError("inconsistent execution state")
    if value["harness_error"] is not None and not isinstance(
        value["harness_error"], str
    ):
        raise ContractError("invalid execution error")
    if value["setup_ms"] is not None and (
        type(value["setup_ms"]) not in (int, float) or value["setup_ms"] < 0
    ):
        raise ContractError("invalid setup duration")
    return value


def evaluate(root, case, trial, run_id, entries, fixture_sha256):
    prefix = f"cases/{case['id']}/{trial}/"

    def data(name, origin):
        relative = prefix + name
        if relative not in entries or entries[relative]["origin"] != origin:
            raise ContractError(
                "required trial evidence is absent or has the wrong origin"
            )
        return safe_path(root, relative)

    meta = receipt(read_json(data("execution.json", "controller")))
    cleanup = cleanup_receipt(read_json(data("cleanup.json", "cleanup")), run_id)
    observed = blank_observation("not_started" if not meta["attempted"] else "unknown")
    timing = {
        "setup_ms": meta["setup_ms"],
        "connect_ms": None,
        "handshake_ms": None,
        "application_ms": None,
    }
    if (
        meta["state"] == "terminal"
        and not meta["harness_error"]
        and not meta["cancelled"]
    ):
        statuses = read_json(data("exits.json", "controller"))
        expected_roles = {
            "server",
            "probe" if case["client"] == "tlsfuzzer" else "client",
        } | ({"capture"} if case["network"]["capture"] else set())
        if (
            not isinstance(statuses, dict)
            or set(statuses) != expected_roles
            or any(type(value) is not int for value in statuses.values())
        ):
            raise ContractError("invalid process exit evidence")
        server = parse_events(
            data("server.jsonl", "server").read_bytes(),
            run_id,
            case["id"],
            trial,
            "server",
        )
        if server[-1]["content"]["exit"] != statuses["server"] or statuses[
            "server"
        ] not in (0, 1):
            raise ContractError("server exit evidence conflicts")
        if case["client"] == "tlsfuzzer":
            report = probe_report(
                data("probe.txt", "client").read_bytes(),
                case["upstream"]["probe"],
                statuses["probe"],
            )
            observed, phases = upstream_observation(case, server, report)
        else:
            client = parse_events(
                data("client.jsonl", "client").read_bytes(),
                run_id,
                case["id"],
                trial,
                "client",
            )
            if client[-1]["content"]["exit"] != statuses["client"] or statuses[
                "client"
            ] not in (0, 1):
                raise ContractError("client exit evidence conflicts")
            for records in (client, server):
                connections = sum(record["kind"] == "handshake" for record in records)
                if (
                    records[-1]["content"]["connections"] != connections
                    or connections > 1
                    or any(
                        record["content"].get("connection", 0) != 0
                        for record in records
                    )
                ):
                    raise ContractError("native connection evidence conflicts")
            observed, phases = native_observation(case, client, server, fixture_sha256)
        timing.update(phases)
        check_network_evidence(
            case["network"],
            read_json(data("network-before.json", "network")),
            read_json(data("network-after.json", "network")),
            observed,
        )
        if case["network"]["capture"]:
            capture_evidence(
                data("capture.pcap", "network").read_bytes(),
                data("capture.stderr.txt", "network").read_bytes(),
                statuses["capture"],
                observed,
            )
    if meta["state"] == "missing" and not meta["harness_error"]:
        raise ContractError("missing execution lacks an evidence error")
    verdict, reason = judge(
        case,
        observed,
        fixture_sha256,
        harness_error=meta["harness_error"],
        unsupported=meta["unsupported"],
        cancelled=meta["cancelled"],
        cleanup_complete=cleanup["complete"],
    )
    row = {
        key: case[key]
        for key in ("family", "required", "client", "server", "policy", "expected")
    }
    row.update(
        case_id=case["id"],
        trial=trial,
        state=meta["state"],
        attempted=meta["attempted"],
        observed=observed,
        verdict=verdict,
        reason=reason,
        detail=reason.replace("_", " "),
        timing=timing,
        evidence=sorted(name for name in entries if name.startswith(prefix)),
        cleanup_complete=cleanup["complete"],
    )
    return validate("case_result", row), cleanup["resources"]


def reconstruct(root):
    try:
        return _reconstruct(root)
    except (KeyError, IndexError, TypeError, AttributeError) as error:
        raise ContractError("invalid indexed evidence structure") from error


def _reconstruct(root):
    root = Path(root)
    stored, entries = verified_index(root)
    for name in ("manifest.json",):
        if name not in entries or entries[name]["origin"] != "manifest":
            raise ContractError("resolved manifest is not indexed")
    manifest = load_scenario(safe_path(root, "manifest.json"), root=root)
    if (
        manifest != stored["manifest"]
        or sha256_file(root / "manifest.json") != stored["manifest_sha256"]
    ):
        raise ContractError("resolved manifest differs from result")
    if stored["lock_sha256"] != manifest["lock"]["sha256"]:
        raise ContractError("result lock identity differs")
    for key in ("fixture", "lock"):
        if manifest[key]["path"] not in entries:
            raise ContractError("required resolved input is not indexed")
    if stored["setup_error"] is None:
        if "build.json" not in entries or "trust.json" not in entries:
            raise ContractError("successful setup lacks build or public trust evidence")
        build = read_json(safe_path(root, "build.json"))
        trust = read_json(safe_path(root, "trust.json"))
        if (
            build["actual_binaries"] != build["binaries"]
            or build["actual_libraries"] != build["library_sha256"]
            or build["actual_descriptions"] != build["descriptions"]
        ):
            raise ContractError("build and runtime identities disagree")
        if (
            trust["schema"] != "quantum-net.tls-trust/v1"
            or trust["server_name"] != "server.pilot.invalid"
            or trust["authentication"] != "classical-ecdsa-p256"
            or trust["eku"] != "serverAuth"
            or any(
                trust[key] is not True
                for key in (
                    "chain_verified",
                    "name_verified",
                    "leaf_signature_verified",
                    "wrong_ca_rejected",
                    "wrong_name_rejected",
                )
            )
        ):
            raise ContractError("disposable trust checks are incomplete")
        if (
            build["source_commit"] != stored["source_commit"]
            or build["image"] != stored["image"]
        ):
            raise ContractError("runtime provenance conflicts with result")
        for name in ("ca", "wrong_ca", "leaf"):
            filename = "certificates/" + name.replace("_", "-") + ".pem"
            if filename not in entries or entries[filename]["origin"] != "certificate":
                raise ContractError("public certificate is not indexed")
            certificate = ssl.PEM_cert_to_DER_cert(
                safe_path(root, filename).read_text()
            )
            if hashlib.sha256(certificate).hexdigest() != trust["fingerprints"][name]:
                raise ContractError("public certificate fingerprint differs")
        if stored["source_commit"] is None or any(
            value is None for value in stored["image"].values()
        ):
            raise ContractError("successful setup lacks provenance")
        for name, adapter in stored["adapters"].items():
            description = build["actual_descriptions"][name]
            expected_adapter = {
                key: description[key]
                for key in (
                    "version",
                    "initial_share_control",
                    "group_observation",
                    "hrr_observation",
                )
            }
            expected_adapter.update(
                binary_sha256=build["actual_binaries"]["tls-" + name],
                godebug=description.get("godebug"),
                linked_libraries=build["linked_libraries"][name],
                providers=description.get("providers", []),
            )
            if adapter != expected_adapter:
                raise ContractError("adapter identity conflicts with runtime evidence")
            if any(
                adapter[key] is None
                for key in (
                    "version",
                    "binary_sha256",
                    "initial_share_control",
                    "group_observation",
                    "hrr_observation",
                    "linked_libraries",
                    "providers",
                )
            ) or (name == "go" and adapter["godebug"] is None):
                raise ContractError("successful setup lacks adapter identity")
    rows = []
    resources = []
    for case in manifest["cases"]:
        for trial in range(1, case["trials"] + 1):
            row, receipts = evaluate(
                root,
                case,
                trial,
                stored["run_id"],
                entries,
                manifest["fixture"]["sha256"],
            )
            if (
                stored["setup_error"] is None
                and row["observed"]["handshake"] == "established"
                and row["observed"]["certificate_sha256"]
                != trust["fingerprints"]["leaf"]
            ):
                raise ContractError(
                    "observed certificate differs from the run identity"
                )
            rows.append(row)
            resources.extend(receipts)
    if "replay.json" in entries:
        if entries["replay.json"]["origin"] != "controller":
            raise ContractError("replay record has the wrong origin")
        replay = validate("replay_record", read_json(safe_path(root, "replay.json")))
        if replay != replay_record(replay["original"], stored):
            raise ContractError("replay identity-change flags do not reconstruct")
    final_receipts = []
    for name in ("provenance-cleanup.json", "identity-cleanup.json"):
        if name not in entries or entries[name]["origin"] != "cleanup":
            raise ContractError("final cleanup is not indexed with its origin")
        final = cleanup_receipt(
            read_json(safe_path(root, name)), stored["run_id"], lifecycle=True
        )
        final_receipts.append(final)
        resources.extend(final["resources"])
    final_complete = all(item["complete"] for item in final_receipts)
    rows = final_cleanup_outcomes(rows, final_complete)
    cleanup = {
        "complete": final_complete and all(row["cleanup_complete"] for row in rows),
        "resources": resources,
    }
    counts = account(manifest, rows)
    code = exit_code(
        rows, cancelled=stored["cancelled"], cleanup_complete=cleanup["complete"]
    )
    if stored["setup_error"] and code != 130:
        code = 2
    if (
        rows != stored["cases"]
        or counts != stored["counts"]
        or code != stored["exit_code"]
        or cleanup != stored["cleanup"]
    ):
        raise ContractError(
            "stored verdicts, observations, totals or cleanup do not reconstruct"
        )
    return {
        **stored,
        "cases": rows,
        "counts": counts,
        "exit_code": code,
        "cleanup": cleanup,
    }
