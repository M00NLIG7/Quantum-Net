"""Policy verdicts are separate from observed connection success."""

from collections import Counter

from tls.contracts import ContractError

GROUPS = {4588: "X25519MLKEM768", 29: "X25519", 23: "P-256"}
VERDICTS = ("pass", "fail", "error", "unsupported", "cancelled")


def final_cleanup_outcomes(rows, complete):
    if complete:
        return rows
    if not rows:
        raise ContractError("final cleanup failure has no scheduled slot")
    # Finalization belongs to the final scheduled slot, not an extra JUnit testcase.
    last = dict(rows[-1])
    last["cleanup_complete"] = False
    if last["verdict"] not in ("error", "cancelled"):
        last.update(verdict="error", reason="run_cleanup_failed")
    last["detail"] += "; required final run cleanup failed"
    return [*rows[:-1], last]


def blank_observation(handshake="unknown"):
    return {
        "handshake": handshake,
        "reason": "not_observed",
        "tls": None,
        "cipher": None,
        "group_id": None,
        "group_name": None,
        "hrr": None,
        "resumed": None,
        "chain": "unknown",
        "name": "unknown",
        "authentication": None,
        "certificate_sha256": None,
        "application": "unknown",
        "application_reason": "unknown",
        "payload_sha256": None,
        "bytes_sent": None,
        "bytes_received": None,
        "alert": None,
        "peer_agreement": "unavailable",
        "trace_agreement": "unavailable",
        "probe": None,
    }


def judge(
    case,
    observed,
    fixture_sha256,
    *,
    harness_error=None,
    unsupported=False,
    cancelled=False,
    cleanup_complete=True,
):
    if cancelled:
        return "cancelled", "cancelled"
    if harness_error:
        return "error", harness_error
    if not cleanup_complete:
        return "error", "cleanup_failed"
    if unsupported:
        return (
            ("error", "required_capability_unavailable")
            if case["required"]
            else ("unsupported", "optional_capability_unavailable")
        )
    expected = case["expected"]
    policy = case["policy"]
    if expected["handshake"] != "established" and policy is not None:
        return "error", "policy_on_rejection_control"
    if (
        observed["peer_agreement"] == "conflict"
        or observed["trace_agreement"] == "conflict"
    ):
        return "error", "conflicting_evidence"
    if (
        observed["reason"] == "evidence_limit"
        or observed["application_reason"] == "evidence_limit"
    ):
        return "error", "evidence_limit"
    if observed["handshake"] in ("unknown", "not_started"):
        return "error", "missing_handshake_observation"
    probe = case["client"] == "tlsfuzzer"
    if probe and policy is not None:
        return "error", "policy_on_upstream_probe"
    if probe:
        report = observed["probe"]
        if report is None:
            return "error", "missing_probe_evidence"
        if (
            report["selected"] != case["upstream"]["probe"]
            or report["script_version"] != 6
        ):
            return "error", "probe_identity_mismatch"
        if report["total"] != 3 or report["sanity"] != 2:
            return "error", "probe_coverage_incomplete"
    # Evidence completeness precedes product verdicts, including a known wrong
    # group. A regression reason must not conceal an incomplete observation.
    if not (probe and observed["handshake"] == "established"):
        if observed["bytes_sent"] is None or observed["bytes_received"] is None:
            return "error", "missing_application_evidence"
        if observed["application"] == "unknown" and not (
            observed["handshake"] == "established"
            and observed["application_reason"] == "transport_timeout"
        ):
            return "error", "missing_application_evidence"
    if observed["handshake"] == "established":
        if (
            observed["tls"] is None
            or observed["resumed"] is None
            or observed["group_id"] is None
            or not observed["group_name"]
            or observed["hrr"] is None
            or not observed["cipher"]
        ):
            return "error", "missing_negotiation_evidence"
        if observed["trace_agreement"] != "matched":
            return "error", "missing_handshake_trace"
        group = observed["group_id"]
        if group not in GROUPS:
            return "error", "unrecognized_group_identity"
        if observed["group_name"] != GROUPS[group]:
            return "error", "group_identity_conflict"
        if not probe:
            if observed["peer_agreement"] != "matched":
                return "error", "missing_peer_agreement"
            if (
                observed["authentication"] != "classical-ecdsa-p256"
                or observed["certificate_sha256"] is None
            ):
                return "error", "missing_authentication_evidence"
            if observed["chain"] in ("unknown", "not_checked") or observed["name"] in (
                "unknown",
                "not_checked",
            ):
                return "error", "missing_identity_evidence"
            if observed["application"] == "verified":
                if observed["payload_sha256"] is None:
                    return "error", "missing_application_evidence"
                if observed["payload_sha256"] != fixture_sha256:
                    return "error", "fixture_observation_conflict"
    if observed["handshake"] == expected["handshake"] and expected["handshake"] in (
        "rejected",
        "timeout",
    ):
        if expected["trust"] == "unknown_ca" and observed["chain"] in (
            "unknown",
            "not_checked",
        ):
            return "error", "missing_chain_rejection_evidence"
        if expected["trust"] == "hostname_mismatch" and observed["name"] in (
            "unknown",
            "not_checked",
        ):
            return "error", "missing_name_rejection_evidence"
        if expected["alert"] is not None and observed["alert"] is None:
            return "error", "missing_alert_evidence"
    if probe and (report["passed"] != 3 or report["failed"] != 0):
        return "fail", "upstream_probe_failed"
    if observed["handshake"] != expected["handshake"]:
        diagnostic = case["network"]["profile"] == "loss-1" and not case["required"]
        reason = observed["reason"]
        if diagnostic and reason in ("transport_timeout", "tls_rejected"):
            return "fail", "diagnostic_" + reason
        return "fail", reason if reason != "ok" else "unexpected_handshake_outcome"
    if expected["handshake"] in ("rejected", "timeout"):
        if (
            observed["application"] != "not_sent"
            or observed["bytes_sent"] != 0
            or observed["bytes_received"] != 0
        ):
            return "fail", "application_delivered_before_rejection"
        if observed["reason"] != expected["reason"]:
            return "fail", "unexpected_rejection_reason"
        if expected["trust"] == "unknown_ca" and observed["chain"] != "rejected":
            return "fail", "ca_rejection_not_observed"
        if expected["trust"] == "hostname_mismatch" and observed["name"] != "rejected":
            return "fail", "name_rejection_not_observed"
        if expected["alert"] is not None and observed["alert"] != expected["alert"]:
            return "fail", "unexpected_alert"
        return "pass", "expected_" + expected["handshake"]
    if observed["tls"] != "1.3" or observed["resumed"] is not False:
        return "fail", "full_tls13_required"
    if not probe:
        if observed["chain"] != "verified" or observed["name"] != "verified":
            return "fail", "identity_not_verified"
    group = observed["group_id"]
    if policy == "hybrid_required" and group != 4588:
        if observed["application"] != "verified":
            return "fail", "hybrid_policy_mismatch_with_unverified_application"
        return "fail", "required_hybrid_absent"
    if policy == "classical_allowed" and group not in (4588, 29):
        return "fail", "group_outside_allowed_policy"
    if policy == "classical_only" and group != 29:
        return "fail", "classical_baseline_mismatch"
    if group not in expected["groups"]:
        return "fail", "unexpected_group"
    if expected["hrr"] is not None and observed["hrr"] != expected["hrr"]:
        return "fail", "unexpected_hrr"
    if probe:
        return "pass", "upstream_probe_passed"
    # Diagnostic transport loss cannot exempt a known negotiation violation.
    if observed["application"] != "verified":
        if (
            case["network"]["profile"] == "loss-1"
            and not case["required"]
            and observed["application_reason"] == "transport_timeout"
        ):
            return "fail", "diagnostic_application_timeout"
        return "fail", "application_not_verified"
    return "pass", "diagnostic_hrr" if policy is None else "policy_satisfied"


def scheduled(scenario):
    return [
        (case["id"], trial)
        for case in scenario["cases"]
        for trial in range(1, case["trials"] + 1)
    ]


def account(scenario, results):
    planned = scheduled(scenario)
    if len(set(planned)) != len(planned):
        raise ContractError("duplicate scheduled trial")
    expected = set(planned)
    actual = set()
    requirements = {case["id"]: case["required"] for case in scenario["cases"]}
    counts = Counter(
        {
            key: 0
            for key in (
                "planned",
                "not_started",
                "attempted",
                "terminal",
                "missing",
                *VERDICTS,
            )
        }
    )
    counts["planned"] = len(planned)
    for result in results:
        identity = (result["case_id"], result["trial"])
        if identity in actual or identity not in expected:
            raise ContractError("duplicate or unscheduled terminal identity")
        actual.add(identity)
        if result["required"] != requirements[result["case_id"]]:
            raise ContractError("trial requirement differs from its manifest")
        state = result["state"]
        if state not in ("not_started", "terminal", "missing") or result[
            "attempted"
        ] != (state != "not_started"):
            raise ContractError("inconsistent trial state")
        verdict = result["verdict"]
        if verdict not in VERDICTS:
            raise ContractError("unknown verdict")
        if state == "missing" and verdict != "error":
            raise ContractError("missing evidence must be an error")
        if state == "not_started" and verdict in ("pass", "fail"):
            raise ContractError("an unstarted trial cannot have a product verdict")
        if verdict == "unsupported" and result["required"]:
            raise ContractError("mandatory unsupported coverage must be an error")
        counts[state] += 1
        counts["attempted"] += state != "not_started"
        counts[verdict] += 1
    if actual != expected:
        raise ContractError(
            "scheduled trials are absent rather than explicitly accounted"
        )
    if (
        counts["planned"] != counts["not_started"] + counts["attempted"]
        or counts["attempted"] != counts["terminal"] + counts["missing"]
    ):
        raise ContractError("trial accounting invariant failed")
    return dict(counts)


def exit_code(results, *, cancelled=False, cleanup_complete=True):
    if cancelled or any(item["verdict"] == "cancelled" for item in results):
        return 130
    if not cleanup_complete or any(item["verdict"] == "error" for item in results):
        return 2
    if any(item["verdict"] == "unsupported" and item["required"] for item in results):
        return 2
    for item in results:
        diagnostic = (
            not item["required"]
            and item["family"] == "network"
            and item["reason"]
            in (
                "diagnostic_transport_timeout",
                "diagnostic_tls_rejected",
                "diagnostic_application_timeout",
            )
        )
        if item["verdict"] == "fail" and not diagnostic:
            return 1
    return 0


def junit_counts(counts):
    # JUnit has no cancelled outcome. Preserve it as an error with a cancelled
    # property; only optional unsupported coverage is skipped.
    return {
        "tests": counts["planned"],
        "failures": counts["fail"],
        "errors": counts["error"] + counts["cancelled"],
        "skipped": counts["unsupported"],
    }
