"""Contract-state checks for the approved TLS policy and accounting rules.

Generated observation states are logical inputs, not simulated TLS execution.
The native journeys must independently establish that adapters report truthfully.
"""

import copy
import itertools
from pathlib import Path
import unittest

from tls.contracts import ContractError, load_scenario, validate_scenario
from tls.verdicts import (
    account,
    blank_observation,
    exit_code,
    final_cleanup_outcomes,
    judge,
    junit_counts,
)

ROOT = Path(__file__).resolve().parents[1]


def observed(group=4588, name="X25519MLKEM768"):
    value = blank_observation("established")
    value.update(
        reason="ok",
        tls="1.3",
        cipher="TLS_AES_256_GCM_SHA384",
        group_id=group,
        group_name=name,
        hrr=False,
        resumed=False,
        chain="verified",
        name="verified",
        authentication="classical-ecdsa-p256",
        certificate_sha256="1" * 64,
        application="verified",
        application_reason="ok",
        bytes_sent=18,
        bytes_received=None,
        peer_agreement="matched",
        trace_agreement="matched",
    )
    return value


class TLSVerdictTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenario = load_scenario(ROOT / "scenarios/tls/pilot.json")
        cls.cases = {case["id"]: case for case in cls.scenario["cases"]}
        cls.fixture = cls.scenario["fixture"]["sha256"]

    def observation(self, group=4588, name="X25519MLKEM768"):
        value = observed(group, name)
        value["payload_sha256"] = self.fixture
        size = self.scenario["fixture"]["bytes"]
        header = f"HTTP/1.0 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n".encode()
        value["bytes_received"] = len(header) + size
        return value

    def test_hybrid_necessary_conditions_across_1024_states(self):
        case = self.cases["openssl-to-openssl-hybrid"]
        handshakes = ("established", "rejected", "timeout", "unknown")
        groups = ((None, None), (4588, "X25519MLKEM768"), (29, "X25519"), (23, "P-256"))
        trust = ("verified", "rejected", "unknown", "not_checked")
        applications = ("verified", "mismatch", "not_sent", "unknown")
        for handshake, (group, name), chain, dns, application in itertools.product(
            handshakes, groups, trust, trust, applications
        ):
            value = self.observation(group, name)
            value.update(
                handshake=handshake, chain=chain, name=dns, application=application
            )
            actual, _ = judge(case, value, self.fixture)
            expected = (
                handshake == "established"
                and group == 4588
                and chain == "verified"
                and dns == "verified"
                and application == "verified"
            )
            self.assertEqual(
                actual == "pass", expected, (handshake, group, chain, dns, application)
            )

    def test_exact_regression_allowed_control_and_restoration(self):
        pair = "openssl-to-openssl-"
        hybrid = self.observation()
        classical = self.observation(29, "X25519")
        checks = [
            ("regression-before", hybrid, ("pass", "policy_satisfied")),
            ("regression-after", classical, ("fail", "required_hybrid_absent")),
            ("allowed-fallback", classical, ("pass", "policy_satisfied")),
            ("regression-restored", hybrid, ("pass", "policy_satisfied")),
        ]
        for suffix, value, expected in checks:
            with self.subTest(case=suffix):
                self.assertEqual(
                    judge(self.cases[pair + suffix], value, self.fixture), expected
                )

    def test_regression_changes_only_server_groups_in_every_pairing(self):
        settings = (
            "client",
            "server",
            "client_groups",
            "server_groups",
            "client_initial_share",
            "server_name",
            "trust",
            "policy",
            "expected",
            "network",
            "trials",
            "deadline_seconds",
            "upstream",
        )
        for name, changed in self.cases.items():
            if not name.endswith("-regression-after"):
                continue
            prefix = name.removesuffix("-regression-after")
            before = self.cases[prefix + "-regression-before"]
            restored = self.cases[prefix + "-regression-restored"]
            with self.subTest(pair=prefix):
                self.assertEqual(
                    [key for key in settings if before[key] != changed[key]],
                    ["server_groups"],
                )
                self.assertEqual(
                    {key: before[key] for key in settings},
                    {key: restored[key] for key in settings},
                )

    def test_rejection_requires_known_zero_delivery_in_both_directions(self):
        case = self.cases["openssl-to-openssl-hybrid-wrong-ca"]
        value = self.observation()
        value.update(
            handshake="rejected",
            reason="unknown_ca",
            chain="rejected",
            application="not_sent",
            payload_sha256=None,
            bytes_sent=0,
            bytes_received=0,
        )
        self.assertEqual(
            judge(case, value, self.fixture), ("pass", "expected_rejected")
        )
        for field in ("bytes_sent", "bytes_received"):
            with self.subTest(field=field, value=1):
                self.assertEqual(
                    judge(case, {**value, field: 1}, self.fixture)[0], "fail"
                )
            with self.subTest(field=field, value=None):
                self.assertEqual(
                    judge(case, {**value, field: None}, self.fixture)[0], "error"
                )

    def test_missing_evidence_precedes_every_policy_mismatch(self):
        for suffix, group, name in (
            ("regression-after", 29, "X25519"),
            ("allowed-fallback", 23, "P-256"),
            ("classical", 4588, "X25519MLKEM768"),
        ):
            case = self.cases["openssl-to-openssl-" + suffix]
            for field in (
                "certificate_sha256",
                "payload_sha256",
                "bytes_sent",
                "bytes_received",
            ):
                value = self.observation(group, name)
                value[field] = None
                with self.subTest(policy=case["policy"], field=field):
                    self.assertEqual(judge(case, value, self.fixture)[0], "error")
        self.assertEqual(
            judge(
                self.cases["openssl-to-openssl-hybrid"],
                self.observation(65534, "unrecognized"),
                self.fixture,
            )[0],
            "error",
        )

    def test_unknown_applicable_outcomes_are_evidence_errors(self):
        for case in self.scenario["cases"]:
            expected = case["expected"]
            value = self.observation()
            fields = {}
            if expected["handshake"] == "established":
                if case["client"] == "tlsfuzzer":
                    continue
                value.update(application="unknown", application_reason="unknown")
                fields = {"application": ("unknown",)}
            else:
                value.update(
                    handshake=expected["handshake"],
                    reason=expected["reason"],
                    application="not_sent",
                    bytes_sent=0,
                    bytes_received=0,
                    chain="rejected",
                    name="rejected",
                    alert=expected["alert"],
                )
                if expected["trust"] == "unknown_ca":
                    fields["chain"] = ("unknown", "not_checked")
                if expected["trust"] == "hostname_mismatch":
                    fields["name"] = ("unknown", "not_checked")
                if expected["alert"] is not None:
                    fields["alert"] = (None,)
                if case["client"] == "tlsfuzzer":
                    value["probe"] = {
                        "selected": case["upstream"]["probe"],
                        "script_version": 6,
                        "total": 3,
                        "sanity": 2,
                        "passed": 3,
                        "failed": 0,
                    }
            for field, unknowns in fields.items():
                for unknown in unknowns:
                    with self.subTest(case=case["id"], field=field, unknown=unknown):
                        verdict, reason = judge(
                            case, {**value, field: unknown}, self.fixture
                        )
                        self.assertEqual(verdict, "error")
                        self.assertEqual(
                            exit_code(
                                [
                                    {
                                        "verdict": verdict,
                                        "reason": reason,
                                        "required": case["required"],
                                        "family": case["family"],
                                    }
                                ]
                            ),
                            2,
                        )

    def test_measured_application_timeout_remains_a_visible_loss_diagnostic(self):
        for case in self.scenario["cases"]:
            if case["network"]["profile"] != "loss-1":
                continue
            for group, name, expected_exit in (
                (4588, "X25519MLKEM768", 0),
                (29, "X25519", 1),
            ):
                value = self.observation(group, name)
                value.update(
                    application="unknown",
                    application_reason="transport_timeout",
                    payload_sha256=None,
                    bytes_sent=0,
                    bytes_received=0,
                )
                with self.subTest(case=case["id"], group=group):
                    verdict, reason = judge(case, value, self.fixture)
                    self.assertEqual(verdict, "fail")
                    self.assertNotEqual(reason, "required_hybrid_absent")
                    self.assertEqual(
                        exit_code(
                            [
                                {
                                    "verdict": verdict,
                                    "reason": reason,
                                    "required": case["required"],
                                    "family": case["family"],
                                }
                            ]
                        ),
                        expected_exit,
                    )

    def test_loss_timeout_never_suppresses_known_negotiation_violations(self):
        for case in self.scenario["cases"]:
            if case["network"]["profile"] != "loss-1":
                continue
            for group, name, hrr, expected_exit in (
                (4588, "X25519MLKEM768", False, 0),
                (29, "X25519", False, 1),
                (4588, "X25519MLKEM768", True, 1),
            ):
                value = self.observation(group, name)
                value.update(
                    hrr=hrr,
                    application="not_sent",
                    application_reason="transport_timeout",
                    payload_sha256=None,
                    bytes_sent=0,
                    bytes_received=0,
                )
                with self.subTest(case=case["id"], group=group, hrr=hrr):
                    verdict, reason = judge(case, value, self.fixture)
                    self.assertEqual(verdict, "fail")
                    self.assertNotEqual(reason, "required_hybrid_absent")
                    self.assertEqual(
                        exit_code(
                            [
                                {
                                    "verdict": verdict,
                                    "reason": reason,
                                    "required": case["required"],
                                    "family": case["family"],
                                }
                            ]
                        ),
                        expected_exit,
                    )

    def test_missing_group_is_evidence_error_not_policy_failure(self):
        value = self.observation(None, None)
        self.assertEqual(
            judge(self.cases["openssl-to-openssl-hybrid"], value, self.fixture),
            ("error", "missing_negotiation_evidence"),
        )

    def test_rejection_control_does_not_claim_hybrid_policy_pass(self):
        scenario = copy.deepcopy(self.scenario)
        negative = next(
            case
            for case in scenario["cases"]
            if case["id"] == "openssl-to-openssl-hybrid-wrong-ca"
        )
        negative["policy"] = "hybrid_required"
        with self.assertRaisesRegex(ContractError, "rejection and timeout controls"):
            validate_scenario(scenario)
        value = self.observation()
        value.update(
            handshake="rejected",
            reason="unknown_ca",
            chain="rejected",
            application="not_sent",
            bytes_sent=0,
        )
        self.assertEqual(
            judge(negative, value, self.fixture),
            ("error", "policy_on_rejection_control"),
        )

    def test_accounting_all_1296_four_trial_state_combinations(self):
        scenario = copy.deepcopy(self.scenario)
        scenario["cases"] = [copy.deepcopy(scenario["cases"][0])]
        scenario["cases"][0]["trials"] = 4
        case = scenario["cases"][0]
        shapes = {
            "N": ("not_started", "error"),
            "C": ("not_started", "cancelled"),
            "P": ("terminal", "pass"),
            "F": ("terminal", "fail"),
            "M": ("missing", "error"),
            "A": ("terminal", "cancelled"),
        }
        for sequence in itertools.product(shapes, repeat=4):
            records = [
                {
                    "case_id": case["id"],
                    "trial": trial,
                    "state": shapes[code][0],
                    "attempted": code in "PFMA",
                    "verdict": shapes[code][1],
                    "required": True,
                }
                for trial, code in enumerate(sequence, 1)
            ]
            counts = account(scenario, records)
            expected = {
                "planned": 4,
                "not_started": sequence.count("N") + sequence.count("C"),
                "attempted": sequence.count("P")
                + sequence.count("F")
                + sequence.count("M")
                + sequence.count("A"),
                "terminal": sequence.count("P")
                + sequence.count("F")
                + sequence.count("A"),
                "missing": sequence.count("M"),
                "pass": sequence.count("P"),
                "fail": sequence.count("F"),
                "error": sequence.count("N") + sequence.count("M"),
                "unsupported": 0,
                "cancelled": sequence.count("C") + sequence.count("A"),
            }
            self.assertEqual(counts, expected)
            self.assertEqual(
                junit_counts(counts),
                {
                    "tests": 4,
                    "failures": sequence.count("F"),
                    "errors": sequence.count("N")
                    + sequence.count("M")
                    + sequence.count("C")
                    + sequence.count("A"),
                    "skipped": 0,
                },
            )

    def test_duplicate_and_absent_records_cannot_disappear_from_counts(self):
        scenario = copy.deepcopy(self.scenario)
        scenario["cases"] = [scenario["cases"][0]]
        record = {
            "case_id": scenario["cases"][0]["id"],
            "trial": 1,
            "state": "terminal",
            "attempted": True,
            "verdict": "pass",
            "required": True,
        }
        with self.assertRaisesRegex(ContractError, "duplicate"):
            account(scenario, [record, record])
        with self.assertRaisesRegex(ContractError, "absent"):
            account(scenario, [])
        record["required"] = False
        with self.assertRaisesRegex(ContractError, "requirement differs"):
            account(scenario, [record])

    def test_only_optional_unsupported_coverage_is_skipped(self):
        required = self.cases["openssl-to-openssl-hybrid"]
        optional = self.cases["openssl-to-openssl-network-loss-1"]
        value = self.observation()
        self.assertEqual(
            judge(required, value, self.fixture, unsupported=True),
            ("error", "required_capability_unavailable"),
        )
        self.assertEqual(
            judge(optional, value, self.fixture, unsupported=True),
            ("unsupported", "optional_capability_unavailable"),
        )
        scenario = {"cases": [optional]}
        record = {
            "case_id": optional["id"],
            "trial": 1,
            "state": "not_started",
            "attempted": False,
            "verdict": "unsupported",
            "required": False,
        }
        self.assertEqual(
            junit_counts(account(scenario, [record])),
            {"tests": 1, "failures": 0, "errors": 0, "skipped": 1},
        )

    def test_final_cleanup_failure_uses_the_last_slot_without_hiding_observations(self):
        scenario = copy.deepcopy(self.scenario)
        case = copy.deepcopy(self.cases["openssl-to-openssl-network-loss-1"])
        case["trials"] = 2
        scenario["cases"] = [case]
        for verdict in ("pass", "fail", "error", "unsupported", "cancelled"):
            with self.subTest(verdict=verdict):
                rows = [
                    {
                        "case_id": case["id"],
                        "trial": trial,
                        "state": "terminal",
                        "attempted": True,
                        "required": False,
                        "verdict": "pass" if trial == 1 else verdict,
                        "reason": "case_reason",
                        "detail": "case observation",
                        "cleanup_complete": True,
                        "observed": blank_observation(),
                    }
                    for trial in (1, 2)
                ]
                actual = final_cleanup_outcomes(rows, False)
                self.assertEqual(len(actual), 2)
                self.assertEqual(actual[0], rows[0])
                self.assertEqual(actual[-1]["observed"], rows[-1]["observed"])
                self.assertEqual(rows[-1]["verdict"], verdict)
                self.assertEqual(
                    actual[-1]["verdict"],
                    "cancelled" if verdict == "cancelled" else "error",
                )
                self.assertEqual(
                    junit_counts(account(scenario, actual)),
                    {"tests": 2, "failures": 0, "errors": 1, "skipped": 0},
                )
                self.assertEqual(
                    exit_code(
                        actual, cancelled=verdict == "cancelled", cleanup_complete=False
                    ),
                    130 if verdict == "cancelled" else 2,
                )

    def test_exit_precedence_and_nonblocking_loss_diagnostics(self):
        failed = {
            "verdict": "fail",
            "reason": "required_hybrid_absent",
            "required": True,
            "family": "fallback",
        }
        error = {**failed, "verdict": "error", "reason": "missing_peer_terminal"}
        cancelled = {**failed, "verdict": "cancelled", "reason": "cancelled"}
        self.assertEqual(exit_code([failed]), 1)
        self.assertEqual(exit_code([failed, error]), 2)
        self.assertEqual(
            exit_code([failed, error, cancelled], cleanup_complete=False), 130
        )
        diagnostic = {
            "verdict": "fail",
            "reason": "diagnostic_transport_timeout",
            "required": False,
            "family": "network",
        }
        self.assertEqual(exit_code([diagnostic]), 0)
        self.assertEqual(exit_code([{**diagnostic, "required": True}]), 1)
        self.assertEqual(
            exit_code([{**diagnostic, "reason": "diagnostic_unrecognized"}]), 1
        )
        self.assertEqual(exit_code([diagnostic], cleanup_complete=False), 2)


if __name__ == "__main__":
    unittest.main()
