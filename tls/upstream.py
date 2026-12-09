"""Translate the pinned, independent TLSfuzzer process without changing its probes."""

import json
import re

from tls.execution import await_ready, collect, request, stop_processes
from tls.observations import EvidenceError, parse_events, upstream_observation
from tls.resources import Process


def probe_report(data, selected, status):
    text = data.decode("utf-8")
    names = re.findall(r"^(.+) \.\.\.$", text, re.MULTILINE)
    if names != ["sanity", selected, "sanity"]:
        raise EvidenceError("upstream_probe_sequence_mismatch")
    counts = {}
    for name in ("version", "TOTAL", "SKIP", "PASS", "XFAIL", "FAIL", "XPASS"):
        values = re.findall(r"^" + name + r": (\d+)$", text, re.MULTILINE)
        if len(values) != 1:
            raise EvidenceError("missing_upstream_summary")
        counts[name] = int(values[0])
    if (
        counts["version"] != 6
        or counts["TOTAL"] != 3
        or counts["SKIP"]
        or counts["XFAIL"]
        or counts["XPASS"]
        or counts["PASS"] + counts["FAIL"] != 3
    ):
        raise EvidenceError("upstream_coverage_mismatch")
    if status != (1 if counts["FAIL"] else 0):
        raise EvidenceError("upstream_exit_conflict")
    return {
        "selected": selected,
        "script_version": 6,
        "total": 3,
        "sanity": 2,
        "passed": counts["PASS"],
        "failed": counts["FAIL"],
    }


def upstream_exchange(endpoints, case, trial, *, artifacts=None, on_attempt=None):
    outputs = artifacts if artifacts is not None else {}
    processes = []
    try:
        value = request(case, endpoints.run_id, trial, "server", "0.0.0.0")
        value["connections"] = 3
        user = ["--user", endpoints.native_user] if endpoints.native_user else []
        server = Process(
            [
                "docker",
                "--host",
                endpoints.host,
                "exec",
                *user,
                "-i",
                endpoints.containers["server"],
                "tls-" + case["server"],
                "serve",
            ],
            case["deadline_seconds"] + 1,
            data=json.dumps(value).encode(),
        )
        processes.append(server)
        await_ready(server, value, endpoints.deadline)
        selected = case["upstream"]["probe"]
        if on_attempt is not None:
            on_attempt()
        probe = Process(
            [
                "docker",
                "--host",
                endpoints.host,
                "exec",
                *user,
                endpoints.containers["client"],
                "python3",
                "-m",
                "tlsfuzzer._apps.test_tls13_mlkem",
                "-h",
                endpoints.addresses["server"],
                "-p",
                "18443",
                "--kems",
                "x25519mlkem768",
                "--no-fuzz",
                "sanity",
                selected,
            ],
            case["deadline_seconds"] + 1,
        )
        processes.append(probe)
        finished = collect(processes)
        for role, (data, stderr, status) in zip(("server", "probe"), finished):
            outputs[role] = {"stdout": data, "stderr": stderr, "exit": status}
        records = parse_events(
            outputs["server"]["stdout"], endpoints.run_id, case["id"], trial, "server"
        )
        outputs["server"]["events"] = records
        if records[-1]["content"]["exit"] != outputs["server"]["exit"]:
            raise EvidenceError("server_exit_conflict")
        report = probe_report(
            outputs["probe"]["stdout"], selected, outputs["probe"]["exit"]
        )
        observation, timing = upstream_observation(case, records, report)
        return observation, timing, outputs
    finally:
        stop_processes(list(zip(("server", "probe"), processes)), outputs)
