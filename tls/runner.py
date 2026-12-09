"""One serial, bounded run with persistent public evidence and owned cleanup."""

import copy
import re
import signal
import time
import uuid
from pathlib import Path

from tls.bundle import Bundle
from tls.contracts import ROOT, ContractError, load_scenario, safe_path, sha256_file
from tls.docker import Endpoints
from tls.execution import native_exchange
from tls.identity import Identity
from tls.network import configure, snapshot, check_effective
from tls.provenance import inspect
from tls.recompute import evaluate
from tls.reporting import render
from tls.resources import cleanup_receipt
from tls.upstream import upstream_exchange
from tls.verdicts import account, exit_code, final_cleanup_outcomes


def reason(error):
    value = getattr(error, "reason", str(error))
    return value if re.fullmatch(r"[a-z][a-z0-9_]{0,95}", value) else "execution_failed"


def diagnostic(data):
    data = data.replace(str(ROOT).encode(), b"<project>")
    return re.sub(rb"/dev/shm/qntls-[0-9a-f]{32}", b"<private-run>", data)


class Run:
    def __init__(
        self,
        manifest,
        output,
        image,
        docker_host,
        *,
        on_ready=None,
        input_root=ROOT,
        expected_source=None,
        replay_of=None,
    ):
        self.input_root = Path(input_root)
        self.expected_source = expected_source
        self.replay_of = replay_of
        self.manifest = load_scenario(manifest, root=self.input_root)
        self.run_id = uuid.uuid4().hex
        self.bundle = Bundle(Path(output) / self.run_id, self.run_id)
        self.image_reference = image
        self.host = docker_host
        self.on_ready = on_ready
        self.cancelled = False
        self.protected = False
        self.identity = None
        self.setup_error = None
        self.source = None
        self.image = dict.fromkeys(
            ("id", "architecture", "os", "kernel", "docker_version")
        )
        self.adapters = {
            name: dict.fromkeys(
                (
                    "version",
                    "binary_sha256",
                    "initial_share_control",
                    "group_observation",
                    "hrr_observation",
                    "godebug",
                    "linked_libraries",
                    "providers",
                )
            )
            for name in ("openssl", "go")
        }
        self.provenance_cleanup = {
            "state": "not_created",
            "complete": True,
            "resources": [],
        }
        self.identity_cleanup = {
            "state": "not_created",
            "complete": True,
            "resources": [],
        }

    def interrupt(self, *_):
        self.cancelled = True
        if not self.protected:
            raise KeyboardInterrupt

    def save_trial(
        self,
        case,
        trial,
        meta,
        artifacts,
        cleanup,
        before=None,
        after=None,
        detail=None,
    ):
        prefix = f"cases/{case['id']}/{trial}/"
        statuses = {}
        for role, output in artifacts.items():
            origin = (
                "network"
                if role == "capture"
                else "client"
                if role == "probe"
                else role
            )
            name = (
                "capture.pcap"
                if role == "capture"
                else "probe.txt"
                if role == "probe"
                else role + ".jsonl"
            )
            data = output.get("data", output.get("stdout", b""))
            self.bundle.put(prefix + name, data, origin)
            self.bundle.put(
                prefix + role + ".stderr.txt", diagnostic(output["stderr"]), origin
            )
            statuses[role] = output["exit"]
        if detail:
            self.bundle.put(prefix + "diagnostic.txt", diagnostic(detail), "controller")
        self.bundle.json(prefix + "exits.json", statuses, "controller")
        if before is not None:
            self.bundle.json(prefix + "network-before.json", before, "network")
        if after is not None:
            self.bundle.json(prefix + "network-after.json", after, "network")
        self.bundle.json(prefix + "cleanup.json", cleanup, "cleanup")
        self.bundle.json(prefix + "execution.json", meta, "controller")

    def trial(self, case, trial):
        meta = {
            "schema": "quantum-net.tls-execution/v1",
            "attempted": False,
            "state": "not_started",
            "harness_error": None,
            "unsupported": False,
            "cancelled": False,
            "setup_ms": None,
        }
        artifacts = {}
        before = after = None
        detail = None
        cleanup = {"complete": True, "resources": []}
        if self.cancelled or self.setup_error:
            meta.update(cancelled=self.cancelled, harness_error=self.setup_error)
            self.save_trial(case, trial, meta, artifacts, cleanup)
            return
        started = time.monotonic()
        endpoints = Endpoints(
            self.image["id"],
            self.run_id,
            case["network"],
            docker_host=self.host,
            identity=self.identity,
            trust=case["trust"],
        )

        def attempted():
            if self.on_ready is not None:
                self.on_ready(case, trial)
            if self.cancelled:
                raise KeyboardInterrupt
            if time.monotonic() >= endpoints.deadline:
                raise ContractError("readiness_budget_exhausted")
            meta.update(
                attempted=True,
                state="missing",
                setup_ms=(time.monotonic() - started) * 1000,
            )

        try:
            endpoints.start()
            before = configure(endpoints)
            if case["client"] == "tlsfuzzer":
                upstream_exchange(
                    endpoints, case, trial, artifacts=artifacts, on_attempt=attempted
                )
            else:
                native_exchange(
                    endpoints,
                    case,
                    trial,
                    self.manifest["fixture"]["sha256"],
                    artifacts=artifacts,
                    on_attempt=attempted,
                )
            meta["state"] = "terminal"
            endpoints.begin_cleanup()
            after = {role: snapshot(endpoints, role) for role in endpoints.containers}
            for state in after.values():
                check_effective(case["network"], state)
        except KeyboardInterrupt:
            self.cancelled = True
            meta.update(
                cancelled=True, state="terminal" if meta["attempted"] else "not_started"
            )
        except (ContractError, RuntimeError, OSError, ValueError) as error:
            meta["harness_error"] = reason(error)
            detail = getattr(error, "stderr", b"") or str(error).encode()
        finally:
            self.protected = True
            try:
                if meta["setup_ms"] is None:
                    meta["setup_ms"] = (time.monotonic() - started) * 1000
                cleanup = endpoints.close()
                self.save_trial(
                    case, trial, meta, artifacts, cleanup, before, after, detail
                )
            finally:
                self.protected = False
        if not cleanup["complete"]:
            self.setup_error = "previous_cleanup_incomplete"

    def execute(self):
        previous = {
            number: signal.signal(number, self.interrupt)
            for number in (signal.SIGINT, signal.SIGTERM)
        }
        try:
            self.protected = True
            self.bundle.json("manifest.json", self.manifest, "manifest")
            for key in ("fixture", "lock"):
                item = self.manifest[key]
                self.bundle.put(
                    item["path"],
                    safe_path(self.input_root, item["path"]).read_bytes(),
                    "controller" if key == "fixture" else "lock",
                )
            self.protected = False
            try:
                if self.cancelled:
                    raise KeyboardInterrupt
                self.source, self.image, self.adapters, metadata = inspect(
                    self.image_reference,
                    self.run_id,
                    self.host,
                    cleanup=self.provenance_cleanup,
                )
                if (
                    self.expected_source is not None
                    and self.source != self.expected_source
                ):
                    raise ContractError("replay requires its original source version")
                if (
                    sha256_file(ROOT / "tls/dependencies.lock.json")
                    != self.manifest["lock"]["sha256"]
                ):
                    raise ContractError(
                        "replay dependency lock differs from current source"
                    )
                self.bundle.json("build.json", metadata, "controller")
                if self.replay_of is not None:
                    if (
                        self.image["architecture"]
                        != self.replay_of["image"]["architecture"]
                    ):
                        raise ContractError("replay_architecture_mismatch")
                    self.bundle.json(
                        "replay.json",
                        {
                            "original": self.replay_of,
                            "image_identity_changed": self.image["id"]
                            != self.replay_of["image"]["id"],
                            "binary_identities_changed": [
                                name
                                for name in self.adapters
                                if self.adapters[name]["binary_sha256"]
                                != self.replay_of["adapters"][name]["binary_sha256"]
                            ],
                        },
                        "controller",
                    )
                self.identity = Identity(
                    self.image["id"],
                    self.run_id,
                    safe_path(self.input_root, self.manifest["fixture"]["path"]),
                    self.host,
                )
                self.identity.start()
                self.bundle.json("trust.json", self.identity.metadata, "certificate")
                for name, data in self.identity.public_certificates().items():
                    self.bundle.put("certificates/" + name, data, "certificate")
            except KeyboardInterrupt:
                self.cancelled = True
                self.setup_error = "cancelled_during_setup"
            except (ContractError, RuntimeError, OSError, ValueError) as error:
                self.setup_error = reason(error)
                self.bundle.put(
                    "setup-diagnostic.txt",
                    diagnostic(getattr(error, "stderr", b"") or str(error).encode()),
                    "controller",
                )
            outer = time.monotonic() + sum(
                case["trials"] * (case["deadline_seconds"] + 12)
                for case in self.manifest["cases"]
            )
            for case in self.manifest["cases"]:
                if self.cancelled or self.setup_error:
                    break
                for trial in range(1, case["trials"] + 1):
                    if self.cancelled or self.setup_error:
                        break
                    if time.monotonic() >= outer:
                        self.setup_error = "run_budget_exhausted"
                        break
                    self.trial(case, trial)
        except KeyboardInterrupt:
            self.cancelled = True
        finally:
            self.protected = True
            try:
                if self.identity is not None:
                    try:
                        self.identity.close()
                        self.identity_cleanup = {
                            "state": "removed",
                            "complete": True,
                            "resources": (self.identity.cleanup or {}).get(
                                "resources", []
                            ),
                        }
                    except (ContractError, RuntimeError, OSError, ValueError):
                        self.identity_cleanup = {
                            "state": "cleanup_failed",
                            "complete": False,
                            "resources": (self.identity.cleanup or {}).get(
                                "resources", []
                            ),
                        }
                cleanup_receipt(self.provenance_cleanup, self.run_id, lifecycle=True)
                self.bundle.json(
                    "provenance-cleanup.json", self.provenance_cleanup, "cleanup"
                )
                cleanup_receipt(self.identity_cleanup, self.run_id, lifecycle=True)
                self.bundle.json(
                    "identity-cleanup.json", self.identity_cleanup, "cleanup"
                )
            finally:
                for number, handler in previous.items():
                    signal.signal(number, handler)
        for case in self.manifest["cases"]:
            for trial in range(1, case["trials"] + 1):
                if (
                    f"cases/{case['id']}/{trial}/execution.json"
                    not in self.bundle.entries
                ):
                    self.trial(case, trial)
        rows = []
        resources = []
        for case in self.manifest["cases"]:
            for trial in range(1, case["trials"] + 1):
                row, receipts = evaluate(
                    self.bundle.root,
                    case,
                    trial,
                    self.run_id,
                    self.bundle.entries,
                    self.manifest["fixture"]["sha256"],
                )
                rows.append(row)
                resources.extend(receipts)
        final_complete = (
            self.provenance_cleanup["complete"] and self.identity_cleanup["complete"]
        )
        rows = final_cleanup_outcomes(rows, final_complete)
        resources.extend(self.provenance_cleanup["resources"])
        resources.extend(self.identity_cleanup["resources"])
        cleanup = {
            "complete": final_complete and all(row["cleanup_complete"] for row in rows),
            "resources": resources,
        }
        code = exit_code(
            rows, cancelled=self.cancelled, cleanup_complete=cleanup["complete"]
        )
        if self.setup_error and code != 130:
            code = 2
        result = {
            "schema": "quantum-net.tls-result/v1",
            "run_id": self.run_id,
            "source_commit": self.source,
            "manifest_sha256": sha256_file(self.bundle.root / "manifest.json"),
            "lock_sha256": self.manifest["lock"]["sha256"],
            "image": self.image,
            "adapters": self.adapters,
            "cases": rows,
            "counts": account(self.manifest, rows),
            "exit_code": code,
            "cleanup": cleanup,
            "cancelled": self.cancelled,
            "manifest": copy.deepcopy(self.manifest),
            "setup_error": self.setup_error,
        }
        self.bundle.finish(result)
        render(self.bundle.root, ("html", "json", "junit"))
        return result, self.bundle.root
