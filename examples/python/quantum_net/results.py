"""One terminal record per attempted trial, including failure and interruption."""

from contextlib import contextmanager
import csv
import json
import time
import uuid

from .transport import ExchangeTimeout

TIMINGS = ("keygen", "encapsulation", "decapsulation", "sign", "verify", "transport")
OUTCOMES = ("success", "failure", "timeout", "cancelled")


class Trial:
    def __init__(self, record):
        self.record = record
        self.succeeded = False

    @contextmanager
    def measure(self, operation):
        if operation not in TIMINGS:
            raise ValueError("unknown measurement category")
        started = time.perf_counter_ns()
        try:
            yield
        finally:
            self.record["timings_ns"][operation] += time.perf_counter_ns() - started

    def success(self):
        if self.succeeded:
            raise RuntimeError("trial already marked successful")
        self.succeeded = True


class Recorder:
    def __init__(self, stream, language, versions, run_id=None):
        self.stream = stream
        self.language = language
        self.versions = dict(versions)
        self.run_id = run_id or str(uuid.uuid4())
        self.attempted = 0
        self.failures = 0
        self.active = False

    @contextmanager
    def trial(self, algorithm, operation, role, payload_bytes):
        if self.active:
            raise RuntimeError("nested trials are not supported")
        if not 0 <= payload_bytes <= 1 << 20:
            raise ValueError("invalid application payload size")
        self.active = True
        self.attempted += 1
        record = {
            "schema_version": 1,
            "run_id": self.run_id,
            "trial_id": self.attempted,
            "language": self.language,
            "versions": self.versions,
            "algorithm": algorithm,
            "operation": operation,
            "role": role,
            "payload_bytes": payload_bytes,
            "wire_bytes": 0,
            "timings_ns": dict.fromkeys(TIMINGS, 0),
            "outcome": "failure",
            "reason": "trial did not complete",
        }
        trial = Trial(record)
        started = time.perf_counter_ns()
        try:
            yield trial
            if trial.succeeded:
                record.update(outcome="success", reason="")
        except (KeyboardInterrupt, SystemExit):
            record.update(outcome="cancelled", reason="interrupted")
            raise
        except (ExchangeTimeout, TimeoutError):
            record.update(outcome="timeout", reason="whole-exchange deadline exceeded")
        except Exception as exc:
            record.update(outcome="failure", reason=f"{type(exc).__name__}: {exc}")
        finally:
            record["elapsed_ns"] = time.perf_counter_ns() - started
            self.active = False
            if record["outcome"] != "success":
                self.failures += 1
            # A failed output write propagates: success must never hide lost evidence.
            self.stream.write(json.dumps(record, sort_keys=True) + "\n")
            self.stream.flush()


def summarize(records, stream):
    groups = {}
    seen = set()
    for record in records:
        identity = record["run_id"], record["trial_id"]
        if identity in seen:
            raise ValueError("duplicate terminal trial record")
        seen.add(identity)
        if record["schema_version"] != 1 or record["outcome"] not in OUTCOMES:
            raise ValueError("unsupported result schema or outcome")
        key = tuple(
            record[field]
            for field in ("language", "algorithm", "operation", "role", "payload_bytes")
        )
        row = groups.setdefault(
            key, {"attempted": 0, **dict.fromkeys(OUTCOMES, 0), "elapsed_ns": 0}
        )
        row["attempted"] += 1
        row[record["outcome"]] += 1
        row["elapsed_ns"] += record["elapsed_ns"]
    fields = [
        "language",
        "algorithm",
        "operation",
        "role",
        "payload_bytes",
        "attempted",
        *OUTCOMES,
        "mean_elapsed_ns_all_attempts",
    ]
    writer = csv.writer(stream)
    writer.writerow(fields)
    for key, row in sorted(groups.items()):
        writer.writerow(
            [
                *key,
                row["attempted"],
                *(row[outcome] for outcome in OUTCOMES),
                row["elapsed_ns"] // row["attempted"],
            ]
        )
