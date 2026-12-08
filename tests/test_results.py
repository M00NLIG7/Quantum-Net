"""The overhaul contract counts every attempted trial, not just successes."""

import csv
import io
import itertools
import json
import unittest

from quantum_net.results import Recorder, summarize
from quantum_net.transport import ExchangeTimeout


class ResultTests(unittest.TestCase):
    def run_sequence(self, outcomes):
        stream = io.StringIO()
        recorder = Recorder(stream, "python", {"test": "public-fixture"}, "test-run")
        for outcome in outcomes:
            try:
                with recorder.trial("ML-KEM-768", "kem", "client", 0) as trial:
                    if outcome == "success":
                        trial.success()
                    elif outcome == "timeout":
                        raise ExchangeTimeout("controlled deadline")
                    elif outcome == "failure":
                        raise ValueError("controlled failure")
                    else:
                        raise KeyboardInterrupt()
            except KeyboardInterrupt:
                pass
        return recorder, [json.loads(line) for line in stream.getvalue().splitlines()]

    def test_all_outcome_sequences_up_to_four_trials(self):
        for length in range(5):
            for sequence in itertools.product(
                ("success", "failure", "timeout", "cancelled"), repeat=length
            ):
                recorder, records = self.run_sequence(sequence)
                self.assertEqual(recorder.attempted, length)
                self.assertEqual(len(records), length)
                self.assertEqual(
                    [r["trial_id"] for r in records], list(range(1, length + 1))
                )
                self.assertEqual([r["outcome"] for r in records], list(sequence))
                self.assertEqual(
                    recorder.failures, sum(item != "success" for item in sequence)
                )

    def test_failure_after_success_never_reports_success(self):
        output = io.StringIO()
        recorder = Recorder(output, "python", {})
        with recorder.trial("ML-KEM-768", "kem", "server", 0) as trial:
            trial.success()
            raise BrokenPipeError("failed receipt")
        record = json.loads(output.getvalue())
        self.assertEqual(record["outcome"], "failure")
        self.assertIn("BrokenPipeError", record["reason"])
        self.assertEqual(recorder.failures, 1)

    def test_summary_includes_failures_and_rejects_duplicates(self):
        _, records = self.run_sequence(("success", "failure", "timeout", "cancelled"))
        for record, duration in zip(records, (10, 20, 30, 40)):
            record["elapsed_ns"] = duration
        output = io.StringIO()
        summarize(records, output)
        rows = list(csv.DictReader(io.StringIO(output.getvalue())))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["attempted"], "4")
        for outcome in ("success", "failure", "timeout", "cancelled"):
            self.assertEqual(rows[0][outcome], "1")
        self.assertEqual(rows[0]["mean_elapsed_ns_all_attempts"], "25")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            summarize([records[0], records[0]], io.StringIO())

    def test_unfinished_duplicate_and_nested_trials_fail(self):
        output = io.StringIO()
        recorder = Recorder(output, "python", {})
        with recorder.trial("ML-KEM-768", "kem", "client", 0):
            pass
        with recorder.trial("ML-KEM-768", "kem", "client", 0) as trial:
            trial.success()
            trial.success()
        with recorder.trial("ML-KEM-768", "kem", "client", 0):
            with recorder.trial("ML-KEM-768", "kem", "client", 0):
                self.fail("nested trial entered")
        records = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([record["outcome"] for record in records], ["failure"] * 3)
        self.assertEqual(recorder.attempted, 3)
        self.assertEqual(recorder.failures, 3)


if __name__ == "__main__":
    unittest.main()
