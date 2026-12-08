"""The approved result format must reject malformed or misleading terminal records."""

import copy
import io
import json
import unittest

import fastjsonschema

from quantum_net.results import Recorder
from tools.validate_results import validate


class SchemaTests(unittest.TestCase):
    def test_real_terminal_records_and_invalid_shapes(self):
        stream = io.StringIO()
        recorder = Recorder(stream, "python", {"python": "test-runtime"})
        with recorder.trial("ML-KEM-768", "kem", "client", 0) as trial:
            trial.success()
        with recorder.trial("ML-KEM-768", "kem", "client", 0):
            raise ValueError("controlled failure")
        records = [json.loads(line) for line in stream.getvalue().splitlines()]
        self.assertEqual(len(records), 2)
        for record in records:
            validate(record)
        for field, value in (
            ("schema_version", 2),
            ("trial_id", 0),
            ("payload_bytes", 1048577),
            ("outcome", "probably-success"),
            ("reason", "failure hidden as success"),
        ):
            invalid = copy.deepcopy(records[0])
            invalid[field] = value
            with self.assertRaises(fastjsonschema.JsonSchemaException):
                validate(invalid)
        invalid = copy.deepcopy(records[0])
        del invalid["versions"]
        with self.assertRaises(fastjsonschema.JsonSchemaException):
            validate(invalid)


if __name__ == "__main__":
    unittest.main()
