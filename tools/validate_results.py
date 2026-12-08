"""Validate terminal JSONL records against the published schema."""

import json
from pathlib import Path
import sys

import fastjsonschema

SCHEMA = Path(__file__).resolve().parents[1] / "schemas/trial.schema.json"
validate = fastjsonschema.compile(json.loads(SCHEMA.read_text()))


def read_records(paths):
    seen = set()
    records = []
    for path in paths:
        with Path(path).open(encoding="utf-8") as stream:
            for line in stream:
                record = json.loads(line)
                validate(record)
                identity = record["run_id"], record["trial_id"]
                if identity in seen:
                    raise ValueError("duplicate terminal trial record")
                seen.add(identity)
                records.append(record)
    return records


if __name__ == "__main__":
    try:
        records = read_records(sys.argv[1:])
        if not sys.argv[1:]:
            raise ValueError("provide at least one JSONL result file")
        print(json.dumps({"valid_records": len(records)}))
    except Exception as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(1)
