#!/usr/bin/env python3
"""Qualify the reference pilot's deliberate failures without reclassifying them."""

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tls.contracts import ContractError, ROOT, load_scenario
from tls.recompute import reconstruct
from tls.verdicts import exit_code


def qualify(bundle):
    result = reconstruct(bundle)
    reference = load_scenario(ROOT / "scenarios/tls/pilot.json")
    if result["manifest"] != reference:
        raise ContractError("qualification requires the complete reference manifest")
    if (
        result["setup_error"]
        or result["cancelled"]
        or not result["cleanup"]["complete"]
    ):
        raise ContractError("setup, cancellation or cleanup prevents qualification")
    if (
        result["counts"]["not_started"]
        or result["counts"]["missing"]
        or result["counts"]["error"]
    ):
        raise ContractError("reference coverage is incomplete")
    failures = 0
    by_id = {row["case_id"]: row for row in result["cases"]}
    for row in result["cases"]:
        observed = row["observed"]
        if row["case_id"].endswith("-regression-after"):
            failures += 1
            if (
                row["verdict"],
                row["reason"],
                observed["handshake"],
                observed["group_id"],
                observed["chain"],
                observed["name"],
                observed["application"],
            ) != (
                "fail",
                "required_hybrid_absent",
                "established",
                29,
                "verified",
                "verified",
                "verified",
            ):
                raise ContractError(
                    "the controlled downgrade did not fail for its intended reason"
                )
            prefix = row["case_id"].removesuffix("regression-after")
            for suffix, group in (
                ("regression-before", 4588),
                ("allowed-fallback", 29),
                ("regression-restored", 4588),
            ):
                control = by_id[prefix + suffix]
                if (
                    control["verdict"] != "pass"
                    or control["observed"]["group_id"] != group
                    or control["observed"]["certificate_sha256"]
                    != observed["certificate_sha256"]
                    or control["observed"]["payload_sha256"]
                    != observed["payload_sha256"]
                ):
                    raise ContractError("matched regression controls do not reconcile")
        elif row["required"] and row["verdict"] != "pass":
            raise ContractError("mandatory reference case did not pass")
        elif not row["required"] and exit_code([row]) != 0:
            raise ContractError("diagnostic coverage contains a blocking failure")
    if failures != 4 or result["exit_code"] != 1:
        raise ContractError("reference regression count or exit changed")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = qualify(args.bundle)
    except (ContractError, OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(
        "Reference qualification passed; four deliberate policy failures remain failures."
    )
    print(result["counts"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
