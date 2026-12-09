"""Capture configurations must match the implemented native fragmentation evidence boundary."""

import copy
import json
from pathlib import Path
import tempfile
import unittest

from tls.contracts import ContractError, ROOT, read_json, validate_scenario
from tls.runner import Run


class TLSCaptureContractTests(unittest.TestCase):
    def test_reference_fragmentation_cases_remain_supported(self):
        manifest = read_json(ROOT / "scenarios/tls/pilot.json")
        self.assertEqual(validate_scenario(manifest), manifest)

    def test_unsupported_capture_combinations_fail_before_bundle_or_resources(self):
        original = read_json(ROOT / "scenarios/tls/pilot.json")
        fragmented = next(
            case
            for case in original["cases"]
            if case["network"]["profile"] == "fragmented"
        )["network"]
        for profile in (
            "baseline",
            "delay",
            "loss-1",
            "loss-100",
            "upstream",
            "rejection",
        ):
            with (
                self.subTest(profile=profile),
                tempfile.TemporaryDirectory() as directory,
            ):
                manifest = copy.deepcopy(original)
                if profile in ("upstream", "rejection"):
                    case = next(
                        case
                        for case in manifest["cases"]
                        if (
                            case["client"] == "tlsfuzzer"
                            if profile == "upstream"
                            else case["family"] == "certificate"
                        )
                    )
                    case["network"] = copy.deepcopy(fragmented)
                else:
                    case = next(
                        case
                        for case in manifest["cases"]
                        if case["family"] == "network"
                        and case["network"]["profile"] == profile
                    )
                    case["network"]["capture"] = True
                    case["network"]["capabilities"].append("NET_RAW")
                source = Path(directory) / "manifest.json"
                source.write_text(json.dumps(manifest))
                output = Path(directory) / "runs"
                with self.assertRaises(ContractError):
                    Run(source, output, "unneeded-image", "unix:///var/run/docker.sock")
                self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
