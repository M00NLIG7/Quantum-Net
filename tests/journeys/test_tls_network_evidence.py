"""Real network/capture bundles must reject contradictory completion and impairment evidence."""

import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tls.bundle import encoded
from tls.contracts import ContractError, read_json
from tls.recompute import reconstruct


def replace_artifact(bundle, path, data, origin=None):
    (bundle / path).write_bytes(data)
    index = read_json(bundle / "evidence.json")
    entry = next(item for item in index["entries"] if item["path"] == path)
    entry.update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
    if origin is not None:
        entry["origin"] = origin
    (bundle / "evidence.json").write_bytes(encoded(index))


@unittest.skipUnless(
    os.environ.get("QNET_TLS_BUNDLE"), "requires real network-profile evidence"
)
class TLSNetworkEvidenceTests(unittest.TestCase):
    def test_capture_completion_receipts_must_match_the_pcap(self):
        source = Path(os.environ["QNET_TLS_BUNDLE"])
        reconstruct(source)
        prefix = "cases/go-to-go-network-fragmented/1/"
        for defect in ("exit", "kernel_drops", "bytes", "packets", "ready", "origin"):
            with (
                self.subTest(defect=defect),
                tempfile.TemporaryDirectory() as directory,
            ):
                bundle = Path(directory) / "bundle"
                shutil.copytree(source, bundle)
                if defect == "exit":
                    statuses = read_json(bundle / (prefix + "exits.json"))
                    statuses["capture"] = 2
                    replace_artifact(bundle, prefix + "exits.json", encoded(statuses))
                else:
                    path = prefix + "capture.stderr.txt"
                    records = [
                        json.loads(line)
                        for line in (bundle / path).read_text().splitlines()
                    ]
                    if defect == "ready":
                        records[0]["interface"] = "lo"
                    elif defect != "origin":
                        records[-1][defect] += 1
                    data = b"".join(encoded(record) for record in records)
                    replace_artifact(
                        bundle, path, data, "client" if defect == "origin" else None
                    )
                with self.assertRaises(ContractError):
                    reconstruct(bundle)

    def test_impairment_requires_consistent_counters_and_actual_drop_activity(self):
        source = Path(os.environ["QNET_TLS_BUNDLE"])
        reconstruct(source)
        prefix = "cases/go-to-go-network-loss-100/1/"
        for defect in (
            "empty_counters",
            "counter_type",
            "identity",
            "counter_regression",
            "missing_qdisc_counters",
            "qdisc_identity",
            "no_activity",
        ):
            with (
                self.subTest(defect=defect),
                tempfile.TemporaryDirectory() as directory,
            ):
                bundle = Path(directory) / "bundle"
                shutil.copytree(source, bundle)
                before = read_json(bundle / (prefix + "network-before.json"))
                after = read_json(bundle / (prefix + "network-after.json"))
                if defect == "empty_counters":
                    after["client"]["link"][0]["stats64"] = {}
                elif defect == "counter_type":
                    after["client"]["link"][0]["stats64"]["tx"]["packets"] = "1"
                elif defect == "identity":
                    after["client"]["link"][0]["ifindex"] += 1
                elif defect == "counter_regression":
                    before["client"]["link"][0]["stats64"]["rx"]["packets"] = (
                        after["client"]["link"][0]["stats64"]["rx"]["packets"] + 1
                    )
                    replace_artifact(
                        bundle, prefix + "network-before.json", encoded(before)
                    )
                elif defect == "missing_qdisc_counters":
                    after["client"]["qdisc"] = re.sub(
                        r"^\s*Sent.*\n",
                        "",
                        after["client"]["qdisc"],
                        flags=re.MULTILINE,
                    )
                elif defect == "qdisc_identity":
                    after["client"]["qdisc"] = re.sub(
                        r"(?m)^(qdisc netem )\S+",
                        r"\g<1>ffff:",
                        after["client"]["qdisc"],
                    )
                else:
                    after = copy.deepcopy(before)
                replace_artifact(bundle, prefix + "network-after.json", encoded(after))
                with self.assertRaises(ContractError):
                    reconstruct(bundle)


if __name__ == "__main__":
    unittest.main()
