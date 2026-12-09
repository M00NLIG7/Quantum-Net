"""The accepted replay contract rejects internally contradictory real replay records."""

import copy
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tls.bundle import encoded
from tls.contracts import ContractError, read_json
from tls.recompute import reconstruct


@unittest.skipUnless(
    os.environ.get("QNET_TLS_REPLAY_BUNDLE"), "requires an actual active-replay bundle"
)
class TLSReplayEvidenceTests(unittest.TestCase):
    def test_replay_identity_and_origin_corruptions_are_rejected(self):
        source = Path(os.environ["QNET_TLS_REPLAY_BUNDLE"])
        reconstruct(source)
        original = read_json(source / "replay.json")
        for defect in (
            "shape",
            "source",
            "manifest",
            "architecture",
            "image_flag",
            "binary_flags",
            "unknown_field",
            "origin",
            "invalid_json",
        ):
            with (
                self.subTest(defect=defect),
                tempfile.TemporaryDirectory() as directory,
            ):
                bundle = Path(directory) / "bundle"
                shutil.copytree(source, bundle)
                replay = copy.deepcopy(original)
                if defect == "shape":
                    replay = []
                elif defect == "source":
                    replay["original"]["source_commit"] = "0" * 40
                elif defect == "manifest":
                    replay["original"]["manifest_sha256"] = "0" * 64
                elif defect == "architecture":
                    replay["original"]["image"]["architecture"] = (
                        "amd64"
                        if replay["original"]["image"]["architecture"] == "arm64"
                        else "arm64"
                    )
                elif defect == "image_flag":
                    replay["image_identity_changed"] = not replay[
                        "image_identity_changed"
                    ]
                elif defect == "binary_flags":
                    replay["binary_identities_changed"] = (
                        [] if replay["binary_identities_changed"] else ["go"]
                    )
                elif defect == "unknown_field":
                    replay["command"] = "$(id)"
                data = b"{" if defect == "invalid_json" else encoded(replay)
                (bundle / "replay.json").write_bytes(data)
                index = read_json(bundle / "evidence.json")
                entry = next(
                    item for item in index["entries"] if item["path"] == "replay.json"
                )
                entry.update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
                if defect == "origin":
                    entry["origin"] = "client"
                (bundle / "evidence.json").write_bytes(encoded(index))
                with self.assertRaises(ContractError):
                    reconstruct(bundle)


if __name__ == "__main__":
    unittest.main()
