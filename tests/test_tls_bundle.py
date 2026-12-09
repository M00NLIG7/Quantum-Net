"""The accepted replay contract keeps only immutable public artifacts inside its root."""

from pathlib import Path
import tempfile
import unittest
import uuid

from tls.bundle import Bundle
from tls.contracts import ContractError, read_json

ROOT = Path(__file__).resolve().parents[1]


class TLSBundleTests(unittest.TestCase):
    def test_public_fixture_bytes_and_manifest_identity_survive(self):
        payload = (ROOT / "fixtures/payload.txt").read_bytes()
        expected = read_json(ROOT / "scenarios/tls/pilot.json")["fixture"]
        with tempfile.TemporaryDirectory() as directory:
            bundle = Bundle(Path(directory) / "bundle", uuid.uuid4().hex)
            name = bundle.put("fixtures/payload.txt", payload, "controller")
            self.assertEqual((bundle.root / name).read_bytes(), payload)
            self.assertEqual(bundle.entries[name]["sha256"], expected["sha256"])
            self.assertEqual(bundle.entries[name]["bytes"], expected["bytes"])

    def test_private_artifact_names_and_pem_delimiters_are_not_written(self):
        payload = (ROOT / "fixtures/payload.txt").read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            bundle = Bundle(Path(directory) / "bundle", uuid.uuid4().hex)
            for name, data in (
                ("leaf.key", payload),
                ("diagnostic.txt", b"-----BEGIN PRIVATE KEY-----\n"),
                ("dsa.txt", b"-----BEGIN DSA PRIVATE KEY-----\n"),
                ("early.txt", b"CLIENT_EARLY_TRAFFIC_SECRET 00 00\n"),
                ("exporter.txt", b"EXPORTER_SECRET 00 00\n"),
                ("early-exporter.txt", b"EARLY_EXPORTER_SECRET 00 00\n"),
            ):
                with self.subTest(name=name), self.assertRaises(ContractError):
                    bundle.put(name, data, "controller")
            self.assertEqual(bundle.entries, {})
            self.assertEqual(list(bundle.root.iterdir()), [])

    def test_artifact_identity_cannot_be_overwritten(self):
        payload = (ROOT / "fixtures/payload.txt").read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            bundle = Bundle(Path(directory) / "bundle", uuid.uuid4().hex)
            bundle.put("payload.txt", payload, "controller")
            with self.assertRaises(ContractError):
                bundle.put("payload.txt", payload + b"changed", "controller")
            self.assertEqual((bundle.root / "payload.txt").read_bytes(), payload)

    def test_symlink_ancestor_cannot_write_outside_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            outside = root / "outside"
            outside.mkdir()
            bundle = Bundle(root / "bundle", uuid.uuid4().hex)
            (bundle.root / "certificates").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ContractError):
                bundle.put(
                    "certificates/public.txt",
                    (ROOT / "fixtures/payload.txt").read_bytes(),
                    "certificate",
                )
            self.assertEqual(list(outside.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
