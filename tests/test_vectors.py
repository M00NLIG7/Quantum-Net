"""Independent expected values required by the approved research profile."""

import json
from pathlib import Path
import unittest

from quantum_net.crypto import load_oqs

VECTORS = json.loads(
    (Path(__file__).parents[1] / "fixtures/independent.json").read_text()
)


class ReferenceTests(unittest.TestCase):
    def test_mlkem_expected_public_key_and_shared_secret(self):
        oqs = load_oqs()
        for case in VECTORS["mlkem"]:
            vector = case["test"]
            with oqs.KeyEncapsulation("ML-KEM-768") as key:
                actual = key.generate_keypair_seed(bytes.fromhex(vector["seed"]))
                self.assertEqual(actual, bytes.fromhex(vector["ek"]))
                self.assertEqual(
                    key.decap_secret(bytes.fromhex(vector["c"])),
                    bytes.fromhex(vector["K"]),
                )

    def test_mldsa_independent_valid_and_invalid_signatures(self):
        oqs = load_oqs()
        for case in VECTORS["mldsa"]:
            vector = case["test"]
            with oqs.Signature("ML-DSA-65") as verifier:
                try:
                    valid = verifier.verify(
                        bytes.fromhex(vector["msg"]),
                        bytes.fromhex(vector["sig"]),
                        bytes.fromhex(case["publicKey"]),
                    )
                except ValueError:
                    valid = False
                self.assertEqual(valid, vector["result"] == "valid", vector["tcId"])


if __name__ == "__main__":
    unittest.main()
