"""Cross-implementation test vectors for Nullaosta grant v1."""
import json
import unittest
from pathlib import Path

from permesso import ed25519
from permesso.authorization import canonical_json

VECTOR = json.loads(
    (Path(__file__).resolve().parents[1] / "spec"
     / "test-vectors.json").read_text())


class GrantVectorTests(unittest.TestCase):
    def test_canonical_json_is_stable(self):
        canonical = canonical_json(VECTOR["grant"])
        self.assertEqual(canonical.decode("utf-8"),
                         VECTOR["canonical_json"])
        self.assertEqual(canonical.hex(), VECTOR["canonical_json_hex"])

    def test_signature_and_key_id(self):
        pub = bytes.fromhex(VECTOR["public_key_hex"])
        signature = bytes.fromhex(VECTOR["signature_hex"])
        self.assertEqual(ed25519.fingerprint(pub), VECTOR["key_id"])
        self.assertTrue(ed25519.verify(
            pub, canonical_json(VECTOR["grant"]), signature))

    def test_artifact_envelope_matches(self):
        artifact = VECTOR["artifact"]
        self.assertEqual(artifact["grant"], VECTOR["grant"])
        self.assertEqual(artifact["signature"], VECTOR["signature_hex"])
        self.assertEqual(artifact["key_id"], VECTOR["key_id"])
        self.assertEqual(artifact["scheme"], "ed25519")

    def test_tampering_fails(self):
        pub = bytes.fromhex(VECTOR["public_key_hex"])
        signature = bytes.fromhex(VECTOR["signature_hex"])
        tampered = dict(VECTOR["grant"])
        tampered["purpose"] = "Uso non autorizzato"
        self.assertFalse(ed25519.verify(
            pub, canonical_json(tampered), signature))


if __name__ == "__main__":
    unittest.main()
