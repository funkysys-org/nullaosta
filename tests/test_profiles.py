"""Profile registry and isolation of Permesso-specific behaviour."""
import unittest
from unittest import mock

from app import profiles
from app.profiles import generic, permesso_scan


class ProfileRegistryTests(unittest.TestCase):
    def test_only_permesso_scan_is_specialised(self):
        self.assertIs(profiles.get("permesso-scan"), permesso_scan)
        self.assertIsNone(profiles.get("photo-release"))
        self.assertIsNone(profiles.get(None))

    def test_normalize_request(self):
        subject = {"app": "permesso-scan", "target": " Example.COM ",
                   "ports": "443,80,443"}
        out = permesso_scan.normalize_request(subject)
        self.assertEqual(out["target"], "example.com")
        self.assertEqual(out["scope"], "host")
        self.assertEqual(out["ports"], "80,443")

    def test_invalid_ports_are_rejected(self):
        with self.assertRaises(ValueError):
            permesso_scan.normalize_request(
                {"app": "permesso-scan", "target": "x.it",
                 "ports": "80.443"})

    def test_challenge_name_only_for_domains(self):
        self.assertTrue(permesso_scan.challenge_name(
            {"target": "example.com"}).startswith("_permesso-verify."))
        self.assertIsNone(permesso_scan.challenge_name(
            {"target": "127.0.0.1"}))
        self.assertIsNone(permesso_scan.challenge_name(
            {"target": "localhost"}))

    def test_generic_artifact_has_versioned_schema(self):
        svc = mock.Mock()
        svc.sign.return_value = "sig"
        svc.key_id = "kid"
        svc.grant_expiry.return_value = "2027-01-01T00:00:00+00:00"
        row = {"grantee": "G", "purpose": "P", "evidence": "email_click",
               "evidence_at": "2026-01-01T00:00:00+00:00", "days": 30}
        doc = generic.artifact(svc, row, "grantor@example.org",
                               {"app": "photo-release"})
        self.assertEqual(doc["grant"]["schema"], "nullaosta.grant/v1")
        self.assertEqual(doc["signature"], "sig")
        svc.sign.assert_called_once_with(doc["grant"])

    def test_permesso_artifact_shape_is_unchanged(self):
        svc = mock.Mock()
        svc.sign.return_value = "sig"
        svc.key_id = "kid"
        svc.grant_expiry.return_value = "2027-01-01T00:00:00+00:00"
        row = {"evidence": "dns_txt",
               "evidence_at": "2026-01-01T00:00:00+00:00", "days": 30}
        doc = permesso_scan.artifact(
            svc, row, "owner@example.org",
            {"app": "permesso-scan", "target": "Example.com",
             "scope": "host", "ports": "443,80"})
        auth = doc["authorization"]
        self.assertEqual(auth["target"], "example.com")
        self.assertEqual(auth["ports"], [80, 443])
        self.assertNotIn("schema", auth)
        self.assertEqual(doc["scheme"], "ed25519")


if __name__ == "__main__":
    unittest.main()
