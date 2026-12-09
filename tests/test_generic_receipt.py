"""Generic (non-Permesso) consent receipts are signed and verifiable."""
import tempfile
import unittest
from unittest import mock

from fastapi.testclient import TestClient
from permesso import ed25519
from permesso.authorization import canonical_json

from app import mailer
from app.main import Settings, create_app

GRANTOR = "owner@example.org"


class GenericReceiptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.client = TestClient(create_app(Settings(
            base_url="http://test", data_dir=self.tmp,
            ttl_hours=72, admin_token="test-admin")))

    def test_generic_app_gets_signed_receipt(self):
        subject = {"app": "photo-release", "event": "Festa 2026",
                   "asset": "DSC_001.jpg"}
        with mock.patch.object(mailer, "smtp_configured", return_value=True), \
             mock.patch.object(mailer, "send_link", return_value=True) as snd:
            resp = self.client.post("/requests", json={
                "grantee": "Studio Fotografico",
                "purpose": "Pubblicazione delle foto dell'evento",
                "subject": subject,
                "days": 365,
                "grantor_contact": GRANTOR,
            })
        self.assertEqual(resp.status_code, 200, resp.text)
        req = resp.json()
        self.assertTrue(req["emailed"])
        self.assertIsNone(req["txt_name"])
        code = snd.call_args.kwargs["code"]

        token = req["consent_url"].split("/")[-1]
        page = self.client.post(f"/consent/{token}/email",
                                data={"code": code})
        self.assertEqual(page.status_code, 200, page.text)

        art = self.client.get(
            f"/requests/{req['request_id']}/artifact",
            params={"key": req["operator_secret"]})
        self.assertEqual(art.status_code, 200, art.text)
        doc = art.json()
        self.assertEqual(doc["scheme"], "ed25519")
        grant = doc["grant"]
        self.assertEqual(grant["schema"], "nullaosta.grant/v1")
        self.assertEqual(grant["service"], "nullaosta")
        self.assertEqual(grant["grantee"], "Studio Fotografico")
        self.assertEqual(grant["grantor"], GRANTOR)
        self.assertEqual(grant["subject"], subject)
        self.assertEqual(grant["evidence"], "email_code")
        self.assertIn("expires_at", grant)

        pub = self.client.get("/.well-known/nullaosta.pub").content
        signature = bytes.fromhex(doc["signature"])
        self.assertTrue(ed25519.verify(
            pub, canonical_json(grant), signature))
        self.assertEqual(ed25519.fingerprint(pub), doc["key_id"])

        tampered = dict(grant)
        tampered["purpose"] = "Uso non autorizzato"
        self.assertFalse(ed25519.verify(
            pub, canonical_json(tampered), signature))


if __name__ == "__main__":
    unittest.main()
