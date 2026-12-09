"""Email approval requires a 6-digit code; storage and lockout rules."""
import hashlib
import hmac
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from app import mailer
from app.main import ConsentService, Settings, create_app

GRANTOR = "owner@example.org"


class EmailCodeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.client = TestClient(create_app(Settings(
            base_url="http://test", data_dir=self.tmp,
            ttl_hours=72, admin_token="test-admin")))

    def _request(self):
        with mock.patch.object(mailer, "smtp_configured", return_value=True), \
             mock.patch.object(mailer, "send_link", return_value=True) as snd:
            resp = self.client.post("/requests", json={
                "grantee": "Agenzia Demo",
                "purpose": "Scansione autorizzata",
                "subject": {"app": "permesso-scan",
                            "target": "client-site.it"},
                "days": 30,
                "grantor_contact": GRANTOR,
            })
        self.assertEqual(resp.status_code, 200, resp.text)
        return resp.json(), snd.call_args.kwargs["code"]

    def _row(self, rid):
        con = sqlite3.connect(str(Path(self.tmp) / "nullaosta.db"))
        con.row_factory = sqlite3.Row
        row = con.execute("SELECT * FROM requests WHERE id=?",
                          (rid,)).fetchone()
        con.close()
        return row

    def test_code_is_six_digits_and_stored_as_hmac(self):
        req, code = self._request()
        self.assertRegex(code, r"^\d{6}$")
        self.assertNotIn("code", req)
        row = self._row(req["request_id"])
        self.assertNotEqual(row["email_code_hash"], code)
        self.assertEqual(len(row["email_code_hash"]), 64)
        self.assertEqual(row["email_code_attempts"], 0)
        seed = (Path(self.tmp) / "nullaosta.seed").read_bytes()
        expected = hmac.new(
            seed, b"nullaosta-email-code:" + code.encode(),
            hashlib.sha256).hexdigest()
        self.assertEqual(row["email_code_hash"], expected)

    def test_code_not_in_audit_log(self):
        req, code = self._request()
        token = req["consent_url"].split("/")[-1]
        self.client.post(f"/consent/{token}/email", data={"code": code})
        audit = self.client.get("/audit", params={"token": "test-admin"})
        self.assertEqual(audit.status_code, 200)
        self.assertNotIn(f'"code": "{code}"', audit.text)

    def test_missing_or_wrong_code_is_rejected(self):
        req, code = self._request()
        token = req["consent_url"].split("/")[-1]
        r = self.client.post(f"/consent/{token}/email", data={})
        self.assertEqual(r.status_code, 403)
        self.assertIn("Codice non valido", r.text)
        self.assertEqual(self._row(req["request_id"])["email_code_attempts"], 1)
        wrong = "000000" if code != "000000" else "000001"
        r = self.client.post(f"/consent/{token}/email",
                             data={"code": wrong})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self._row(req["request_id"])["email_code_attempts"], 2)
        r = self.client.post(f"/consent/{token}/email",
                             data={"code": code})
        self.assertEqual(r.status_code, 200, r.text)

    def test_five_failures_lock_the_code(self):
        req, code = self._request()
        token = req["consent_url"].split("/")[-1]
        wrong = "000000" if code != "000000" else "000001"
        for _ in range(5):
            r = self.client.post(f"/consent/{token}/email",
                                 data={"code": wrong})
            self.assertEqual(r.status_code, 403)
        self.assertEqual(self._row(req["request_id"])["email_code_attempts"], 5)
        r = self.client.post(f"/consent/{token}/email",
                             data={"code": code})
        self.assertEqual(r.status_code, 429)
        self.assertIn("Troppi tentativi", r.text)

    def test_resend_rotates_code_and_resets_attempts(self):
        with mock.patch.object(ConsentService, "new_email_code",
                               side_effect=["111111", "222222"]), \
             mock.patch.object(mailer, "smtp_configured", return_value=True), \
             mock.patch.object(mailer, "send_link", return_value=True) as snd:
            resp = self.client.post("/requests", json={
                "grantee": "Agenzia Demo",
                "purpose": "Scansione autorizzata",
                "subject": {"app": "permesso-scan",
                            "target": "client-site.it"},
                "days": 30,
                "grantor_contact": GRANTOR,
            })
            req = resp.json()
            self.assertEqual(snd.call_args.kwargs["code"], "111111")
            ok = self.client.post(
                f"/requests/{req['request_id']}/resend",
                params={"key": req["operator_secret"],
                        "url": req["consent_url"]})
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertEqual(snd.call_args.kwargs["code"], "222222")
        self.assertEqual(self._row(req["request_id"])["email_code_attempts"], 0)
        token = req["consent_url"].split("/")[-1]
        self.assertEqual(self.client.post(
            f"/consent/{token}/email",
            data={"code": "111111"}).status_code, 403)
        self.assertEqual(self.client.post(
            f"/consent/{token}/email",
            data={"code": "222222"}).status_code, 200)

    def test_code_expires_with_link(self):
        req, code = self._request()
        con = sqlite3.connect(str(Path(self.tmp) / "nullaosta.db"))
        con.execute("UPDATE requests SET expires_at='2020-01-01T00:00:00+00:00'")
        con.commit()
        con.close()
        token = req["consent_url"].split("/")[-1]
        r = self.client.post(f"/consent/{token}/email",
                             data={"code": code})
        self.assertEqual(r.status_code, 410)


if __name__ == "__main__":
    unittest.main()
