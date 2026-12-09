"""Generic Nullaosta grant receipts (application-agnostic)."""

SCHEMA = "nullaosta.grant/v1"


def artifact(service, row, grantor_email: str, subject: dict) -> dict:
    grant = {
        "schema": SCHEMA,
        "service": "nullaosta",
        "grantee": row["grantee"],
        "grantor": grantor_email,
        "purpose": row["purpose"],
        "subject": subject,
        "evidence": row["evidence"],
        "granted_at": row["evidence_at"],
        "expires_at": service.grant_expiry(row),
    }
    return {
        "grant": grant,
        "signature": service.sign(grant),
        "key_id": service.key_id,
        "scheme": "ed25519",
    }
