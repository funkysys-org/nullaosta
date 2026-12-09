#!/usr/bin/env python3
"""Generate deterministic Nullaosta grant v1 test vectors.

The embedded seed is public test material. Never use it for real grants.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from permesso import ed25519  # noqa: E402
from permesso.authorization import canonical_json  # noqa: E402

from app.profiles.generic import SCHEMA  # noqa: E402

SEED = bytes(range(32))


def main() -> None:
    public_key = ed25519.public_key(SEED)
    grant = {
        "schema": SCHEMA,
        "service": "nullaosta",
        "grantee": "Studio Fotografico",
        "grantor": "owner@example.org",
        "purpose": "Pubblicazione delle foto dell'evento — città",
        "subject": {
            "app": "photo-release",
            "event": "Festa 2026",
            "asset": "DSC_001.jpg",
        },
        "evidence": "email_click",
        "granted_at": "2026-12-09T10:00:00+00:00",
        "expires_at": "2027-12-09T10:00:00+00:00",
    }
    canonical = canonical_json(grant)
    signature = ed25519.sign(SEED, canonical)
    key_id = ed25519.fingerprint(public_key)
    vector = {
        "warning": "TEST ONLY: the seed is public; never use it for real grants.",
        "seed_hex": SEED.hex(),
        "public_key_hex": public_key.hex(),
        "key_id": key_id,
        "grant": grant,
        "canonical_json": canonical.decode("utf-8"),
        "canonical_json_hex": canonical.hex(),
        "signature_hex": signature.hex(),
        "artifact": {
            "grant": grant,
            "signature": signature.hex(),
            "key_id": key_id,
            "scheme": "ed25519",
        },
    }
    out = Path(__file__).with_name("test-vectors.json")
    out.write_text(json.dumps(vector, indent=2, ensure_ascii=False) + "\n")
    print(out)


if __name__ == "__main__":
    main()
