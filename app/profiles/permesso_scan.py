"""Permesso scan profile: request validation and .auth.json artifacts.

This is the only place that knows about Permesso's target/ports model.
The generic Nullaosta core treats ``subject`` as opaque JSON.
"""
from .. import dnsquery

APP = "permesso-scan"


def normalize_ports(value) -> str | None:
    """'80,443,22' (or a list) -> canonical '22,80,443'; None if invalid."""
    if value is None:
        return None
    if isinstance(value, str):
        raw = [p.strip() for p in value.split(",") if p.strip()]
    elif isinstance(value, list):
        raw = [str(p).strip() for p in value]
    else:
        return None
    try:
        nums = [int(p) for p in raw]
    except ValueError:
        return None
    if not nums or any(n < 1 or n > 65535 for n in nums):
        return None
    return ",".join(str(n) for n in sorted(set(nums)))


def normalize_request(subject: dict) -> dict:
    """Validate and canonicalise a permesso-scan subject in place."""
    target = str(subject.get("target", "")).strip()
    if not target:
        raise ValueError("permesso-scan needs subject.target")
    subject["target"] = target.lower()
    subject.setdefault("scope", "host")
    if subject.get("ports") is not None:
        ports = normalize_ports(subject["ports"])
        if ports is None:
            raise ValueError(
                "subject.ports must be comma-separated integers 1-65535 "
                "(e.g. '80,443,22')")
        subject["ports"] = ports
    return subject


def challenge_name(subject: dict) -> str | None:
    """DNS challenge name for domain targets, or None for IP/local ones."""
    target = str(subject.get("target", ""))
    if target and "." in target and not target[0].isdigit():
        return dnsquery.challenge_name(target)
    return None


def artifact(service, row, grantor_email: str, subject: dict) -> dict:
    """Build the exact .auth.json document Permesso's gate verifies."""
    payload = {
        "product": "permesso",
        "target": str(subject.get("target", "")).lower().strip(),
        "scope": subject.get("scope", "host"),
        "owner": grantor_email,
        "issuer": "nullaosta",
        "evidence": row["evidence"],
        "issued_at": row["evidence_at"],
        "expires_at": service.grant_expiry(row),
    }
    ports = normalize_ports(subject.get("ports"))
    if ports:
        # The grantor saw and authorized THESE ports on the consent page;
        # Permesso's gate refuses anything else.
        payload["ports"] = [int(p) for p in ports.split(",")]
    return {
        "authorization": payload,
        "signature": service.sign(payload),
        "key_id": service.key_id,
        "scheme": "ed25519",
    }
