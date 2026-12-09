# Nullaosta Grant v1

Status: **v1**, 2026-12-09.

This document defines the generic Nullaosta consent receipt. It does
**not** define Permesso's `permesso-scan` artifact, which keeps its own
format and verification rules for backward compatibility.

## 1. Envelope

A generic receipt is a JSON object with exactly these top-level members:

```json
{
  "grant": { ... },
  "signature": "<128 lowercase hex characters>",
  "key_id": "<12 lowercase hex characters>",
  "scheme": "ed25519"
}
```

`scheme` MUST be `ed25519`. Verifiers MUST reject unknown schemes.

## 2. Grant object

`grant` is a JSON object with these members:

| Member | Type | Meaning |
|---|---|---|
| `schema` | string | Exactly `nullaosta.grant/v1`. |
| `service` | string | Exactly `nullaosta`. |
| `grantee` | string | Party requesting the consent. |
| `grantor` | string | Party granting it, as bound by the evidence. |
| `purpose` | string | Human-readable purpose shown to the grantor. |
| `subject` | object | Application-defined scope; MUST contain `app`. |
| `evidence` | string | Evidence method used for the ceremony. |
| `granted_at` | string | ISO 8601 timestamp with timezone. |
| `expires_at` | string | ISO 8601 timestamp with timezone. |

`subject.app` identifies the application profile. Other members of
`subject` are opaque to Nullaosta and are signed as-is.

Verifiers MUST reject a `schema` they do not implement. New, incompatible
shapes will use a new schema identifier.

## 3. Canonical JSON

The signature input is the UTF-8 encoding of:

```python
json.dumps(grant, sort_keys=True, separators=(",", ":"))
```

This means:

- object keys are sorted lexicographically;
- there is no insignificant whitespace;
- non-ASCII characters are escaped (`ensure_ascii=True`, the Python
  default), including surrogate pairs for non-BMP characters;
- the byte stream has no trailing newline.

Implementations in other languages MUST reproduce these rules exactly.
In particular, emitting raw UTF-8 for non-ASCII characters produces a
different signature input and will fail verification.

## 4. Signature and key id

- Signature algorithm: **Ed25519** (RFC 8032).
- Signed message: the canonical JSON bytes of `grant`.
- `signature`: lowercase hexadecimal of the 64-byte Ed25519 signature.
- `key_id`: the first 12 lowercase hexadecimal characters of
  `SHA-256(public_key)`, where `public_key` is the raw 32-byte Ed25519
  public key.

## 5. Verification procedure

A verifier MUST:

1. Parse the envelope and require `scheme == "ed25519"`.
2. Require `grant.schema == "nullaosta.grant/v1"`,
   `grant.service == "nullaosta"`, and a string `grant.subject.app`.
3. Obtain the issuer public key from a trusted source: a pinned key or
   `/.well-known/nullaosta.pub` fetched over an authenticated channel.
4. Recompute `key_id` from that public key and compare it with the
   envelope.
5. Canonicalize `grant` as in section 3 and verify the Ed25519
   signature.
6. Parse `granted_at` and `expires_at` as timezone-aware timestamps and
   reject expired grants. Reject malformed timestamps.
7. Evaluate `evidence` and `subject` according to local policy. A valid
   signature proves integrity and issuer key control, not the truth of
   the statements or their legal effect.

## 6. Evidence methods

| Method | Meaning | Limits |
|---|---|---|
| `email_code` | The one-time link and a 6-digit code were sent to `grantor_contact`; the grantor entered the code on the consent page and approved with an explicit POST. | Proves control of the mailbox and possession of the code, not legal identity. |
| `dns_txt` | A TXT record containing the challenge was published at `_permesso-verify.<target>`. | Proves control of the DNS zone, not legal identity. Permesso profile only. |
| `email_click` | Legacy: the one-time link was sent and approved without a code. | Kept for receipts issued before `email_code`; lower assurance. |

Unknown evidence methods MUST be treated as opaque strings. Applications
decide whether they are acceptable; they are not implicitly stronger or
weaker than the methods above.

## 7. Permesso profile

`subject.app == "permesso-scan"` uses a separate artifact:

```json
{
  "authorization": { ... },
  "signature": "...",
  "key_id": "...",
  "scheme": "ed25519"
}
```

It intentionally has no `schema` member and its payload shape is frozen
for compatibility with Permesso 0.7.0. Verify it with
`permesso.authorization.verify()` or an equivalent implementation of
Permesso's authorization contract. The generic grant schema MUST NOT be
applied to this envelope.

## 8. Security and limits

- The issuer seed is the root of trust; protect it as a private key.
- Consent links are one-time and expire server-side.
- Email approval requires a 6-digit code sent with the link. Codes are
  generated with a CSPRNG, stored only as HMAC-SHA-256 keyed by the
  issuer seed, and limited to 5 failed attempts. Resending the email
  rotates the code and resets the counter.
- The audit log is hash-chained and tamper-evident, but not yet
  timestamped by an RFC 3161 authority.
- Cryptographic evidence does not by itself establish legal identity or
  legal validity. Physical-world consent may require stronger evidence
  methods and processes.

## 9. Test vectors

`spec/test-vectors.json` contains a deterministic grant, its canonical
JSON, public key, key id, and signature. The included seed is **for
tests only** and must never be used for real signatures.
