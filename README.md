# Nullaosta

Self-hosted **consent authority** with cryptographic proof. Nullaosta
turns a consent ceremony into a signed, verifiable artifact: a requester
(*grantee*) asks for authorization, the grantor approves or refuses
through a one-time link, and the service issues an Ed25519-signed
receipt with a hash-chained audit log.

Nullaosta is application-agnostic. [Permesso](https://github.com/funkysys-org/permesso)
is the first profile (`permesso-scan`), but any application can request a
generic grant with an arbitrary JSON `subject`: photo releases, access
approvals, document handling, equipment loans, and other digital or
physical activities that need evidence of consent between two parties.

This is the canonical Nullaosta source. The copy under `permesso/service`
(tag `v0.7.0`) is legacy and retained only for rollback.

> Nullaosta provides **technical evidence**. Email proves control of a
> mailbox and DNS proves control of a domain; neither is a certified
> legal identity. The legal value of a consent flow depends on the
> evidence method, the process around it, and the applicable law.

## Features

- Ed25519-signed artifacts and generic grants.
- One-time consent links with server-side expiry.
- Email approval requires a 6-digit code delivered with the link;
  codes are HMAC-protected at rest, limited to 5 attempts, and rotated
  on resend.
- DNS TXT evidence for the Permesso profile.
- Explicit refusal, resend, cancellation, and status reporting.
- Append-only, hash-chained audit log with tamper detection.
- Permesso-compatible `.auth.json` artifacts for `permesso-scan`.
- SQLite storage; no external services required.

## Quickstart (Docker Compose)

```bash
git clone https://github.com/funkysys-org/nullaosta.git
cd nullaosta
cp .env.example .env
$EDITOR .env          # set ADMIN_TOKEN, BASE_URL, optional SMTP
docker compose up -d --build
curl -fsS http://127.0.0.1:8321/healthz; echo
```

The compose file publishes only on `127.0.0.1:8321`; put your TLS
reverse proxy in front of it. The `./data` volume contains the SQLite
database and the issuer seed: **back it up**. The seed is the service
identity; losing it means a new `key_id`.

Health response:

```json
{"ok": true, "key_id": "..."}
```

The public key is served at `/.well-known/nullaosta.pub`.

## Container image (GHCR)

Multi-arch images (`linux/amd64`, `linux/arm64`) are published to
`ghcr.io/funkysys-org/nullaosta`:

- `latest` and `main` — current default branch;
- `0.1.0`, `0.1` — release tags;
- `sha-<short>` — every build.

```bash
docker pull ghcr.io/funkysys-org/nullaosta:0.1.0
docker run --rm \
  -p 127.0.0.1:8321:8321 \
  -e BASE_URL=http://127.0.0.1:8321 \
  -e ADMIN_TOKEN=change-me \
  -v "$PWD/data:/data" \
  ghcr.io/funkysys-org/nullaosta:0.1.0
```

## Run without Docker

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
DATA_DIR=./data BASE_URL=http://127.0.0.1:8321 \
  .venv/bin/uvicorn app.main:create_app --factory --port 8321
```

The app is a factory on purpose: importing `app.main` has no filesystem
side effects.

## API

### Create a request

```bash
curl -fsS -X POST http://127.0.0.1:8321/requests \
  -H 'Content-Type: application/json' \
  -d '{
    "grantee": "Studio Fotografico",
    "purpose": "Pubblicazione delle foto dell evento",
    "subject": {"app": "photo-release", "event": "Festa 2026"},
    "days": 365,
    "grantor_contact": "owner@example.org"
  }'
```

`subject` must contain an `app` string. Everything else is
application-defined JSON and is shown on the consent page and signed
into the receipt.

The response contains:

- `request_id`;
- `consent_url` — the one-time link for the grantor;
- `operator_secret` — required to fetch the artifact or manage the
  request; store it safely;
- `emailed` — whether the link was actually sent;
- `expires_at` — link expiry.

For the Permesso profile, use:

```json
{
  "grantee": "Agenzia Demo",
  "purpose": "Scansione di sicurezza autorizzata",
  "subject": {
    "app": "permesso-scan",
    "target": "client-site.it",
    "scope": "host",
    "ports": "80,443"
  },
  "days": 30,
  "grantor_contact": "owner@client-site.it"
}
```

This profile also returns a DNS TXT challenge (`txt_name`,
`txt_value`) and issues the exact `.auth.json` format verified by
Permesso.

### Consent ceremony

1. The grantor opens `consent_url`.
2. The page shows requester, purpose, subject, and validity.
3. The grantor enters the 6-digit code received in the same email and
   explicitly approves with a POST. Refusal remains possible without
   the code.
4. Approval is possible only through an available evidence method:
   - `email_code` when the link was actually emailed to the grantor;
   - `dns_txt` for the Permesso profile when the TXT record is present.
5. The requester downloads the signed artifact with:

```bash
curl -fsS "http://127.0.0.1:8321/requests/<request_id>/artifact?key=<operator_secret>"
```

### Generic receipt

For any `subject.app` other than `permesso-scan`, the artifact is:

```json
{
  "grant": {
    "schema": "nullaosta.grant/v1",
    "service": "nullaosta",
    "grantee": "Studio Fotografico",
    "grantor": "owner@example.org",
    "purpose": "Pubblicazione delle foto dell evento",
    "subject": {"app": "photo-release", "event": "Festa 2026"},
    "evidence": "email_code",
    "granted_at": "2026-12-09T10:00:00+00:00",
    "expires_at": "2027-12-09T10:00:00+00:00"
  },
  "signature": "<hex Ed25519 signature>",
  "key_id": "<issuer key fingerprint>",
  "scheme": "ed25519"
}
```

Verify the signature over the canonical JSON of `grant`, then check
`key_id`, expiry, and the evidence semantics. Canonical JSON is the
same contract used by Permesso (`permesso.authorization.canonical_json`).

## Protocol and verification

The generic grant schema is versioned as `nullaosta.grant/v1`:

- [specification](spec/grant-v1.md): envelope, canonical JSON,
  signature, key id, evidence methods, and verification procedure;
- [test vectors](spec/test-vectors.json): deterministic cross-language
  inputs and expected signature;
- [generator](spec/generate_vectors.py): reproduces the vectors.

Permesso's `permesso-scan` artifact is a separate profile
(`app/profiles/permesso_scan.py`) and intentionally keeps its original
format. Generic applications use `app/profiles/generic.py`.

## Use with Permesso

On each machine that runs Permesso:

```bash
pip install permesso==0.7.0
curl -fsS https://nullaosta.example.org/.well-known/nullaosta.pub \
  -o nullaosta.pub
permesso authority add nullaosta.pub --name nullaosta
```

Save the downloaded `permesso-scan` artifact as:

```text
~/.permesso/authorizations/<target>.auth.json
```

Permesso verifies it offline with the pinned public key. The private
seed never leaves the Nullaosta server.

## Security and limits

- Email proves control of a mailbox; DNS proves control of a domain.
  Neither is a certified legal identity.
- Email approval uses a 6-digit code sent with the one-time link. The
  code is stored only as HMAC-SHA-256 keyed by the issuer seed, expires
  with the link, and is blocked after 5 failed attempts. Resending the
  email rotates the code and resets the counter. In-flight email
  consents created before this version have no code: resend the email
  to issue one.
- The audit log is hash-chained and tamper-evident, but not yet
  timestamped by an RFC 3161 authority.
- Protect `data/nullaosta.seed` like any other private key.
- Generic applications currently use email evidence when SMTP and
  `grantor_contact` are configured. DNS challenges are specific to the
  Permesso profile in this release.
- Consent for physical activities may need stronger evidence methods
  (operator attestation, documents, WebAuthn, etc.); those are future
  evidence plugins, not implicit guarantees of this release.

## Compatibility

Nullaosta `v0.1.0` is behavior-compatible with the service shipped in
`permesso` 0.7.0. The `permesso-scan` artifact format is unchanged.
Generic receipts now carry the versioned `nullaosta.grant/v1` schema.

## License

MIT — see [LICENSE](LICENSE).
