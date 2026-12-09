# Changelog

## v0.1.0 — 2026-12-09

First standalone release, extracted from `funkysys-org/permesso`
(`service/`).

- Behavior-compatible with the Nullaosta service shipped in Permesso
  0.7.0.
- Generic Ed25519-signed consent receipts for arbitrary `subject.app`.
- Permesso `permesso-scan` profile with DNS/email evidence and
  compatible `.auth.json` artifacts.
- Hash-chained audit log, one-time links, refusal, resend, cancellation,
  and status reporting.
- Import-safe app factory: importing `app.main` has no filesystem side
  effects; the container runs `uvicorn app.main:create_app --factory`.
- Protocol v1: generic receipts carry `schema: nullaosta.grant/v1`;
  verification rules and deterministic test vectors live in `spec/`.
- The `permesso-scan` profile is isolated in
  `app/profiles/permesso_scan.py`; its `.auth.json` format is unchanged.
- This repository is now the canonical Nullaosta source; the copy in
  `permesso/service` is legacy and retained only for rollback.
- CI now publishes multi-arch (`linux/amd64`, `linux/arm64`) images to
  `ghcr.io/funkysys-org/nullaosta` on `main` and `v*` tags, with
  `latest`/`main`, semver and `sha-*` tags.
- Email approval now requires a 6-digit code delivered with the
  one-time link. Codes are CSPRNG-generated, HMAC-protected at rest,
  limited to 5 failed attempts, and rotated on resend. New evidence
  method: `email_code` (`email_click` remains as legacy evidence).
  In-flight email consents created before this version have no code:
  resend the email to issue one.
