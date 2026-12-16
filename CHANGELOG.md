# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Built-in OAuth 2.1 authorization server per instance (RFC 9728 protected resource metadata, RFC 8414 authorization server metadata, RFC 7591 dynamic client registration, PKCE S256, access and refresh tokens with rotation and reuse detection, RFC 7009 revocation). Tokens stored only as keyed HMACs.
- Server-rendered `/connect` and `/manage` pages (inline CSS only, strict CSP, CSRF, no external fonts/scripts/CDNs). `/connect` runs the live connection test and saves only on pass; optional separate SMTP login toggle.
- Operator CLI commands for `allowlist` and `connections` (list without secrets, revoke/purge).
- Envelope encryption AAD bound to connection id before the first connections row is written.
- Minimal authenticated MCP gate at `/mcp` with `mail_connection_info` and connection-scoped stubs for isolation tests.
- Repository hygiene for contributors (`CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `.env.example`).
- Lefthook pre-commit and pre-push gitleaks checks.
- Config loader with startup refusals for missing, invalid, or sample encryption keys and for public use without HTTPS.
- Operator `keygen` CLI and envelope encryption helpers for stored mailbox credentials.
- Kysely schema migrations (SQLite and Postgres) for the seven core tables.
- IMAP/SMTP connection test with SSRF guard (resolve once, connect to checked address, peer check before auth), timeouts, fixed plain failure reasons, and redacted structured logging.
- Dockerfile, compose test stack (Postgres + GreenMail), Dependabot, and GitHub Actions CI (typecheck, lint, unit and integration tests, canary, no-outbound check, gitleaks, audit, dependency review, CodeQL, Docker/Trivy).
