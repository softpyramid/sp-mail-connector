# Contributing

Thanks for helping improve Soft Pyramid Mail Connector.

## Basics

- Open pull requests against `main`.
- Keep changes focused and reviewable.
- Sign every commit with a [Developer Certificate of Origin](https://developercertificate.org/) sign-off (`git commit -s`).
- Automated tests are required. Add or update unit and/or integration tests with every behavior change.
- CI must be green before review.

## Secrets and fixtures

- Never commit real mail, real credentials, tokens, keys, customer names, or Soft Pyramid internal data.
- Use `example.com` / `example.test` hosts and synthetic fixtures only.
- `.env.example` must stay placeholders only. Do not add a usable encryption key to the repository.
- Pre-commit runs `gitleaks protect --staged`. Pre-push runs `gitleaks detect`. A finding blocks the push.

## Local setup

1. Use Node.js 22 LTS.
2. `npm ci`
3. Copy `.env.example` to `.env` and generate a key with `npm run keygen`.
4. `npm run typecheck`
5. `npm run lint`
6. `npm run test:unit`
7. For integration tests, start the compose test stack and run `npm run test:integration`.

## Code style

- TypeScript, strict mode.
- Prefer small modules with plain error messages at trust boundaries.
- Do not log passwords, tokens, auth headers, message bodies, subjects, or attachment content.
