# Configuration

All settings come from environment variables. Secrets also accept a `_FILE` variant for Docker-style secret mounts. Unknown or out-of-range values stop startup with a plain message.

Copy `.env.example` for placeholders only. Never commit a real `.env`.

## Required

| Variable | Purpose |
| --- | --- |
| `PUBLIC_URL` | Public URL of this instance. Must be `https` unless `ALLOW_INSECURE_LOCAL=true` for localhost testing. |
| `ENCRYPTION_KEY` or `ENCRYPTION_KEY_FILE` | 32-byte operator key, base64. Generate with `sp-mail-connector keygen`. |

The process refuses to start without a key, or with a known sample value.

## Common optional settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite:/data/connector.db` | SQLite path or Postgres URL |
| `REDIS_URL` | unset | Shared counters for multi-replica installs |
| `ACCESS_MODE` | `allowlist` | `allowlist` (empty list means nobody) or `open` |
| `INSTANCE_NAME` | Mail Connector | Operator display name |
| `PRIVACY_URL` | unset | Optional privacy link |
| `SEND_ENABLED` | `true` | Send kill switch |
| `ALLOW_INSECURE_LOCAL` | `false` | Local HTTP testing only. Not for real mail. |
| `AUTO_MIGRATE` | `true` | Run pending migrations on start |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `TRUST_PROXY` | `false` | Trust reverse-proxy headers only behind a known proxy |
| `MAIL_HOST_ALLOWLIST` | empty | Hostnames or CIDRs that may bypass private-address refusal |
| `MAIL_EXTRA_PORTS` | empty | Extra allowed mail ports beyond 993, 143, 465, 587, 25, 2525 |
| `ENCRYPTION_KEY_PREVIOUS` / `_FILE` | unset | Old key during `rotate-key` |

## Limits and timeouts

Section 8 defaults are loaded as validated config. Examples: 60 tool calls per minute per connection (burst 20), 20 sends per hour and 100 per day, TCP connect 10 s, IMAP command 20 s, tool 30 s, send 45 s. Enforcement is planned so breaches will return `MAIL_SERVER_TIMEOUT` and never hang. Out-of-safe-range values (for example sends above 500 per day) refuse startup.

## Mail host policy

User-supplied hosts will be resolved once. Every address will be checked, then the socket will connect to a checked address with no second DNS lookup. Refused ranges are planned to include loopback, private, link-local, CGNAT, multicast, unique-local IPv6, cloud metadata, and the connector's own addresses. A refusal will return only `server address not allowed`.

`MAIL_HOST_ALLOWLIST` is planned to let selected private hosts through. Loopback, link-local, and metadata will stay refused even if listed. Document that risk for operators who enable it.

## Key rotation

1. Keep the old key in `ENCRYPTION_KEY_PREVIOUS_FILE`.
2. Put the new key in `ENCRYPTION_KEY_FILE`.
3. Run `sp-mail-connector rotate-key`.
4. Remove the previous key file after success.

A lost key means every user must reconnect. Keep the key outside the database and outside database backups.

## Telemetry

There is no phone-home, update check, analytics, or crash reporting by default.
