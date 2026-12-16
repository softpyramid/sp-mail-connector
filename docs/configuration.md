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

User-supplied hosts are resolved once. Every address is checked (including unwrapped IPv4-mapped / NAT64 forms), then the socket connects to a checked address with no second DNS lookup. A post-connect peer-IP check runs before authentication. Refused ranges include loopback, unspecified, private, link-local (all of `fe80::/10`), CGNAT, multicast (`224.0.0.0/4`, `ff00::/8`), unique-local IPv6, `0.0.0.0/8`, `192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`, broadcast, cloud metadata, and the connector's own addresses. A refusal returns only `server address not allowed`.

`MAIL_HOST_ALLOWLIST` can let selected private hosts through (hostnames or IPv4 CIDRs; IPv6 CIDRs are refused at config load). Loopback, link-local, multicast, reserved, and metadata stay refused even if listed. Document that risk for operators who enable it.

## Key rotation

1. Keep the old key in `ENCRYPTION_KEY_PREVIOUS_FILE`.
2. Put the new key in `ENCRYPTION_KEY_FILE`.
3. Run `sp-mail-connector rotate-key`.
4. Remove the previous key file after success.

A lost key means every user must reconnect. Keep the key outside the database and outside database backups.

## Operator CLI

```text
sp-mail-connector allowlist list
sp-mail-connector allowlist add user@example.test --note "optional"
sp-mail-connector allowlist add domain:example.test
sp-mail-connector allowlist remove user@example.test
sp-mail-connector connections list
sp-mail-connector connections revoke <connection-id>
sp-mail-connector connections purge <connection-id>
```

`ACCESS_MODE=allowlist` (default) refuses new connects until an address or `domain:` pattern is listed. CLI output never includes passwords or tokens.

## Auth pages

- `/oauth/authorize` starts the OAuth authorize flow and redirects to `/connect`.
- `/connect` is the mailbox setup form (and authorize page).
- `/manage` lets a user sign in with the live mail password, reconnect, and disconnect.
- Unauthenticated `/mcp` requests return HTTP 401 with `WWW-Authenticate: Bearer resource_metadata="…/.well-known/oauth-protected-resource"`.

## Telemetry

There is no phone-home, update check, analytics, or crash reporting by default.
