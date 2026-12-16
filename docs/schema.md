# Database schema

The connector stores operator-local state only. Soft Pyramid runs no database for this product. SQLite is the default (`sqlite:/data/connector.db`). Postgres is supported through `DATABASE_URL`.

Migrations ship in the repository and run on start when `AUTO_MIGRATE=true`, or via `sp-mail-connector migrate`. Release rollback is a code revert plus flags; the schema stays. Down-migrations are tested in CI for safety, but operators should not drop production data as part of a rollback.

No table holds mail bodies, subjects, recipients, attachments, plaintext passwords, or raw tokens.

## Tables

### connections

One mailbox connection.

| Column | Notes |
| --- | --- |
| id | UUID primary key |
| status | `active`, `needs_reconnect`, `cooling_down`, `revoked` |
| mailbox_address | Display only |
| imap_host, imap_port, imap_security | Security: `tls`, `starttls`, `none` |
| smtp_host, smtp_port, smtp_security | Same security enum |
| imap_username | Shown to the user |
| smtp_username | Null means same as IMAP |
| secret_ciphertext, secret_nonce, wrapped_dek | Envelope-encrypted credential JSON (XChaCha20-Poly1305 with AAD bound to `connection:<id>`) |
| key_version | Operator key version used to wrap the data key |
| insecure_confirmed_at | Set only when security `none` was confirmed |
| sent_copy_mode | `append` or `server_saves` |
| folder_map | Special folder names only (JSON) |
| last_ok_at, created_at, updated_at, revoked_at | Timestamps |

There is no unique constraint on `mailbox_address`. The same mailbox may be added more than once as separate connections.

### oauth_clients

Dynamic client registration metadata: `client_id`, `client_name`, `redirect_uris`, `created_at`. No client secret.

### oauth_codes

Authorization codes stored as keyed HMAC hashes: `code_hash`, `client_id`, `connection_id`, `code_challenge` (S256), `redirect_uri`, `expires_at`, `used_at`.

### oauth_tokens

Access and refresh token hashes: `token_hash`, `kind` (`access` or `refresh`), `connection_id`, `client_id`, `family_id`, `expires_at`, `revoked_at`, `last_used_at`.

### send_records

Send idempotency rows: `connection_id`, `message_id_header`, `status` (`pending`, `sent`, `refused`, `unknown`), truncated SMTP reply fields, `sent_folder_saved`, timestamps. Unique on `(connection_id, message_id_header)`.

### allowlist_entries

Access allow-list patterns when `ACCESS_MODE=allowlist`: exact mailbox address, or a domain with a `domain:` prefix.

### audit_events

Sparse audit trail keyed by connection id and event name. IP values are stored only as salted hashes. No usernames, hosts, subjects, or addresses.

## Not tables

Rate-limit windows, login-failure counters, cool-downs, setup-attempt counters, and per-connection send locks are planned to live in process memory by default, or in Redis when `REDIS_URL` is set. Every key will have a TTL. Secrets and mail content will never go there.

