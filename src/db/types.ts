import type { Generated } from "kysely";

export type ConnectionStatus =
  | "active"
  | "needs_reconnect"
  | "cooling_down"
  | "revoked";

export type MailSecurity = "tls" | "starttls" | "none";
export type SentCopyMode = "append" | "server_saves";
export type OAuthTokenKind = "access" | "refresh";
export type SendRecordStatus = "pending" | "sent" | "refused" | "unknown";
export type AuditEventName =
  | "connected"
  | "password_updated"
  | "token_issued"
  | "token_revoked"
  | "send_sent"
  | "send_refused"
  | "send_unknown"
  | "login_failed"
  | "cooldown_started"
  | "disconnected"
  | "purged";

type Timestamptz = string;
type Bytes = Buffer;

export type ConnectionsTable = {
  id: string;
  status: ConnectionStatus;
  mailbox_address: string;
  imap_host: string;
  imap_port: number;
  imap_security: MailSecurity;
  smtp_host: string;
  smtp_port: number;
  smtp_security: MailSecurity;
  imap_username: string;
  smtp_username: string | null;
  secret_ciphertext: Bytes;
  secret_nonce: Bytes;
  wrapped_dek: Bytes;
  key_version: number;
  insecure_confirmed_at: Timestamptz | null;
  sent_copy_mode: SentCopyMode;
  folder_map: string;
  last_ok_at: Timestamptz | null;
  created_at: Generated<Timestamptz>;
  updated_at: Timestamptz;
  revoked_at: Timestamptz | null;
};

export type OAuthClientsTable = {
  client_id: string;
  client_name: string;
  redirect_uris: string;
  created_at: Generated<Timestamptz>;
};

export type OAuthCodesTable = {
  id: Generated<string>;
  code_hash: Bytes;
  client_id: string;
  connection_id: string;
  code_challenge: string;
  redirect_uri: string;
  expires_at: Timestamptz;
  used_at: Timestamptz | null;
  created_at: Generated<Timestamptz>;
};

export type OAuthTokensTable = {
  id: Generated<string>;
  token_hash: Bytes;
  kind: OAuthTokenKind;
  connection_id: string;
  client_id: string;
  family_id: string;
  expires_at: Timestamptz;
  revoked_at: Timestamptz | null;
  last_used_at: Timestamptz | null;
  created_at: Generated<Timestamptz>;
};

export type SendRecordsTable = {
  id: Generated<string>;
  connection_id: string;
  message_id_header: string;
  status: SendRecordStatus;
  smtp_reply_code: string | null;
  smtp_reply_text: string | null;
  sent_folder_saved: boolean;
  created_at: Generated<Timestamptz>;
  finished_at: Timestamptz | null;
};

export type AllowlistEntriesTable = {
  id: Generated<string>;
  pattern: string;
  note: string | null;
  created_at: Generated<Timestamptz>;
};

export type AuditEventsTable = {
  id: Generated<string>;
  connection_id: string | null;
  event: AuditEventName;
  ip_hash: Bytes | null;
  at: Generated<Timestamptz>;
};

export type Database = {
  connections: ConnectionsTable;
  oauth_clients: OAuthClientsTable;
  oauth_codes: OAuthCodesTable;
  oauth_tokens: OAuthTokensTable;
  send_records: SendRecordsTable;
  allowlist_entries: AllowlistEntriesTable;
  audit_events: AuditEventsTable;
};
