import {
  decryptMailboxSecret,
  encryptMailboxSecret,
  type MailboxSecretPayload,
} from "../crypto/envelope.js";
import type { OperatorKeyMaterial } from "../crypto/keys.js";
import type { Db } from "../db/client.js";
import type {
  ConnectionStatus,
  MailSecurity,
  SentCopyMode,
} from "../db/types.js";
import { revokeAllTokensForConnection } from "../oauth/tokens.js";
import { defaultSentCopyMode } from "../providers/known-providers.js";
import { newId } from "../util/ids.js";
import { nowIso } from "../util/time.js";

export type CreateConnectionInput = {
  mailboxAddress: string;
  imapHost: string;
  imapPort: number;
  imapSecurity: MailSecurity;
  smtpHost: string;
  smtpPort: number;
  smtpSecurity: MailSecurity;
  imapUsername: string;
  smtpUsername: string | null;
  secret: MailboxSecretPayload;
  insecureConfirmed: boolean;
  sentCopyMode?: SentCopyMode;
};

export type PublicConnection = {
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
};

const PUBLIC_COLUMNS = [
  "id",
  "status",
  "mailbox_address",
  "imap_host",
  "imap_port",
  "imap_security",
  "smtp_host",
  "smtp_port",
  "smtp_security",
  "imap_username",
  "smtp_username",
] as const;

export async function createConnection(
  db: Db,
  keys: OperatorKeyMaterial,
  input: CreateConnectionInput,
): Promise<PublicConnection> {
  const id = newId();
  // AAD must bind before the first connections row is written.
  const encrypted = await encryptMailboxSecret(keys, input.secret, {
    connectionId: id,
  });
  const now = nowIso();
  await db
    .insertInto("connections")
    .values({
      id,
      status: "active",
      mailbox_address: input.mailboxAddress,
      imap_host: input.imapHost,
      imap_port: input.imapPort,
      imap_security: input.imapSecurity,
      smtp_host: input.smtpHost,
      smtp_port: input.smtpPort,
      smtp_security: input.smtpSecurity,
      imap_username: input.imapUsername,
      smtp_username: input.smtpUsername,
      secret_ciphertext: encrypted.ciphertext,
      secret_nonce: encrypted.nonce,
      wrapped_dek: encrypted.wrappedDek,
      key_version: encrypted.keyVersion,
      insecure_confirmed_at: input.insecureConfirmed ? now : null,
      sent_copy_mode:
        input.sentCopyMode ?? defaultSentCopyMode(input.mailboxAddress),
      folder_map: "{}",
      last_ok_at: now,
      created_at: now,
      updated_at: now,
      revoked_at: null,
    })
    .execute();

  await db
    .insertInto("audit_events")
    .values({
      id: newId(),
      connection_id: id,
      event: "connected",
      ip_hash: null,
      at: now,
    })
    .execute();

  return {
    id,
    status: "active",
    mailbox_address: input.mailboxAddress,
    imap_host: input.imapHost,
    imap_port: input.imapPort,
    imap_security: input.imapSecurity,
    smtp_host: input.smtpHost,
    smtp_port: input.smtpPort,
    smtp_security: input.smtpSecurity,
    imap_username: input.imapUsername,
    smtp_username: input.smtpUsername,
  };
}

export async function getConnection(
  db: Db,
  connectionId: string,
): Promise<PublicConnection | null> {
  const row = await db
    .selectFrom("connections")
    .select([...PUBLIC_COLUMNS])
    .where("id", "=", connectionId)
    .executeTakeFirst();
  return row ?? null;
}

export async function listConnectionsPublic(db: Db): Promise<PublicConnection[]> {
  return db
    .selectFrom("connections")
    .select([...PUBLIC_COLUMNS])
    .where("status", "!=", "revoked")
    .orderBy("created_at")
    .execute();
}

export async function findByUsernameHost(
  db: Db,
  imapUsername: string,
  imapHost: string,
): Promise<PublicConnection[]> {
  return db
    .selectFrom("connections")
    .select([...PUBLIC_COLUMNS])
    .where("imap_username", "=", imapUsername)
    .where("imap_host", "=", imapHost)
    .where("status", "!=", "revoked")
    .execute();
}

export async function loadMailboxSecret(
  db: Db,
  keys: OperatorKeyMaterial,
  connectionId: string,
): Promise<MailboxSecretPayload | null> {
  const row = await db
    .selectFrom("connections")
    .select([
      "id",
      "secret_ciphertext",
      "secret_nonce",
      "wrapped_dek",
      "key_version",
      "status",
    ])
    .where("id", "=", connectionId)
    .executeTakeFirst();
  if (!row || row.status === "revoked") return null;
  return decryptMailboxSecret(
    keys,
    {
      ciphertext: row.secret_ciphertext,
      nonce: row.secret_nonce,
      wrappedDek: row.wrapped_dek,
      keyVersion: row.key_version,
    },
    { connectionId: row.id },
  );
}

export async function updateConnectionSecret(
  db: Db,
  keys: OperatorKeyMaterial,
  connectionId: string,
  secret: MailboxSecretPayload,
  status: ConnectionStatus,
  options?: { smtpUsername?: string | null },
): Promise<void> {
  const encrypted = await encryptMailboxSecret(keys, secret, { connectionId });
  const now = nowIso();
  const patch: {
    secret_ciphertext: Buffer;
    secret_nonce: Buffer;
    wrapped_dek: Buffer;
    key_version: number;
    status: ConnectionStatus;
    updated_at: string;
    last_ok_at?: string;
    smtp_username?: string | null;
  } = {
    secret_ciphertext: encrypted.ciphertext,
    secret_nonce: encrypted.nonce,
    wrapped_dek: encrypted.wrappedDek,
    key_version: encrypted.keyVersion,
    status,
    updated_at: now,
  };
  if (status === "active") {
    patch.last_ok_at = now;
  }
  if (options && "smtpUsername" in options) {
    patch.smtp_username = options.smtpUsername ?? null;
  }
  await db
    .updateTable("connections")
    .set(patch)
    .where("id", "=", connectionId)
    .execute();

  await db
    .insertInto("audit_events")
    .values({
      id: newId(),
      connection_id: connectionId,
      event: "password_updated",
      ip_hash: null,
      at: now,
    })
    .execute();
}

export async function setConnectionStatus(
  db: Db,
  connectionId: string,
  status: ConnectionStatus,
): Promise<void> {
  await db
    .updateTable("connections")
    .set({ status, updated_at: nowIso() })
    .where("id", "=", connectionId)
    .execute();
}

/**
 * Disconnect: delete stored credentials and cached mail data, revoke tokens.
 * Subsequent calls on this connection id are refused.
 */
export async function disconnectConnection(
  db: Db,
  connectionId: string,
): Promise<boolean> {
  const existing = await db
    .selectFrom("connections")
    .select(["id"])
    .where("id", "=", connectionId)
    .executeTakeFirst();
  if (!existing) return false;

  await revokeAllTokensForConnection(db, connectionId);
  await db
    .deleteFrom("send_records")
    .where("connection_id", "=", connectionId)
    .execute();
  await db.deleteFrom("connections").where("id", "=", connectionId).execute();

  await db
    .insertInto("audit_events")
    .values({
      id: newId(),
      connection_id: connectionId,
      event: "disconnected",
      ip_hash: null,
      at: nowIso(),
    })
    .execute();

  return true;
}
