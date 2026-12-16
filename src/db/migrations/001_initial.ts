import type { Kysely } from "kysely";

/**
 * Initial schema for SQLite and Postgres.
 * Encrypted credential columns are opaque blobs; see docs/schema.md.
 */

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function upSqlite(db: Kysely<any>): Promise<void> {
  await db.schema
    .createTable("connections")
    .addColumn("id", "text", (c) => c.primaryKey().notNull())
    .addColumn("status", "text", (c) => c.notNull())
    .addColumn("mailbox_address", "text", (c) => c.notNull())
    .addColumn("imap_host", "text", (c) => c.notNull())
    .addColumn("imap_port", "integer", (c) => c.notNull())
    .addColumn("imap_security", "text", (c) => c.notNull())
    .addColumn("smtp_host", "text", (c) => c.notNull())
    .addColumn("smtp_port", "integer", (c) => c.notNull())
    .addColumn("smtp_security", "text", (c) => c.notNull())
    .addColumn("imap_username", "text", (c) => c.notNull())
    .addColumn("smtp_username", "text")
    .addColumn("secret_ciphertext", "blob", (c) => c.notNull())
    .addColumn("secret_nonce", "blob", (c) => c.notNull())
    .addColumn("wrapped_dek", "blob", (c) => c.notNull())
    .addColumn("key_version", "integer", (c) => c.notNull())
    .addColumn("insecure_confirmed_at", "text")
    .addColumn("sent_copy_mode", "text", (c) => c.notNull())
    .addColumn("folder_map", "text", (c) => c.notNull().defaultTo("{}"))
    .addColumn("last_ok_at", "text")
    .addColumn("created_at", "text", (c) => c.notNull())
    .addColumn("updated_at", "text", (c) => c.notNull())
    .addColumn("revoked_at", "text")
    .execute();

  await db.schema
    .createTable("oauth_clients")
    .addColumn("client_id", "text", (c) => c.primaryKey().notNull())
    .addColumn("client_name", "text", (c) => c.notNull())
    .addColumn("redirect_uris", "text", (c) => c.notNull())
    .addColumn("created_at", "text", (c) => c.notNull())
    .execute();

  await db.schema
    .createTable("oauth_codes")
    .addColumn("id", "text", (c) => c.primaryKey().notNull())
    .addColumn("code_hash", "blob", (c) => c.notNull().unique())
    .addColumn("client_id", "text", (c) => c.notNull())
    .addColumn("connection_id", "text", (c) => c.notNull())
    .addColumn("code_challenge", "text", (c) => c.notNull())
    .addColumn("redirect_uri", "text", (c) => c.notNull())
    .addColumn("expires_at", "text", (c) => c.notNull())
    .addColumn("used_at", "text")
    .addColumn("created_at", "text", (c) => c.notNull())
    .execute();

  await db.schema
    .createTable("oauth_tokens")
    .addColumn("id", "text", (c) => c.primaryKey().notNull())
    .addColumn("token_hash", "blob", (c) => c.notNull().unique())
    .addColumn("kind", "text", (c) => c.notNull())
    .addColumn("connection_id", "text", (c) => c.notNull())
    .addColumn("client_id", "text", (c) => c.notNull())
    .addColumn("family_id", "text", (c) => c.notNull())
    .addColumn("expires_at", "text", (c) => c.notNull())
    .addColumn("revoked_at", "text")
    .addColumn("last_used_at", "text")
    .addColumn("created_at", "text", (c) => c.notNull())
    .execute();

  await db.schema
    .createTable("send_records")
    .addColumn("id", "text", (c) => c.primaryKey().notNull())
    .addColumn("connection_id", "text", (c) => c.notNull())
    .addColumn("message_id_header", "text", (c) => c.notNull())
    .addColumn("status", "text", (c) => c.notNull())
    .addColumn("smtp_reply_code", "text")
    .addColumn("smtp_reply_text", "text")
    .addColumn("sent_folder_saved", "integer", (c) => c.notNull().defaultTo(0))
    .addColumn("created_at", "text", (c) => c.notNull())
    .addColumn("finished_at", "text")
    .execute();

  await db.schema
    .createIndex("send_records_connection_message_uidx")
    .on("send_records")
    .columns(["connection_id", "message_id_header"])
    .unique()
    .execute();

  await db.schema
    .createTable("allowlist_entries")
    .addColumn("id", "text", (c) => c.primaryKey().notNull())
    .addColumn("pattern", "text", (c) => c.notNull().unique())
    .addColumn("note", "text")
    .addColumn("created_at", "text", (c) => c.notNull())
    .execute();

  await db.schema
    .createTable("audit_events")
    .addColumn("id", "text", (c) => c.primaryKey().notNull())
    .addColumn("connection_id", "text")
    .addColumn("event", "text", (c) => c.notNull())
    .addColumn("ip_hash", "blob")
    .addColumn("at", "text", (c) => c.notNull())
    .execute();
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function upPostgres(db: Kysely<any>): Promise<void> {
  await db.schema
    .createTable("connections")
    .addColumn("id", "uuid", (c) => c.primaryKey().notNull())
    .addColumn("status", "text", (c) => c.notNull())
    .addColumn("mailbox_address", "text", (c) => c.notNull())
    .addColumn("imap_host", "text", (c) => c.notNull())
    .addColumn("imap_port", "integer", (c) => c.notNull())
    .addColumn("imap_security", "text", (c) => c.notNull())
    .addColumn("smtp_host", "text", (c) => c.notNull())
    .addColumn("smtp_port", "integer", (c) => c.notNull())
    .addColumn("smtp_security", "text", (c) => c.notNull())
    .addColumn("imap_username", "text", (c) => c.notNull())
    .addColumn("smtp_username", "text")
    .addColumn("secret_ciphertext", "bytea", (c) => c.notNull())
    .addColumn("secret_nonce", "bytea", (c) => c.notNull())
    .addColumn("wrapped_dek", "bytea", (c) => c.notNull())
    .addColumn("key_version", "integer", (c) => c.notNull())
    .addColumn("insecure_confirmed_at", "timestamptz")
    .addColumn("sent_copy_mode", "text", (c) => c.notNull())
    .addColumn("folder_map", "jsonb", (c) => c.notNull().defaultTo("{}"))
    .addColumn("last_ok_at", "timestamptz")
    .addColumn("created_at", "timestamptz", (c) => c.notNull().defaultTo(db.fn("now")))
    .addColumn("updated_at", "timestamptz", (c) => c.notNull().defaultTo(db.fn("now")))
    .addColumn("revoked_at", "timestamptz")
    .execute();

  await db.schema
    .createTable("oauth_clients")
    .addColumn("client_id", "text", (c) => c.primaryKey().notNull())
    .addColumn("client_name", "text", (c) => c.notNull())
    .addColumn("redirect_uris", "jsonb", (c) => c.notNull())
    .addColumn("created_at", "timestamptz", (c) => c.notNull().defaultTo(db.fn("now")))
    .execute();

  await db.schema
    .createTable("oauth_codes")
    .addColumn("id", "uuid", (c) => c.primaryKey().notNull())
    .addColumn("code_hash", "bytea", (c) => c.notNull().unique())
    .addColumn("client_id", "text", (c) => c.notNull())
    .addColumn("connection_id", "uuid", (c) => c.notNull())
    .addColumn("code_challenge", "text", (c) => c.notNull())
    .addColumn("redirect_uri", "text", (c) => c.notNull())
    .addColumn("expires_at", "timestamptz", (c) => c.notNull())
    .addColumn("used_at", "timestamptz")
    .addColumn("created_at", "timestamptz", (c) => c.notNull().defaultTo(db.fn("now")))
    .execute();

  await db.schema
    .createTable("oauth_tokens")
    .addColumn("id", "uuid", (c) => c.primaryKey().notNull())
    .addColumn("token_hash", "bytea", (c) => c.notNull().unique())
    .addColumn("kind", "text", (c) => c.notNull())
    .addColumn("connection_id", "uuid", (c) => c.notNull())
    .addColumn("client_id", "text", (c) => c.notNull())
    .addColumn("family_id", "uuid", (c) => c.notNull())
    .addColumn("expires_at", "timestamptz", (c) => c.notNull())
    .addColumn("revoked_at", "timestamptz")
    .addColumn("last_used_at", "timestamptz")
    .addColumn("created_at", "timestamptz", (c) => c.notNull().defaultTo(db.fn("now")))
    .execute();

  await db.schema
    .createTable("send_records")
    .addColumn("id", "uuid", (c) => c.primaryKey().notNull())
    .addColumn("connection_id", "uuid", (c) => c.notNull())
    .addColumn("message_id_header", "text", (c) => c.notNull())
    .addColumn("status", "text", (c) => c.notNull())
    .addColumn("smtp_reply_code", "text")
    .addColumn("smtp_reply_text", "text")
    .addColumn("sent_folder_saved", "boolean", (c) => c.notNull().defaultTo(false))
    .addColumn("created_at", "timestamptz", (c) => c.notNull().defaultTo(db.fn("now")))
    .addColumn("finished_at", "timestamptz")
    .execute();

  await db.schema
    .createIndex("send_records_connection_message_uidx")
    .on("send_records")
    .columns(["connection_id", "message_id_header"])
    .unique()
    .execute();

  await db.schema
    .createTable("allowlist_entries")
    .addColumn("id", "uuid", (c) => c.primaryKey().notNull())
    .addColumn("pattern", "text", (c) => c.notNull().unique())
    .addColumn("note", "text")
    .addColumn("created_at", "timestamptz", (c) => c.notNull().defaultTo(db.fn("now")))
    .execute();

  await db.schema
    .createTable("audit_events")
    .addColumn("id", "uuid", (c) => c.primaryKey().notNull())
    .addColumn("connection_id", "uuid")
    .addColumn("event", "text", (c) => c.notNull())
    .addColumn("ip_hash", "bytea")
    .addColumn("at", "timestamptz", (c) => c.notNull().defaultTo(db.fn("now")))
    .execute();
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function downAll(db: Kysely<any>): Promise<void> {
  await db.schema.dropTable("audit_events").ifExists().execute();
  await db.schema.dropTable("allowlist_entries").ifExists().execute();
  await db.schema.dropTable("send_records").ifExists().execute();
  await db.schema.dropTable("oauth_tokens").ifExists().execute();
  await db.schema.dropTable("oauth_codes").ifExists().execute();
  await db.schema.dropTable("oauth_clients").ifExists().execute();
  await db.schema.dropTable("connections").ifExists().execute();
}

export async function up(
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  db: Kysely<any>,
  dialect: "sqlite" | "postgres",
): Promise<void> {
  if (dialect === "sqlite") {
    await upSqlite(db);
    return;
  }
  await upPostgres(db);
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function down(db: Kysely<any>): Promise<void> {
  await downAll(db);
}
