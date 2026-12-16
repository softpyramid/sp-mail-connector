import { sql, type Kysely } from "kysely";
import type { Database } from "./types.js";
import * as initial from "./migrations/001_initial.js";

export type MigrationResult = {
  direction: "up" | "down";
  name: string;
};

const MIGRATION_NAME = "001_initial";

async function ensureMeta(db: Kysely<Database>, dialect: "sqlite" | "postgres"): Promise<void> {
  if (dialect === "sqlite") {
    await sql`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        name TEXT PRIMARY KEY NOT NULL,
        applied_at TEXT NOT NULL
      )
    `.execute(db);
    return;
  }
  await sql`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      name TEXT PRIMARY KEY NOT NULL,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `.execute(db);
}

async function isApplied(db: Kysely<Database>, name: string): Promise<boolean> {
  const rows = await sql<{ name: string }>`
    SELECT name FROM schema_migrations WHERE name = ${name}
  `.execute(db);
  return rows.rows.length > 0;
}

export async function migrateUp(
  db: Kysely<Database>,
  dialect: "sqlite" | "postgres",
): Promise<MigrationResult[]> {
  await ensureMeta(db, dialect);
  const results: MigrationResult[] = [];
  if (!(await isApplied(db, MIGRATION_NAME))) {
    await initial.up(db, dialect);
    const appliedAt =
      dialect === "sqlite" ? new Date().toISOString() : new Date().toISOString();
    await sql`
      INSERT INTO schema_migrations (name, applied_at) VALUES (${MIGRATION_NAME}, ${appliedAt})
    `.execute(db);
    results.push({ direction: "up", name: MIGRATION_NAME });
  }
  return results;
}

export async function migrateDown(
  db: Kysely<Database>,
  dialect: "sqlite" | "postgres",
): Promise<MigrationResult[]> {
  await ensureMeta(db, dialect);
  const results: MigrationResult[] = [];
  if (await isApplied(db, MIGRATION_NAME)) {
    await initial.down(db);
    await sql`DELETE FROM schema_migrations WHERE name = ${MIGRATION_NAME}`.execute(db);
    results.push({ direction: "down", name: MIGRATION_NAME });
  }
  // Keep meta table for repeatable tests; dialect unused beyond ensureMeta.
  void dialect;
  return results;
}

export async function migrationsCurrent(
  db: Kysely<Database>,
  dialect: "sqlite" | "postgres",
): Promise<boolean> {
  await ensureMeta(db, dialect);
  return isApplied(db, MIGRATION_NAME);
}
