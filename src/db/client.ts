import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { Kysely, PostgresDialect, SqliteDialect } from "kysely";
import pg from "pg";
import SQLite from "better-sqlite3";
import type { AppConfig } from "../config/types.js";
import type { Database } from "./types.js";

export type Db = Kysely<Database>;

export function createDb(config: AppConfig): Db {
  if (config.databaseDialect === "sqlite") {
    const path = config.databaseUrl.replace(/^sqlite:/, "");
    if (path !== ":memory:") {
      mkdirSync(dirname(path), { recursive: true });
    }
    return new Kysely<Database>({
      dialect: new SqliteDialect({
        database: new SQLite(path),
      }),
    });
  }

  const pool = new pg.Pool({ connectionString: config.databaseUrl });
  return new Kysely<Database>({
    dialect: new PostgresDialect({ pool }),
  });
}

export async function destroyDb(db: Db): Promise<void> {
  await db.destroy();
}
