import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { Kysely, PostgresDialect, SqliteDialect } from "kysely";
import pg from "pg";
import SQLite from "better-sqlite3";
import type { AppConfig } from "../config/types.js";
import type { Logger } from "../logging/logger.js";
import { createLogger } from "../logging/logger.js";
import type { Database } from "./types.js";

export type Db = Kysely<Database>;

export type PgPoolErrorHandlerOptions = {
  /** Passed through the redaction layer (scrubs user:pass@ in URLs). */
  connectionString?: string;
};

/**
 * Idle client errors must be handled or Node treats them as uncaught and exits.
 * Log with redaction and keep the process alive (D3).
 */
export function attachPgPoolErrorHandler(
  pool: pg.Pool,
  log: Logger = createLogger("error", { component: "pg-pool" }),
  options: PgPoolErrorHandlerOptions = {},
): void {
  pool.on("error", (err) => {
    log.error("postgres pool error", {
      err: err.message,
      code: "code" in err ? String((err as { code?: unknown }).code ?? "") : "",
      ...(options.connectionString
        ? { connectionString: options.connectionString }
        : {}),
    });
  });
}

export function createDb(config: AppConfig, log?: Logger): Db {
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
  attachPgPoolErrorHandler(pool, log, { connectionString: config.databaseUrl });
  return new Kysely<Database>({
    dialect: new PostgresDialect({ pool }),
  });
}

export async function destroyDb(db: Db): Promise<void> {
  await db.destroy();
}
