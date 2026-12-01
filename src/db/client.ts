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
  /**
   * Used only to derive host/port for logs. Never logged itself.
   * Parse failures yield no URL-related fields.
   */
  connectionString?: string;
};

export type ConnectionEndpoint = {
  host: string;
  port?: number;
};

/**
 * Safely parse host (and port when present) from a DB URL or libpq key=value
 * string. On any failure returns undefined — callers must log nothing about the URL.
 */
export function parseConnectionEndpoint(
  connectionString: string,
): ConnectionEndpoint | undefined {
  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(connectionString)) {
      const url = new URL(connectionString);
      const host = url.hostname;
      if (!host) {
        return undefined;
      }
      if (url.port) {
        const port = Number(url.port);
        if (!Number.isFinite(port)) {
          return { host };
        }
        return { host, port };
      }
      return { host };
    }

    const hostMatch = /(?:^|[\s;])host\s*=\s*([^\s;]+)/i.exec(connectionString);
    if (!hostMatch?.[1]) {
      return undefined;
    }
    const host = hostMatch[1];
    const portMatch = /(?:^|[\s;])port\s*=\s*(\d+)/i.exec(connectionString);
    if (portMatch?.[1]) {
      const port = Number(portMatch[1]);
      if (Number.isFinite(port)) {
        return { host, port };
      }
    }
    return { host };
  } catch {
    return undefined;
  }
}

/**
 * Idle client errors must be handled or Node treats them as uncaught and exits.
 * Log with redaction and keep the process alive (D3).
 * Never log the connection string or password — only host/port when parseable.
 */
export function attachPgPoolErrorHandler(
  pool: pg.Pool,
  log: Logger = createLogger("error", { component: "pg-pool" }),
  options: PgPoolErrorHandlerOptions = {},
): void {
  pool.on("error", (err) => {
    const endpoint = options.connectionString
      ? parseConnectionEndpoint(options.connectionString)
      : undefined;
    log.error("postgres pool error", {
      err: err.message,
      code: "code" in err ? String((err as { code?: unknown }).code ?? "") : "",
      ...(endpoint?.host ? { host: endpoint.host } : {}),
      ...(endpoint?.port !== undefined ? { port: endpoint.port } : {}),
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
  // Pass URL only for safe host/port extraction — never logged as connectionString.
  attachPgPoolErrorHandler(pool, log, { connectionString: config.databaseUrl });
  return new Kysely<Database>({
    dialect: new PostgresDialect({ pool }),
  });
}

export async function destroyDb(db: Db): Promise<void> {
  await db.destroy();
}
