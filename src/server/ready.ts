import { sql } from "kysely";
import type { Db } from "../db/client.js";
import { migrationsCurrent } from "../db/migrate.js";

export type ReadyCheckInput = {
  keyLoaded: boolean;
  db: Db;
  dialect: "sqlite" | "postgres";
};

/**
 * Live readiness: key present, DB ping, migrations current.
 * Call on each /readyz (or behind a short cache).
 */
export async function checkReady(input: ReadyCheckInput): Promise<boolean> {
  if (!input.keyLoaded) {
    return false;
  }
  try {
    await sql`select 1`.execute(input.db);
    return migrationsCurrent(input.db, input.dialect);
  } catch {
    return false;
  }
}

export function createReadyChecker(
  input: ReadyCheckInput,
  cacheTtlMs = 5_000,
): () => Promise<boolean> {
  let cachedAt = 0;
  let cached: boolean | undefined;
  return async () => {
    const now = Date.now();
    if (cached !== undefined && now - cachedAt < cacheTtlMs) {
      return cached;
    }
    cached = await checkReady(input);
    cachedAt = now;
    return cached;
  };
}
