import { sql } from "kysely";
import type { Db } from "../db/client.js";
import { migrationsCurrent } from "../db/migrate.js";

export const READY_PING_TIMEOUT_MS = 2_000;

export type ReadyCheckInput = {
  keyLoaded: boolean;
  db: Db;
  dialect: "sqlite" | "postgres";
  /** Override DB ping (tests). Default: `select 1`. */
  ping?: () => Promise<void>;
  /** Timeout for the DB ping. Default ~2s. */
  pingTimeoutMs?: number;
};

async function withPingTimeout(promise: Promise<void>, ms: number): Promise<void> {
  let timer: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("ready ping timed out")), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Live readiness: key present, DB ping (with short timeout), migrations current.
 * Call on each /readyz (or behind a short cache / in-flight dedupe).
 */
export async function checkReady(input: ReadyCheckInput): Promise<boolean> {
  if (!input.keyLoaded) {
    return false;
  }
  const pingTimeoutMs = input.pingTimeoutMs ?? READY_PING_TIMEOUT_MS;
  const ping =
    input.ping ??
    (async () => {
      await sql`select 1`.execute(input.db);
    });
  try {
    await withPingTimeout(ping(), pingTimeoutMs);
    return migrationsCurrent(input.db, input.dialect);
  } catch {
    return false;
  }
}

/**
 * Cached readiness checker. Concurrent callers share one in-flight check.
 */
export function createReadyChecker(
  input: ReadyCheckInput,
  cacheTtlMs = 5_000,
): () => Promise<boolean> {
  let cachedAt = 0;
  let cached: boolean | undefined;
  let inFlight: Promise<boolean> | undefined;

  return async () => {
    const now = Date.now();
    if (cached !== undefined && now - cachedAt < cacheTtlMs) {
      return cached;
    }
    if (inFlight) {
      return inFlight;
    }
    inFlight = (async () => {
      try {
        const result = await checkReady(input);
        cached = result;
        cachedAt = Date.now();
        return result;
      } finally {
        inFlight = undefined;
      }
    })();
    return inFlight;
  };
}
