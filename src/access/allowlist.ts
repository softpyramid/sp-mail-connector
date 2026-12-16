import type { AccessMode } from "../config/types.js";
import type { Db } from "../db/client.js";
import { newId } from "../util/ids.js";
import { nowIso } from "../util/time.js";

export type AllowlistEntry = {
  id: string;
  pattern: string;
  note: string | null;
  created_at: string;
};

function normalizeAddress(address: string): string {
  return address.trim().toLowerCase();
}

function domainFromAddress(address: string): string | null {
  const at = address.lastIndexOf("@");
  if (at <= 0 || at === address.length - 1) return null;
  return address.slice(at + 1).toLowerCase();
}

export function normalizeAllowlistPattern(pattern: string): string {
  const trimmed = pattern.trim().toLowerCase();
  if (!trimmed) {
    throw new Error("Allowlist pattern is empty.");
  }
  if (trimmed.startsWith("domain:")) {
    const domain = trimmed.slice("domain:".length).trim();
    if (!domain || domain.includes("@") || domain.includes("/")) {
      throw new Error("Invalid domain allowlist pattern.");
    }
    return `domain:${domain}`;
  }
  if (!trimmed.includes("@")) {
    throw new Error(
      "Allowlist pattern must be an email address or domain:<name>.",
    );
  }
  return trimmed;
}

export async function listAllowlist(db: Db): Promise<AllowlistEntry[]> {
  return db
    .selectFrom("allowlist_entries")
    .selectAll()
    .orderBy("pattern")
    .execute();
}

export async function addAllowlistEntry(
  db: Db,
  pattern: string,
  note: string | null = null,
): Promise<AllowlistEntry> {
  const normalized = normalizeAllowlistPattern(pattern);
  const row = {
    id: newId(),
    pattern: normalized,
    note,
    created_at: nowIso(),
  };
  await db.insertInto("allowlist_entries").values(row).execute();
  return row;
}

export async function removeAllowlistEntry(
  db: Db,
  pattern: string,
): Promise<boolean> {
  const normalized = normalizeAllowlistPattern(pattern);
  const result = await db
    .deleteFrom("allowlist_entries")
    .where("pattern", "=", normalized)
    .executeTakeFirst();
  return Number(result.numDeletedRows ?? 0) > 0;
}

export async function isAddressAllowed(
  db: Db,
  accessMode: AccessMode,
  address: string,
): Promise<boolean> {
  if (accessMode === "open") {
    return true;
  }
  const normalized = normalizeAddress(address);
  const domain = domainFromAddress(normalized);
  const entries = await listAllowlist(db);
  for (const entry of entries) {
    if (entry.pattern === normalized) {
      return true;
    }
    if (domain && entry.pattern === `domain:${domain}`) {
      return true;
    }
  }
  return false;
}
