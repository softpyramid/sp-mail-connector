import type { Db } from "../db/client.js";
import { newOpaqueToken } from "../util/ids.js";
import { nowIso } from "../util/time.js";

export type RegisteredClient = {
  client_id: string;
  client_name: string;
  redirect_uris: string[];
  created_at: string;
};

function encodeUris(uris: string[]): string {
  return JSON.stringify(uris);
}

function decodeUris(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((u): u is string => typeof u === "string");
  } catch {
    return [];
  }
}

export function isAllowedRedirectUri(uri: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }
  if (parsed.protocol === "https:") {
    return true;
  }
  if (parsed.protocol === "http:") {
    const host = parsed.hostname.toLowerCase();
    return (
      host === "127.0.0.1" ||
      host === "localhost" ||
      host === "[::1]" ||
      host === "::1"
    );
  }
  return false;
}

export async function registerClient(
  db: Db,
  input: {
    client_name?: string;
    redirect_uris: string[];
  },
): Promise<RegisteredClient> {
  if (!Array.isArray(input.redirect_uris) || input.redirect_uris.length === 0) {
    throw new Error("redirect_uris_required");
  }
  for (const uri of input.redirect_uris) {
    if (!isAllowedRedirectUri(uri)) {
      throw new Error("invalid_redirect_uri");
    }
  }
  const client: RegisteredClient = {
    client_id: newOpaqueToken(18),
    client_name: (input.client_name ?? "MCP Client").trim() || "MCP Client",
    redirect_uris: [...new Set(input.redirect_uris)],
    created_at: nowIso(),
  };
  await db
    .insertInto("oauth_clients")
    .values({
      client_id: client.client_id,
      client_name: client.client_name,
      redirect_uris: encodeUris(client.redirect_uris),
      created_at: client.created_at,
    })
    .execute();
  return client;
}

export async function getClient(
  db: Db,
  clientId: string,
): Promise<RegisteredClient | null> {
  const row = await db
    .selectFrom("oauth_clients")
    .selectAll()
    .where("client_id", "=", clientId)
    .executeTakeFirst();
  if (!row) return null;
  return {
    client_id: row.client_id,
    client_name: row.client_name,
    redirect_uris: decodeUris(row.redirect_uris),
    created_at: row.created_at,
  };
}

export function clientHasRedirectUri(
  client: RegisteredClient,
  redirectUri: string,
): boolean {
  return client.redirect_uris.includes(redirectUri);
}
