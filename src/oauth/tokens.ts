import { createHash } from "node:crypto";
import type { AppConfig } from "../config/types.js";
import { deriveHmacKey, hmacSha256 } from "../crypto/keys.js";
import type { OperatorKeyMaterial } from "../crypto/keys.js";
import type { Db } from "../db/client.js";
import type { AuditEventName } from "../db/types.js";
import { newId, newOpaqueToken } from "../util/ids.js";
import { addDays, addHours, addMinutes, isPast, nowIso } from "../util/time.js";

export type AccessTokenInfo = {
  tokenId: string;
  connectionId: string;
  clientId: string;
  familyId: string;
};

export type TokenPair = {
  access_token: string;
  refresh_token: string;
  token_type: "Bearer";
  expires_in: number;
};

function hashToken(hmacKey: Buffer, raw: string): Buffer {
  return hmacSha256(hmacKey, raw);
}

function pkceS256Challenge(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

async function writeAudit(
  db: Db,
  connectionId: string | null,
  event: AuditEventName,
): Promise<void> {
  await db
    .insertInto("audit_events")
    .values({
      id: newId(),
      connection_id: connectionId,
      event,
      ip_hash: null,
      at: nowIso(),
    })
    .execute();
}

export async function createAuthorizationCode(
  db: Db,
  keys: OperatorKeyMaterial,
  input: {
    clientId: string;
    connectionId: string;
    redirectUri: string;
    codeChallenge: string;
  },
): Promise<string> {
  const hmacKey = deriveHmacKey(keys.primary);
  const code = newOpaqueToken(32);
  const codeHash = hashToken(hmacKey, code);
  const now = new Date();
  await db
    .insertInto("oauth_codes")
    .values({
      id: newId(),
      code_hash: codeHash,
      client_id: input.clientId,
      connection_id: input.connectionId,
      code_challenge: input.codeChallenge,
      redirect_uri: input.redirectUri,
      expires_at: addMinutes(now, 10).toISOString(),
      used_at: null,
      created_at: nowIso(now),
    })
    .execute();
  return code;
}

export async function mintAccessAndRefresh(
  db: Db,
  keys: OperatorKeyMaterial,
  config: AppConfig,
  input: {
    clientId: string;
    connectionId: string;
    familyId?: string;
  },
): Promise<TokenPair> {
  const hmacKey = deriveHmacKey(keys.primary);
  const familyId = input.familyId ?? newId();
  const accessRaw = `spa_${newOpaqueToken(32)}`;
  const refreshRaw = `spr_${newOpaqueToken(32)}`;
  const now = new Date();
  const accessExpires = addHours(now, 1);
  const refreshExpires = addDays(
    now,
    Math.min(config.refreshIdleDays, config.refreshAbsoluteDays),
  );

  await db
    .insertInto("oauth_tokens")
    .values([
      {
        id: newId(),
        token_hash: hashToken(hmacKey, accessRaw),
        kind: "access",
        connection_id: input.connectionId,
        client_id: input.clientId,
        family_id: familyId,
        expires_at: accessExpires.toISOString(),
        revoked_at: null,
        last_used_at: null,
        created_at: nowIso(now),
      },
      {
        id: newId(),
        token_hash: hashToken(hmacKey, refreshRaw),
        kind: "refresh",
        connection_id: input.connectionId,
        client_id: input.clientId,
        family_id: familyId,
        expires_at: refreshExpires.toISOString(),
        revoked_at: null,
        last_used_at: null,
        created_at: nowIso(now),
      },
    ])
    .execute();

  await writeAudit(db, input.connectionId, "token_issued");

  return {
    access_token: accessRaw,
    refresh_token: refreshRaw,
    token_type: "Bearer",
    expires_in: 3600,
  };
}

export async function exchangeAuthorizationCode(
  db: Db,
  keys: OperatorKeyMaterial,
  config: AppConfig,
  input: {
    clientId: string;
    code: string;
    redirectUri: string;
    codeVerifier: string;
    codeChallengeMethod?: string;
  },
): Promise<TokenPair> {
  if (
    input.codeChallengeMethod &&
    input.codeChallengeMethod.toUpperCase() !== "S256"
  ) {
    throw new Error("invalid_request");
  }
  if (!input.codeVerifier) {
    throw new Error("invalid_request");
  }

  const hmacKey = deriveHmacKey(keys.primary);
  const codeHash = hashToken(hmacKey, input.code);
  const row = await db
    .selectFrom("oauth_codes")
    .selectAll()
    .where("code_hash", "=", codeHash)
    .executeTakeFirst();

  if (!row || row.client_id !== input.clientId) {
    throw new Error("invalid_grant");
  }
  if (row.used_at) {
    throw new Error("invalid_grant");
  }
  if (isPast(row.expires_at)) {
    throw new Error("invalid_grant");
  }
  if (row.redirect_uri !== input.redirectUri) {
    throw new Error("invalid_grant");
  }

  const expected = pkceS256Challenge(input.codeVerifier);
  if (expected !== row.code_challenge) {
    throw new Error("invalid_grant");
  }

  await db
    .updateTable("oauth_codes")
    .set({ used_at: nowIso() })
    .where("id", "=", row.id)
    .execute();

  return mintAccessAndRefresh(db, keys, config, {
    clientId: input.clientId,
    connectionId: row.connection_id,
  });
}

async function revokeFamily(db: Db, familyId: string): Promise<void> {
  await db
    .updateTable("oauth_tokens")
    .set({ revoked_at: nowIso() })
    .where("family_id", "=", familyId)
    .where("revoked_at", "is", null)
    .execute();
}

export async function refreshAccessToken(
  db: Db,
  keys: OperatorKeyMaterial,
  config: AppConfig,
  input: {
    clientId: string;
    refreshToken: string;
  },
): Promise<TokenPair> {
  const hmacKey = deriveHmacKey(keys.primary);
  const tokenHash = hashToken(hmacKey, input.refreshToken);
  const row = await db
    .selectFrom("oauth_tokens")
    .selectAll()
    .where("token_hash", "=", tokenHash)
    .where("kind", "=", "refresh")
    .executeTakeFirst();

  if (!row || row.client_id !== input.clientId) {
    throw new Error("invalid_grant");
  }

  if (row.revoked_at) {
    await revokeFamily(db, row.family_id);
    await writeAudit(db, row.connection_id, "token_revoked");
    throw new Error("invalid_grant");
  }

  if (isPast(row.expires_at)) {
    throw new Error("invalid_grant");
  }

  // Rotate: revoke presented refresh, mint new pair in same family.
  await db
    .updateTable("oauth_tokens")
    .set({ revoked_at: nowIso(), last_used_at: nowIso() })
    .where("id", "=", row.id)
    .execute();

  return mintAccessAndRefresh(db, keys, config, {
    clientId: input.clientId,
    connectionId: row.connection_id,
    familyId: row.family_id,
  });
}

export async function verifyAccessToken(
  db: Db,
  keys: OperatorKeyMaterial,
  accessToken: string,
): Promise<AccessTokenInfo | null> {
  const hmacKey = deriveHmacKey(keys.primary);
  const tokenHash = hashToken(hmacKey, accessToken);
  const row = await db
    .selectFrom("oauth_tokens")
    .selectAll()
    .where("token_hash", "=", tokenHash)
    .where("kind", "=", "access")
    .executeTakeFirst();

  if (!row || row.revoked_at || isPast(row.expires_at)) {
    return null;
  }

  const connection = await db
    .selectFrom("connections")
    .select(["id", "status"])
    .where("id", "=", row.connection_id)
    .executeTakeFirst();

  if (!connection || connection.status === "revoked") {
    return null;
  }

  await db
    .updateTable("oauth_tokens")
    .set({ last_used_at: nowIso() })
    .where("id", "=", row.id)
    .execute();

  return {
    tokenId: row.id,
    connectionId: row.connection_id,
    clientId: row.client_id,
    familyId: row.family_id,
  };
}

export async function revokeToken(
  db: Db,
  keys: OperatorKeyMaterial,
  token: string,
): Promise<void> {
  const hmacKey = deriveHmacKey(keys.primary);
  const tokenHash = hashToken(hmacKey, token);
  const row = await db
    .selectFrom("oauth_tokens")
    .selectAll()
    .where("token_hash", "=", tokenHash)
    .executeTakeFirst();

  if (!row) {
    // RFC 7009: invalid tokens still get 200.
    return;
  }

  await revokeFamily(db, row.family_id);
  await writeAudit(db, row.connection_id, "token_revoked");
}

export async function revokeAllTokensForConnection(
  db: Db,
  connectionId: string,
): Promise<void> {
  await db
    .updateTable("oauth_tokens")
    .set({ revoked_at: nowIso() })
    .where("connection_id", "=", connectionId)
    .where("revoked_at", "is", null)
    .execute();
  await db
    .deleteFrom("oauth_codes")
    .where("connection_id", "=", connectionId)
    .execute();
  await writeAudit(db, connectionId, "token_revoked");
}
