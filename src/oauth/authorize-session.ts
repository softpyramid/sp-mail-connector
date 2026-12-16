import { createHmac, timingSafeEqual } from "node:crypto";

export type AuthorizeSession = {
  clientId: string;
  redirectUri: string;
  state: string | null;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  resource: string | null;
  exp: number;
};

const COOKIE_NAME = "sp_oauth_authz";
const TTL_MS = 30 * 60 * 1000;

export { COOKIE_NAME as AUTHORIZE_COOKIE_NAME };

export function encodeAuthorizeSession(
  hmacKey: Buffer,
  session: Omit<AuthorizeSession, "exp">,
): string {
  const payload: AuthorizeSession = {
    ...session,
    exp: Date.now() + TTL_MS,
  };
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = createHmac("sha256", hmacKey).update(body).digest("base64url");
  return `${body}.${sig}`;
}

export function decodeAuthorizeSession(
  hmacKey: Buffer,
  raw: string | undefined,
): AuthorizeSession | null {
  if (!raw) return null;
  const idx = raw.lastIndexOf(".");
  if (idx <= 0) return null;
  const body = raw.slice(0, idx);
  const sig = raw.slice(idx + 1);
  const expected = createHmac("sha256", hmacKey).update(body).digest("base64url");
  const left = Buffer.from(sig);
  const right = Buffer.from(expected);
  if (left.length !== right.length || !timingSafeEqual(left, right)) {
    return null;
  }
  try {
    const parsed = JSON.parse(
      Buffer.from(body, "base64url").toString("utf8"),
    ) as AuthorizeSession;
    if (
      !parsed.clientId ||
      !parsed.redirectUri ||
      !parsed.codeChallenge ||
      parsed.codeChallengeMethod !== "S256" ||
      typeof parsed.exp !== "number" ||
      parsed.exp < Date.now()
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}
