import { createHmac, timingSafeEqual } from "node:crypto";

export const MANAGE_COOKIE_NAME = "sp_manage_session";
const TTL_MS = 15 * 60 * 1000;

export type ManageSession = {
  imapUsername: string;
  imapHost: string;
  exp: number;
};

export function encodeManageSession(
  hmacKey: Buffer,
  session: Omit<ManageSession, "exp">,
): string {
  const payload: ManageSession = {
    ...session,
    exp: Date.now() + TTL_MS,
  };
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = createHmac("sha256", hmacKey).update(body).digest("base64url");
  return `${body}.${sig}`;
}

export function decodeManageSession(
  hmacKey: Buffer,
  raw: string | undefined,
): ManageSession | null {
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
    ) as ManageSession;
    if (
      !parsed.imapUsername ||
      !parsed.imapHost ||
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
