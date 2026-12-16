import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const CSRF_TTL_MS = 2 * 60 * 60 * 1000;

export function createCsrfToken(hmacKey: Buffer): string {
  const nonce = randomBytes(16).toString("base64url");
  const exp = Date.now() + CSRF_TTL_MS;
  const payload = `${nonce}.${exp}`;
  const sig = createHmac("sha256", hmacKey).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

export function verifyCsrfToken(hmacKey: Buffer, token: string): boolean {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [nonce, expRaw, sig] = parts;
  if (!nonce || !expRaw || !sig) return false;
  const exp = Number(expRaw);
  if (!Number.isFinite(exp) || exp < Date.now()) return false;
  const payload = `${nonce}.${expRaw}`;
  const expected = createHmac("sha256", hmacKey).update(payload).digest("base64url");
  const left = Buffer.from(sig);
  const right = Buffer.from(expected);
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}
