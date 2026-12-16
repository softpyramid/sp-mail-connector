/**
 * Known unusable sample / default keys. The process refuses these at startup
 * so a copied example cannot become a production key (AC-2.1).
 *
 * Values are synthetic. They are not real operator secrets.
 */
const ZERO_KEY_B64 = Buffer.alloc(32, 0).toString("base64");
const ONE_KEY_B64 = Buffer.alloc(32, 1).toString("base64");
const SAMPLE_ASCII = Buffer.from(
  "SAMPLE_KEY_DO_NOT_USE_IN_PRODUCTION!!",
).toString("base64");

export const DENIED_ENCRYPTION_KEYS = new Set<string>([
  ZERO_KEY_B64,
  ONE_KEY_B64,
  SAMPLE_ASCII,
  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
  "changeme",
  "password",
  "secret",
  "test",
  "example",
  // Placeholders that must never be usable production keys.
  "replace-me",
  "your-base64-key-here",
]);

export function isDeniedEncryptionKey(value: string): boolean {
  const trimmed = value.trim();
  if (DENIED_ENCRYPTION_KEYS.has(trimmed)) {
    return true;
  }
  try {
    const raw = Buffer.from(trimmed, "base64");
    if (raw.length === 32 && raw.every((b) => b === 0)) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}
