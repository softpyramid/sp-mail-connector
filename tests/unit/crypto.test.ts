import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  decryptMailboxSecret,
  encryptMailboxSecret,
} from "../../src/crypto/envelope.js";
import { deriveHmacKey, generateOperatorKey, hmacSha256 } from "../../src/crypto/keys.js";
import { rewrapDek } from "../../src/crypto/envelope.js";

describe("envelope encryption", () => {
  it("round-trips mailbox secrets with XChaCha20-Poly1305", async () => {
    const primary = Buffer.from(generateOperatorKey(), "base64");
    const keys = { primary, previous: null, version: 1 };
    const encrypted = await encryptMailboxSecret(keys, {
      imap_password: "example-imap-pass",
      smtp_password: null,
    });
    const plain = await decryptMailboxSecret(keys, encrypted);
    expect(plain.imap_password).toBe("example-imap-pass");
    expect(plain.smtp_password).toBeNull();
    expect(encrypted.ciphertext.includes(Buffer.from("example-imap-pass"))).toBe(false);
  });

  it("rewraps a data key onto a new operator key", async () => {
    const oldKey = randomBytes(32);
    const newKey = randomBytes(32);
    const keys = { primary: oldKey, previous: null, version: 1 };
    const encrypted = await encryptMailboxSecret(keys, {
      imap_password: "example-pass",
      smtp_password: "smtp-pass",
    });
    const nextWrapped = await rewrapDek(oldKey, newKey, encrypted.wrappedDek);
    const plain = await decryptMailboxSecret(
      { primary: newKey, previous: null, version: 2 },
      { ...encrypted, wrappedDek: nextWrapped, keyVersion: 2 },
    );
    expect(plain.smtp_password).toBe("smtp-pass");
  });

  it("derives a stable HKDF subkey for token HMACs", () => {
    const key = randomBytes(32);
    const sub = deriveHmacKey(key);
    expect(sub).toHaveLength(32);
    expect(hmacSha256(sub, "code-1").equals(hmacSha256(sub, "code-1"))).toBe(true);
    expect(hmacSha256(sub, "code-1").equals(hmacSha256(sub, "code-2"))).toBe(false);
  });
});
