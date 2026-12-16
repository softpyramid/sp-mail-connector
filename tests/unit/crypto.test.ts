import { randomBytes, randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  decryptMailboxSecret,
  encryptMailboxSecret,
  rewrapDek,
} from "../../src/crypto/envelope.js";
import { deriveHmacKey, generateOperatorKey, hmacSha256 } from "../../src/crypto/keys.js";
import { CryptoError } from "../../src/errors.js";

describe("envelope encryption", () => {
  it("round-trips mailbox secrets with XChaCha20-Poly1305 and AAD", async () => {
    const primary = Buffer.from(generateOperatorKey(), "base64");
    const keys = { primary, previous: null, version: 1 };
    const connectionId = randomUUID();
    const encrypted = await encryptMailboxSecret(
      keys,
      {
        imap_password: "example-imap-pass",
        smtp_password: null,
      },
      { connectionId },
    );
    const plain = await decryptMailboxSecret(keys, encrypted, { connectionId });
    expect(plain.imap_password).toBe("example-imap-pass");
    expect(plain.smtp_password).toBeNull();
    expect(encrypted.ciphertext.includes(Buffer.from("example-imap-pass"))).toBe(false);
  });

  it("fails decryption when AAD connection id is swapped", async () => {
    const primary = Buffer.from(generateOperatorKey(), "base64");
    const keys = { primary, previous: null, version: 1 };
    const connectionA = randomUUID();
    const connectionB = randomUUID();
    const encrypted = await encryptMailboxSecret(
      keys,
      { imap_password: "example-imap-pass", smtp_password: null },
      { connectionId: connectionA },
    );
    await expect(
      decryptMailboxSecret(keys, encrypted, { connectionId: connectionB }),
    ).rejects.toBeInstanceOf(CryptoError);
  });

  it("fails decryption when ciphertext is swapped onto another connection AAD", async () => {
    const primary = Buffer.from(generateOperatorKey(), "base64");
    const keys = { primary, previous: null, version: 1 };
    const connectionA = randomUUID();
    const connectionB = randomUUID();
    const encA = await encryptMailboxSecret(
      keys,
      { imap_password: "pass-a", smtp_password: null },
      { connectionId: connectionA },
    );
    const encB = await encryptMailboxSecret(
      keys,
      { imap_password: "pass-b", smtp_password: "smtp-b" },
      { connectionId: connectionB },
    );
    // Swap ciphertext/nonce from A into B's envelope fields while using B's AAD.
    await expect(
      decryptMailboxSecret(
        keys,
        {
          ciphertext: encA.ciphertext,
          nonce: encA.nonce,
          wrappedDek: encB.wrappedDek,
          keyVersion: encB.keyVersion,
        },
        { connectionId: connectionB },
      ),
    ).rejects.toBeInstanceOf(CryptoError);
  });

  it("fails decryption when ciphertext bytes are tampered", async () => {
    const primary = Buffer.from(generateOperatorKey(), "base64");
    const keys = { primary, previous: null, version: 1 };
    const connectionId = randomUUID();
    const encrypted = await encryptMailboxSecret(
      keys,
      { imap_password: "example-pass", smtp_password: null },
      { connectionId },
    );
    const tampered = Buffer.from(encrypted.ciphertext);
    tampered[0] = (tampered[0]! + 1) % 256;
    await expect(
      decryptMailboxSecret(
        keys,
        { ...encrypted, ciphertext: tampered },
        { connectionId },
      ),
    ).rejects.toBeInstanceOf(CryptoError);
  });

  it("rewraps a data key onto a new operator key", async () => {
    const oldKey = randomBytes(32);
    const newKey = randomBytes(32);
    const keys = { primary: oldKey, previous: null, version: 1 };
    const connectionId = randomUUID();
    const encrypted = await encryptMailboxSecret(
      keys,
      {
        imap_password: "example-pass",
        smtp_password: "smtp-pass",
      },
      { connectionId },
    );
    const nextWrapped = await rewrapDek(oldKey, newKey, encrypted.wrappedDek);
    const plain = await decryptMailboxSecret(
      { primary: newKey, previous: null, version: 2 },
      { ...encrypted, wrappedDek: nextWrapped, keyVersion: 2 },
      { connectionId },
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
