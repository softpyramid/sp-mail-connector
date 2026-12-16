import { randomBytes } from "node:crypto";
import sodium from "libsodium-wrappers";
import { CryptoError } from "../errors.js";
import type { OperatorKeyMaterial } from "./keys.js";

const DEK_BYTES = 32;

export type MailboxSecretPayload = {
  imap_password: string;
  smtp_password: string | null;
};

/**
 * Authenticated Additional Data bound into every envelope ciphertext.
 * Must be supplied before the first connections row is written so ciphertext
 * cannot be swapped across connections.
 */
export type EnvelopeAad = {
  connectionId: string;
};

export type EncryptedSecret = {
  ciphertext: Buffer;
  nonce: Buffer;
  wrappedDek: Buffer;
  keyVersion: number;
};

let ready: Promise<typeof sodium> | null = null;

export async function ensureSodium(): Promise<typeof sodium> {
  if (!ready) {
    ready = sodium.ready.then(() => sodium);
  }
  return ready;
}

export function encodeEnvelopeAad(aad: EnvelopeAad): Uint8Array {
  if (!aad.connectionId || typeof aad.connectionId !== "string") {
    throw new CryptoError("Envelope AAD requires a connectionId.");
  }
  return Buffer.from(`connection:${aad.connectionId}`, "utf8");
}

function seal(
  lib: typeof sodium,
  key: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): { ciphertext: Buffer; nonce: Buffer } {
  const nonce = lib.randombytes_buf(lib.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  const ciphertext = lib.crypto_aead_xchacha20poly1305_ietf_encrypt(
    plaintext,
    aad,
    null,
    nonce,
    key,
  );
  return { ciphertext: Buffer.from(ciphertext), nonce: Buffer.from(nonce) };
}

function open(
  lib: typeof sodium,
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Buffer {
  try {
    const plain = lib.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      ciphertext,
      aad,
      nonce,
      key,
    );
    return Buffer.from(plain);
  } catch {
    throw new CryptoError("Could not decrypt secret with the provided key.");
  }
}

function wrapDek(
  lib: typeof sodium,
  operatorKey: Buffer,
  dek: Buffer,
): Buffer {
  // DEK wrap uses empty AAD; binding is on the mailbox secret ciphertext.
  const emptyAad = new Uint8Array(0);
  const { ciphertext, nonce } = seal(lib, operatorKey, dek, emptyAad);
  return Buffer.concat([nonce, ciphertext]);
}

function unwrapDek(
  lib: typeof sodium,
  operatorKey: Buffer,
  wrappedDek: Buffer,
): Buffer {
  const nonceLen = lib.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
  if (wrappedDek.length < nonceLen + lib.crypto_aead_xchacha20poly1305_ietf_ABYTES) {
    throw new CryptoError("wrapped_dek is too short.");
  }
  const nonce = wrappedDek.subarray(0, nonceLen);
  const ciphertext = wrappedDek.subarray(nonceLen);
  const emptyAad = new Uint8Array(0);
  const dek = open(lib, operatorKey, nonce, ciphertext, emptyAad);
  if (dek.length !== DEK_BYTES) {
    throw new CryptoError("Unwrapped data key has unexpected length.");
  }
  return dek;
}

export async function encryptMailboxSecret(
  keys: OperatorKeyMaterial,
  secret: MailboxSecretPayload,
  aad: EnvelopeAad,
): Promise<EncryptedSecret> {
  const lib = await ensureSodium();
  const encodedAad = encodeEnvelopeAad(aad);
  const dek = randomBytes(DEK_BYTES);
  const plaintext = Buffer.from(JSON.stringify(secret), "utf8");
  const sealed = seal(lib, dek, plaintext, encodedAad);
  const wrappedDek = wrapDek(lib, keys.primary, dek);
  dek.fill(0);
  return {
    ciphertext: sealed.ciphertext,
    nonce: sealed.nonce,
    wrappedDek,
    keyVersion: keys.version,
  };
}

export async function decryptMailboxSecret(
  keys: OperatorKeyMaterial,
  encrypted: EncryptedSecret,
  aad: EnvelopeAad,
): Promise<MailboxSecretPayload> {
  const lib = await ensureSodium();
  const encodedAad = encodeEnvelopeAad(aad);
  const candidates = [keys.primary, keys.previous].filter(
    (k): k is Buffer => k !== null,
  );
  let lastError: unknown;
  for (const operatorKey of candidates) {
    try {
      const dek = unwrapDek(lib, operatorKey, encrypted.wrappedDek);
      const plaintext = open(
        lib,
        dek,
        encrypted.nonce,
        encrypted.ciphertext,
        encodedAad,
      );
      dek.fill(0);
      const parsed = JSON.parse(plaintext.toString("utf8")) as MailboxSecretPayload;
      if (typeof parsed.imap_password !== "string") {
        throw new CryptoError("Decrypted secret is missing imap_password.");
      }
      if (
        parsed.smtp_password !== null &&
        typeof parsed.smtp_password !== "string"
      ) {
        throw new CryptoError("Decrypted secret has invalid smtp_password.");
      }
      return parsed;
    } catch (error) {
      lastError = error;
    }
  }
  if (lastError instanceof CryptoError) {
    throw lastError;
  }
  throw new CryptoError("Could not decrypt secret with current or previous key.");
}

export async function rewrapDek(
  oldKey: Buffer,
  newKey: Buffer,
  wrappedDek: Buffer,
): Promise<Buffer> {
  const lib = await ensureSodium();
  const dek = unwrapDek(lib, oldKey, wrappedDek);
  const next = wrapDek(lib, newKey, dek);
  dek.fill(0);
  return next;
}
