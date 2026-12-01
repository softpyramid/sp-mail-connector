import { createHash, createHmac, hkdfSync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { ConfigError } from "../errors.js";
import { isDeniedEncryptionKey } from "./denied-keys.js";

export const OPERATOR_KEY_BYTES = 32;

export type OperatorKeyMaterial = {
  primary: Buffer;
  previous: Buffer | null;
  version: number;
};

export function generateOperatorKey(): string {
  return randomBytes(OPERATOR_KEY_BYTES).toString("base64");
}

export function decodeOperatorKey(value: string, label: string): Buffer {
  const trimmed = value.trim();
  if (!trimmed) {
    throw new ConfigError(`${label} is empty.`);
  }
  if (isDeniedEncryptionKey(trimmed)) {
    throw new ConfigError(
      `${label} is a known sample or default value. Generate a new key with sp-mail-connector keygen.`,
    );
  }
  let raw: Buffer;
  try {
    raw = Buffer.from(trimmed, "base64");
  } catch {
    throw new ConfigError(`${label} must be base64.`);
  }
  if (raw.length !== OPERATOR_KEY_BYTES) {
    throw new ConfigError(
      `${label} must decode to exactly ${OPERATOR_KEY_BYTES} bytes.`,
    );
  }
  return raw;
}

export function readSecretFromEnvOrFile(
  envName: string,
  fileEnvName: string,
  env: NodeJS.ProcessEnv = process.env,
): string | undefined {
  const filePath = env[fileEnvName]?.trim();
  if (filePath) {
    try {
      return readFileSync(filePath, "utf8").trim();
    } catch {
      throw new ConfigError(`Could not read ${fileEnvName} at ${filePath}.`);
    }
  }
  const inline = env[envName];
  if (inline !== undefined && inline.trim() !== "") {
    return inline.trim();
  }
  return undefined;
}

export function loadOperatorKeys(
  env: NodeJS.ProcessEnv = process.env,
): OperatorKeyMaterial {
  const primaryRaw = readSecretFromEnvOrFile(
    "ENCRYPTION_KEY",
    "ENCRYPTION_KEY_FILE",
    env,
  );
  if (!primaryRaw) {
    throw new ConfigError(
      "Missing encryption key. Set ENCRYPTION_KEY_FILE or ENCRYPTION_KEY. Generate one with sp-mail-connector keygen.",
    );
  }
  const primary = decodeOperatorKey(primaryRaw, "ENCRYPTION_KEY");

  const previousRaw = readSecretFromEnvOrFile(
    "ENCRYPTION_KEY_PREVIOUS",
    "ENCRYPTION_KEY_PREVIOUS_FILE",
    env,
  );
  const previous = previousRaw
    ? decodeOperatorKey(previousRaw, "ENCRYPTION_KEY_PREVIOUS")
    : null;

  return {
    primary,
    previous,
    version: 1,
  };
}

export function deriveHmacKey(operatorKey: Buffer): Buffer {
  return Buffer.from(
    hkdfSync(
      "sha256",
      operatorKey,
      Buffer.alloc(0),
      Buffer.from("sp-mail-connector/hmac/v1"),
      32,
    ),
  );
}

export function hmacSha256(key: Buffer, value: string): Buffer {
  return createHmac("sha256", key).update(value, "utf8").digest();
}

export function fingerprintKey(key: Buffer): string {
  return createHash("sha256").update(key).digest("hex").slice(0, 12);
}
