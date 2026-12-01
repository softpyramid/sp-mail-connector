export class ConfigError extends Error {
  readonly code = "CONFIG_ERROR" as const;

  constructor(message: string) {
    super(message);
    this.name = "ConfigError";
  }
}

export class CryptoError extends Error {
  readonly code = "CRYPTO_ERROR" as const;

  constructor(message: string) {
    super(message);
    this.name = "CryptoError";
  }
}
