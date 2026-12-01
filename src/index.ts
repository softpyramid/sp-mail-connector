export { loadConfig, allowedMailPorts, DEFAULT_MAIL_PORTS } from "./config/load-config.js";
export type { AppConfig } from "./config/types.js";
export {
  encryptMailboxSecret,
  decryptMailboxSecret,
  ensureSodium,
  rewrapDek,
} from "./crypto/envelope.js";
export {
  generateOperatorKey,
  loadOperatorKeys,
  deriveHmacKey,
  hmacSha256,
} from "./crypto/keys.js";
export { createDb, destroyDb } from "./db/client.js";
export { migrateUp, migrateDown, migrationsCurrent } from "./db/migrate.js";
export { createLogger } from "./logging/logger.js";
export { redactValue, containsCanary } from "./logging/redact.js";
export { runConnectionTest } from "./mail/connection-test.js";
export { CONNECTION_FAILURE_REASONS } from "./mail/failure-reasons.js";
export { requiresInsecureConfirmation } from "./mail/security.js";
export { resolveAndGuardHost, isBlockedAddress } from "./mail/ssrf.js";
