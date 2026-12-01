import { ConfigError } from "../errors.js";
import { loadOperatorKeys, type OperatorKeyMaterial } from "../crypto/keys.js";
import type { AccessMode, AppConfig } from "./types.js";

/** Default IMAP/SMTP ports (ARCH 6.6). MAIL_EXTRA_PORTS may add more. */
export const DEFAULT_MAIL_PORTS = new Set([993, 143, 465, 587, 25, 2525]);

function parseBoolean(raw: string | undefined, fallback: boolean, name: string): boolean {
  if (raw === undefined || raw.trim() === "") {
    return fallback;
  }
  const value = raw.trim().toLowerCase();
  if (value === "true" || value === "1" || value === "yes") {
    return true;
  }
  if (value === "false" || value === "0" || value === "no") {
    return false;
  }
  throw new ConfigError(`${name} must be true or false.`);
}

function parseIntInRange(
  raw: string | undefined,
  fallback: number,
  name: string,
  min: number,
  max: number,
): number {
  if (raw === undefined || raw.trim() === "") {
    return fallback;
  }
  const n = Number(raw.trim());
  if (!Number.isInteger(n)) {
    throw new ConfigError(`${name} must be an integer.`);
  }
  if (n < min || n > max) {
    throw new ConfigError(`${name} must be between ${min} and ${max}.`);
  }
  return n;
}

function parseAccessMode(raw: string | undefined): AccessMode {
  const value = (raw ?? "allowlist").trim().toLowerCase();
  if (value === "allowlist" || value === "open") {
    return value;
  }
  throw new ConfigError("ACCESS_MODE must be allowlist or open.");
}

function parseLogLevel(raw: string | undefined): AppConfig["logLevel"] {
  const value = (raw ?? "info").trim().toLowerCase();
  if (value === "debug" || value === "info" || value === "warn" || value === "error") {
    return value;
  }
  throw new ConfigError("LOG_LEVEL must be debug, info, warn, or error.");
}

function parseExtraPorts(raw: string | undefined): number[] {
  if (!raw || raw.trim() === "") {
    return [];
  }
  return raw.split(",").map((part) => {
    const n = Number(part.trim());
    if (!Number.isInteger(n) || n < 1 || n > 65535) {
      throw new ConfigError(`MAIL_EXTRA_PORTS contains an invalid port: ${part}`);
    }
    return n;
  });
}

function parseAllowlist(raw: string | undefined): string[] {
  if (!raw || raw.trim() === "") {
    return [];
  }
  return raw
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean)
    .map((entry) => {
      // IPv6 CIDRs need careful canonicalization; refuse until supported.
      if (entry.includes("/")) {
        const base = entry.split("/")[0] ?? "";
        if (base.includes(":") || entry.toLowerCase().startsWith("v6:")) {
          throw new ConfigError(
            `MAIL_HOST_ALLOWLIST IPv6 CIDRs are not supported (${entry}). Use hostnames or IPv4 CIDRs.`,
          );
        }
      }
      return entry;
    });
}

function detectDialect(databaseUrl: string): "sqlite" | "postgres" {
  if (databaseUrl.startsWith("sqlite:")) {
    return "sqlite";
  }
  if (
    databaseUrl.startsWith("postgres://") ||
    databaseUrl.startsWith("postgresql://")
  ) {
    return "postgres";
  }
  throw new ConfigError(
    "DATABASE_URL must start with sqlite: or postgres:// (or postgresql://).",
  );
}

function assertHttpsOrLocal(publicUrl: URL, allowInsecureLocal: boolean): void {
  if (publicUrl.protocol === "https:") {
    return;
  }
  if (
    allowInsecureLocal &&
    publicUrl.protocol === "http:" &&
    (publicUrl.hostname === "localhost" ||
      publicUrl.hostname === "127.0.0.1" ||
      publicUrl.hostname === "::1")
  ) {
    return;
  }
  throw new ConfigError(
    "PUBLIC_URL must be https for public use. Set ALLOW_INSECURE_LOCAL=true only for local testing on localhost. Do not use ALLOW_INSECURE_LOCAL with real mail.",
  );
}

const KNOWN_ENV_KEYS = new Set([
  "PUBLIC_URL",
  "ENCRYPTION_KEY",
  "ENCRYPTION_KEY_FILE",
  "ENCRYPTION_KEY_PREVIOUS",
  "ENCRYPTION_KEY_PREVIOUS_FILE",
  "DATABASE_URL",
  "REDIS_URL",
  "REDIS_PREFIX",
  "ACCESS_MODE",
  "INSTANCE_NAME",
  "PRIVACY_URL",
  "SEND_ENABLED",
  "MAIL_HOST_ALLOWLIST",
  "MAIL_EXTRA_PORTS",
  "LOG_LEVEL",
  "TRUST_PROXY",
  "ALLOW_INSECURE_LOCAL",
  "AUTO_MIGRATE",
  "AUDIT_RETENTION_DAYS",
  "RATE_LIMIT_PER_MINUTE",
  "RATE_LIMIT_BURST",
  "CONCURRENT_SESSIONS_PER_CONNECTION",
  "MAX_SESSIONS",
  "HTTP_REQUESTS_PER_MINUTE_PER_IP",
  "SENDS_PER_HOUR",
  "SENDS_PER_DAY",
  "RECIPIENTS_PER_MESSAGE",
  "LOGIN_FAILURE_COOLDOWN_AFTER",
  "LOGIN_FAILURE_COOLDOWN_MINUTES",
  "LOGIN_FAILURES_PER_DAY_TO_RECONNECT",
  "SETUP_ATTEMPTS_PER_IP",
  "SETUP_ATTEMPT_WINDOW_MINUTES",
  "FAILED_TESTS_PER_USERNAME_HOST_PER_HOUR",
  "ATTACHMENT_DOWNLOAD_MAX_BYTES",
  "OUTGOING_ATTACHMENT_MAX_BYTES",
  "BODY_TEXT_MAX_BYTES",
  "BODY_HTML_MAX_BYTES",
  "SEARCH_PAGE_DEFAULT",
  "SEARCH_PAGE_MAX",
  "REFRESH_IDLE_DAYS",
  "REFRESH_ABSOLUTE_DAYS",
  "PURGE_AFTER_DAYS",
  "SEND_RECORD_RETENTION_DAYS",
  "APP_LOG_RETENTION_DAYS",
  "NODE_ENV",
  "PATH",
  "HOME",
  "USER",
  "SHELL",
  "TERM",
  "PWD",
  "LANG",
  "LC_ALL",
  "TZ",
  "CI",
  "GITHUB_ACTIONS",
  "npm_config_user_agent",
  "npm_lifecycle_event",
  "npm_package_name",
  "npm_package_version",
  "INIT_CWD",
  "COLOR",
  "NO_COLOR",
  "FORCE_COLOR",
]);

function rejectUnknownConnectorEnv(env: NodeJS.ProcessEnv): void {
  for (const key of Object.keys(env)) {
    if (!key.startsWith("SP_MAIL_") && !key.startsWith("MAIL_") && !KNOWN_ENV_KEYS.has(key)) {
      // Only refuse unknown connector-specific knobs, not the whole process env.
      if (
        key.startsWith("RATE_") ||
        key.startsWith("SEND_") ||
        key.startsWith("LOGIN_") ||
        key.startsWith("SETUP_") ||
        key.startsWith("ATTACHMENT_") ||
        key.startsWith("OUTGOING_") ||
        key.startsWith("BODY_") ||
        key.startsWith("SEARCH_") ||
        key.startsWith("REFRESH_") ||
        key.startsWith("PURGE_") ||
        key.startsWith("APP_") ||
        key.startsWith("CONCURRENT_") ||
        key.startsWith("MAX_") ||
        key.startsWith("HTTP_") ||
        key.startsWith("FAILED_") ||
        key.startsWith("AUDIT_") ||
        key.startsWith("AUTO_") ||
        key.startsWith("ACCESS_") ||
        key.startsWith("INSTANCE_") ||
        key.startsWith("PRIVACY_") ||
        key.startsWith("PUBLIC_") ||
        key.startsWith("ENCRYPTION_") ||
        key.startsWith("DATABASE_") ||
        key.startsWith("REDIS_") ||
        key.startsWith("LOG_") ||
        key.startsWith("TRUST_") ||
        key.startsWith("ALLOW_")
      ) {
        if (!KNOWN_ENV_KEYS.has(key)) {
          throw new ConfigError(`Unknown configuration variable: ${key}`);
        }
      }
    }
  }
}

export type LoadedRuntime = {
  config: AppConfig;
  keys: OperatorKeyMaterial;
};

export function loadConfig(env: NodeJS.ProcessEnv = process.env): LoadedRuntime {
  rejectUnknownConnectorEnv(env);

  const publicUrlRaw = env.PUBLIC_URL?.trim();
  if (!publicUrlRaw) {
    throw new ConfigError("PUBLIC_URL is required.");
  }

  let publicUrl: URL;
  try {
    publicUrl = new URL(publicUrlRaw);
  } catch {
    throw new ConfigError("PUBLIC_URL is not a valid URL.");
  }

  const allowInsecureLocal = parseBoolean(
    env.ALLOW_INSECURE_LOCAL,
    false,
    "ALLOW_INSECURE_LOCAL",
  );
  assertHttpsOrLocal(publicUrl, allowInsecureLocal);

  const databaseUrl = (env.DATABASE_URL ?? "sqlite:/data/connector.db").trim();
  const databaseDialect = detectDialect(databaseUrl);

  const keys = loadOperatorKeys(env);

  const sendsPerDay = parseIntInRange(env.SENDS_PER_DAY, 100, "SENDS_PER_DAY", 1, 500);
  const sendsPerHour = parseIntInRange(env.SENDS_PER_HOUR, 20, "SENDS_PER_HOUR", 1, 500);
  if (sendsPerHour > sendsPerDay) {
    throw new ConfigError("SENDS_PER_HOUR cannot exceed SENDS_PER_DAY.");
  }

  const config: AppConfig = {
    publicUrl,
    allowInsecureLocal,
    databaseUrl,
    databaseDialect,
    accessMode: parseAccessMode(env.ACCESS_MODE),
    instanceName: (env.INSTANCE_NAME ?? "Mail Connector").trim() || "Mail Connector",
    privacyUrl: env.PRIVACY_URL?.trim() ? env.PRIVACY_URL.trim() : null,
    sendEnabled: parseBoolean(env.SEND_ENABLED, true, "SEND_ENABLED"),
    mailHostAllowlist: parseAllowlist(env.MAIL_HOST_ALLOWLIST),
    mailExtraPorts: parseExtraPorts(env.MAIL_EXTRA_PORTS),
    logLevel: parseLogLevel(env.LOG_LEVEL),
    redisUrl: env.REDIS_URL?.trim() ? env.REDIS_URL.trim() : null,
    redisPrefix: (env.REDIS_PREFIX ?? "spmail:").trim() || "spmail:",
    autoMigrate: parseBoolean(env.AUTO_MIGRATE, true, "AUTO_MIGRATE"),
    trustProxy: parseBoolean(env.TRUST_PROXY, false, "TRUST_PROXY"),
    auditRetentionDays: parseIntInRange(
      env.AUDIT_RETENTION_DAYS,
      90,
      "AUDIT_RETENTION_DAYS",
      1,
      3650,
    ),
    rateLimitPerMinute: parseIntInRange(
      env.RATE_LIMIT_PER_MINUTE,
      60,
      "RATE_LIMIT_PER_MINUTE",
      1,
      1000,
    ),
    rateLimitBurst: parseIntInRange(env.RATE_LIMIT_BURST, 20, "RATE_LIMIT_BURST", 1, 200),
    concurrentSessionsPerConnection: parseIntInRange(
      env.CONCURRENT_SESSIONS_PER_CONNECTION,
      2,
      "CONCURRENT_SESSIONS_PER_CONNECTION",
      1,
      20,
    ),
    maxSessions: parseIntInRange(env.MAX_SESSIONS, 100, "MAX_SESSIONS", 1, 10_000),
    httpRequestsPerMinutePerIp: parseIntInRange(
      env.HTTP_REQUESTS_PER_MINUTE_PER_IP,
      300,
      "HTTP_REQUESTS_PER_MINUTE_PER_IP",
      1,
      10_000,
    ),
    sendsPerHour,
    sendsPerDay,
    recipientsPerMessage: parseIntInRange(
      env.RECIPIENTS_PER_MESSAGE,
      50,
      "RECIPIENTS_PER_MESSAGE",
      1,
      200,
    ),
    loginFailureCooldownAfter: parseIntInRange(
      env.LOGIN_FAILURE_COOLDOWN_AFTER,
      3,
      "LOGIN_FAILURE_COOLDOWN_AFTER",
      1,
      20,
    ),
    loginFailureCooldownMinutes: parseIntInRange(
      env.LOGIN_FAILURE_COOLDOWN_MINUTES,
      15,
      "LOGIN_FAILURE_COOLDOWN_MINUTES",
      1,
      1440,
    ),
    loginFailuresPerDayToReconnect: parseIntInRange(
      env.LOGIN_FAILURES_PER_DAY_TO_RECONNECT,
      5,
      "LOGIN_FAILURES_PER_DAY_TO_RECONNECT",
      1,
      100,
    ),
    setupAttemptsPerIp: parseIntInRange(
      env.SETUP_ATTEMPTS_PER_IP,
      10,
      "SETUP_ATTEMPTS_PER_IP",
      1,
      100,
    ),
    setupAttemptWindowMinutes: parseIntInRange(
      env.SETUP_ATTEMPT_WINDOW_MINUTES,
      15,
      "SETUP_ATTEMPT_WINDOW_MINUTES",
      1,
      1440,
    ),
    failedTestsPerUsernameHostPerHour: parseIntInRange(
      env.FAILED_TESTS_PER_USERNAME_HOST_PER_HOUR,
      5,
      "FAILED_TESTS_PER_USERNAME_HOST_PER_HOUR",
      1,
      100,
    ),
    attachmentDownloadMaxBytes: parseIntInRange(
      env.ATTACHMENT_DOWNLOAD_MAX_BYTES,
      25 * 1024 * 1024,
      "ATTACHMENT_DOWNLOAD_MAX_BYTES",
      1024,
      100 * 1024 * 1024,
    ),
    outgoingAttachmentMaxBytes: parseIntInRange(
      env.OUTGOING_ATTACHMENT_MAX_BYTES,
      18 * 1024 * 1024,
      "OUTGOING_ATTACHMENT_MAX_BYTES",
      1024,
      100 * 1024 * 1024,
    ),
    bodyTextMaxBytes: parseIntInRange(
      env.BODY_TEXT_MAX_BYTES,
      200 * 1024,
      "BODY_TEXT_MAX_BYTES",
      1024,
      5 * 1024 * 1024,
    ),
    bodyHtmlMaxBytes: parseIntInRange(
      env.BODY_HTML_MAX_BYTES,
      500 * 1024,
      "BODY_HTML_MAX_BYTES",
      1024,
      10 * 1024 * 1024,
    ),
    searchPageDefault: parseIntInRange(
      env.SEARCH_PAGE_DEFAULT,
      25,
      "SEARCH_PAGE_DEFAULT",
      1,
      100,
    ),
    searchPageMax: parseIntInRange(env.SEARCH_PAGE_MAX, 100, "SEARCH_PAGE_MAX", 1, 500),
    refreshIdleDays: parseIntInRange(env.REFRESH_IDLE_DAYS, 30, "REFRESH_IDLE_DAYS", 1, 365),
    refreshAbsoluteDays: parseIntInRange(
      env.REFRESH_ABSOLUTE_DAYS,
      90,
      "REFRESH_ABSOLUTE_DAYS",
      1,
      730,
    ),
    purgeAfterDays: parseIntInRange(env.PURGE_AFTER_DAYS, 7, "PURGE_AFTER_DAYS", 1, 365),
    sendRecordRetentionDays: parseIntInRange(
      env.SEND_RECORD_RETENTION_DAYS,
      30,
      "SEND_RECORD_RETENTION_DAYS",
      1,
      365,
    ),
    appLogRetentionDays: parseIntInRange(
      env.APP_LOG_RETENTION_DAYS,
      30,
      "APP_LOG_RETENTION_DAYS",
      1,
      365,
    ),
    connectTimeoutMs: 10_000,
    commandTimeoutMs: 20_000,
    toolTimeoutMs: 30_000,
    sendTimeoutMs: 45_000,
  };

  if (config.searchPageDefault > config.searchPageMax) {
    throw new ConfigError("SEARCH_PAGE_DEFAULT cannot exceed SEARCH_PAGE_MAX.");
  }
  if (config.refreshIdleDays > config.refreshAbsoluteDays) {
    throw new ConfigError("REFRESH_IDLE_DAYS cannot exceed REFRESH_ABSOLUTE_DAYS.");
  }

  return { config, keys };
}

export function allowedMailPorts(config: AppConfig): Set<number> {
  return new Set([...DEFAULT_MAIL_PORTS, ...config.mailExtraPorts]);
}
