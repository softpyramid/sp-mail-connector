export type AccessMode = "allowlist" | "open";

export type AppConfig = {
  publicUrl: URL;
  allowInsecureLocal: boolean;
  databaseUrl: string;
  databaseDialect: "sqlite" | "postgres";
  accessMode: AccessMode;
  instanceName: string;
  privacyUrl: string | null;
  sendEnabled: boolean;
  mailHostAllowlist: string[];
  mailExtraPorts: number[];
  logLevel: "debug" | "info" | "warn" | "error";
  redisUrl: string | null;
  redisPrefix: string;
  autoMigrate: boolean;
  trustProxy: boolean;
  auditRetentionDays: number;

  // Section 8 limits (validated at startup).
  rateLimitPerMinute: number;
  rateLimitBurst: number;
  concurrentSessionsPerConnection: number;
  maxSessions: number;
  httpRequestsPerMinutePerIp: number;
  sendsPerHour: number;
  sendsPerDay: number;
  recipientsPerMessage: number;
  loginFailureCooldownAfter: number;
  loginFailureCooldownMinutes: number;
  loginFailuresPerDayToReconnect: number;
  setupAttemptsPerIp: number;
  setupAttemptWindowMinutes: number;
  failedTestsPerUsernameHostPerHour: number;
  attachmentDownloadMaxBytes: number;
  outgoingAttachmentMaxBytes: number;
  bodyTextMaxBytes: number;
  bodyHtmlMaxBytes: number;
  searchPageDefault: number;
  searchPageMax: number;
  refreshIdleDays: number;
  refreshAbsoluteDays: number;
  purgeAfterDays: number;
  sendRecordRetentionDays: number;
  appLogRetentionDays: number;

  // Timeouts (ms).
  connectTimeoutMs: number;
  commandTimeoutMs: number;
  toolTimeoutMs: number;
  sendTimeoutMs: number;
};
