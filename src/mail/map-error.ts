import type { Logger } from "../logging/logger.js";
import {
  failure,
  type ConnectionFailure,
  type MailProtocol,
} from "./failure-reasons.js";
import type { MailSecurity } from "./security.js";

function errorCode(error: unknown): string {
  if (typeof error === "object" && error && "code" in error) {
    return String((error as { code?: unknown }).code ?? "").toLowerCase();
  }
  return "";
}

function errorResponseCode(error: unknown): number | undefined {
  if (typeof error === "object" && error && "responseCode" in error) {
    const value = Number((error as { responseCode?: unknown }).responseCode);
    return Number.isFinite(value) ? value : undefined;
  }
  return undefined;
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message.toLowerCase();
  }
  if (typeof error === "object" && error && "message" in error) {
    return String((error as { message?: unknown }).message ?? "").toLowerCase();
  }
  return String(error).toLowerCase();
}

function hasFlag(error: unknown, flag: string): boolean {
  return Boolean(
    typeof error === "object" &&
      error &&
      flag in error &&
      (error as Record<string, unknown>)[flag],
  );
}

/** IMAP tagged response status (NO / BAD) when the library surfaces it. */
function responseStatus(error: unknown): string {
  if (typeof error === "object" && error && "responseStatus" in error) {
    return String((error as { responseStatus?: unknown }).responseStatus ?? "").toLowerCase();
  }
  return "";
}

function isTimeoutCode(code: string): boolean {
  return (
    code === "etimedout" ||
    code === "etimeout" ||
    code === "timeout" ||
    code === "connect_timeout" ||
    code === "greeting_timeout" ||
    code === "esockettimedout"
  );
}

/**
 * Map IMAP/SMTP/library errors onto the fixed AC-1.3 reason list (DN-8).
 * Prefer structured codes/flags. Free-text matches are narrow so unknown
 * errors fall through to "unexpected error" instead of a listed reason.
 */
export function mapConnectionError(
  protocol: MailProtocol,
  host: string,
  port: number,
  _security: MailSecurity,
  error: unknown,
): ConnectionFailure {
  const message = errorMessage(error);
  const code = errorCode(error);
  const responseCode = errorResponseCode(error);

  if (message.includes("server address not allowed") || hasFlag(error, "ssrfBlocked")) {
    return failure(protocol, host, port, "server address not allowed");
  }

  // Provider-specific auth outcomes BEFORE generic wrong-password (order at 804949c).
  if (
    message.includes("app password") ||
    message.includes("application-specific password") ||
    message.includes("application-specific") ||
    message.includes("application password")
  ) {
    return failure(protocol, host, port, "server requires an app password");
  }

  if (
    message.includes("basic authentication is disabled") ||
    message.includes("basic auth") ||
    message.includes("authentication disabled") ||
    message.includes("auth disabled") ||
    message.includes("smtpauthdisabled")
  ) {
    return failure(protocol, host, port, "login disabled by provider");
  }

  // IMAP BAD / malformed LOGIN is not a credential failure (N2).
  if (protocol === "imap" && responseStatus(error) === "bad") {
    return failure(protocol, host, port, "unexpected error");
  }

  // Auth: IMAP requires a real NO (or clear auth-failure text). Do not trust
  // ImapFlow's authenticationFailed alone — it is also set for BAD responses.
  if (protocol === "imap") {
    if (responseStatus(error) === "no") {
      return failure(protocol, host, port, "wrong username or password");
    }
  } else if (
    hasFlag(error, "authenticationFailed") ||
    code === "eauth" ||
    responseCode === 535
  ) {
    return failure(protocol, host, port, "wrong username or password");
  }

  if (code === "enotfound" || message.includes("getaddrinfo enotfound")) {
    return failure(protocol, host, port, "host not found");
  }
  if (message.includes("getaddrinfo") && message.includes("enotfound")) {
    return failure(protocol, host, port, "host not found");
  }

  if (code === "enetunreach" || code === "econnrefused" || code === "econnreset") {
    return failure(protocol, host, port, "connection refused or port blocked");
  }

  // Timed out ONLY for real timeout codes (or our withTimeout path, which
  // returns "timed out" without calling this mapper). No message-text branch.
  if (isTimeoutCode(code)) {
    return failure(protocol, host, port, "timed out");
  }

  if (
    code === "err_tls_cert_altname_invalid" ||
    message.includes("hostname/ip does not match certificate") ||
    (message.includes("certificate") &&
      (message.includes("altname") ||
        message.includes("self-signed") ||
        message.includes("unable to verify") ||
        message.includes("not valid")))
  ) {
    return failure(protocol, host, port, "certificate not valid for this host");
  }

  // Narrow security mismatch: specific TLS/STARTTLS signals only.
  // Bare ESOCKET or broad "tls"/"ssl" text alone must not match.
  if (
    code === "etls" ||
    hasFlag(error, "tlsFailed") ||
    message.includes("starttls not supported") ||
    message.includes("does not support starttls") ||
    message.includes("wrong version number") ||
    message.includes("ssl routines") ||
    (code === "esocket" &&
      (message.includes("ssl routines") ||
        message.includes("wrong version number") ||
        message.includes("starttls")))
  ) {
    return failure(protocol, host, port, "security mismatch");
  }

  if (
    message.includes("invalid credentials") ||
    message.includes("authentication failed") ||
    message.includes("auth failed") ||
    message.includes("login failed")
  ) {
    return failure(protocol, host, port, "wrong username or password");
  }

  // Last fallback after every listed reason failed to match (DN-8).
  return failure(protocol, host, port, "unexpected error");
}

/**
 * Map the error and log raw detail only through the redaction layer (6.4).
 * The returned failure never carries raw server text, codes, or secrets.
 */
export function mapAndLogConnectionError(
  log: Logger,
  protocol: MailProtocol,
  host: string,
  port: number,
  security: MailSecurity,
  error: unknown,
): ConnectionFailure {
  const mapped = mapConnectionError(protocol, host, port, security, error);
  log.error("connection test failed", {
    protocol,
    host,
    port,
    reason: mapped.reason,
    // Key "message" is redacted by section 6.4 so canaries/secrets never reach logs.
    message: error instanceof Error ? error.message : String(error),
    code: errorCode(error),
  });
  return mapped;
}
