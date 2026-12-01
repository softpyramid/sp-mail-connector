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
  return error instanceof Error ? error.message.toLowerCase() : String(error).toLowerCase();
}

function hasFlag(error: unknown, flag: string): boolean {
  return Boolean(
    typeof error === "object" && error && flag in error && (error as Record<string, unknown>)[flag],
  );
}

/**
 * Map IMAP/SMTP/library errors onto the fixed AC-1.3 reason list.
 * Prefer structured codes/flags before free-text message matching.
 */
export function mapConnectionError(
  protocol: MailProtocol,
  host: string,
  port: number,
  security: MailSecurity,
  error: unknown,
): ConnectionFailure {
  const message = errorMessage(error);
  const code = errorCode(error);
  const responseCode = errorResponseCode(error);

  if (message.includes("server address not allowed") || hasFlag(error, "ssrfBlocked")) {
    return failure(protocol, host, port, "server address not allowed");
  }

  // Auth failures before timeout/message heuristics (ImapFlow often times out after a failed login).
  if (
    hasFlag(error, "authenticationFailed") ||
    code === "eauth" ||
    responseCode === 535
  ) {
    return failure(protocol, host, port, "wrong username or password");
  }

  if (code === "enotfound" || message.includes("getaddrinfo") || message.includes("enotfound")) {
    return failure(protocol, host, port, "host not found");
  }

  if (code === "enetunreach" || code === "econnrefused") {
    return failure(protocol, host, port, "connection refused or port blocked");
  }

  // Timeout codes before free-text (D4): blackholed hosts must not become "connection refused".
  if (
    code === "etimedout" ||
    code === "etimeout" ||
    code === "timeout" ||
    code === "connect_timeout" ||
    code === "greeting_timeout"
  ) {
    return failure(protocol, host, port, "timed out");
  }

  if (
    message.includes("certificate") ||
    message.includes("hostname/ip does not match") ||
    code === "err_tls_cert_altname_invalid"
  ) {
    return failure(protocol, host, port, "certificate not valid for this host");
  }

  // Security mismatch via TLS/STARTTLS codes and recognizable messages (D5).
  if (
    code === "etls" ||
    code === "esocket" ||
    hasFlag(error, "tlsFailed") ||
    message.includes("starttls not supported") ||
    message.includes("does not support starttls") ||
    message.includes("wrong version number") ||
    message.includes("ssl routines") ||
    (message.includes("tls") && message.includes("plain")) ||
    (security === "none" && (message.includes("ssl") || message.includes("tls"))) ||
    (security === "tls" &&
      (message.includes("greeting") || message.includes("unexpected")) &&
      (message.includes("timeout") || message.includes("garbage") || message.includes("invalid")))
  ) {
    return failure(protocol, host, port, "security mismatch");
  }

  if (
    message.includes("app password") ||
    message.includes("application-specific") ||
    message.includes("application password")
  ) {
    return failure(protocol, host, port, "server requires an app password");
  }

  if (
    message.includes("basic auth") ||
    message.includes("authentication disabled") ||
    message.includes("auth disabled") ||
    message.includes("smtpauthdisabled")
  ) {
    return failure(protocol, host, port, "login disabled by provider");
  }

  if (
    message.includes("invalid credentials") ||
    message.includes("authentication failed") ||
    message.includes("auth failed") ||
    message.includes("login failed") ||
    message.includes("authenticate")
  ) {
    return failure(protocol, host, port, "wrong username or password");
  }

  if (message.includes("timeout") || message.includes("timed out")) {
    return failure(protocol, host, port, "timed out");
  }

  if (
    code === "econnreset" ||
    message.includes("econnrefused") ||
    message.includes("connect") ||
    message.includes("socket")
  ) {
    return failure(protocol, host, port, "connection refused or port blocked");
  }

  // Unknown errors must not pretend to be timeouts (Reviewer Minor).
  return failure(protocol, host, port, "unexpected error");
}
