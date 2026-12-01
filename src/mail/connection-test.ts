import { ImapFlow } from "imapflow";
import nodemailer from "nodemailer";
import type { AppConfig } from "../config/types.js";
import type { Logger } from "../logging/logger.js";
import {
  failure,
  success,
  type ConnectionFailure,
  type ConnectionTestResult,
  type MailProtocol,
} from "./failure-reasons.js";
import { requiresInsecureConfirmation, type MailSecurity } from "./security.js";
import { assertConnectedPeerAllowed, resolveAndGuardHost } from "./ssrf.js";

export type MailEndpointInput = {
  host: string;
  port: number;
  security: MailSecurity;
  username: string;
  password: string;
};

export type ConnectionTestInput = {
  imap: MailEndpointInput;
  smtp: MailEndpointInput;
  insecureConfirmed: boolean;
};

function mapErrorToReason(
  protocol: MailProtocol,
  host: string,
  port: number,
  security: MailSecurity,
  error: unknown,
): ConnectionFailure {
  const message =
    error instanceof Error ? error.message.toLowerCase() : String(error).toLowerCase();
  const code =
    typeof error === "object" && error && "code" in error
      ? String((error as { code?: unknown }).code ?? "").toLowerCase()
      : "";
  const responseCode =
    typeof error === "object" && error && "responseCode" in error
      ? Number((error as { responseCode?: unknown }).responseCode)
      : undefined;

  if (code === "enetunreach" || code === "econnrefused" || message.includes("econnrefused")) {
    return failure(protocol, host, port, "connection refused or port blocked");
  }
  if (
    code === "enotfound" ||
    message.includes("getaddrinfo") ||
    message.includes("enotfound")
  ) {
    return failure(protocol, host, port, "host not found");
  }
  if (
    code === "etimedout" ||
    code === "timeout" ||
    message.includes("timeout") ||
    message.includes("timed out")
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
  if (
    message.includes("wrong version number") ||
    message.includes("ssl routines") ||
    (message.includes("tls") && message.includes("plain")) ||
    (security === "none" && message.includes("ssl"))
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
    message.includes("authenticate") ||
    responseCode === 535
  ) {
    return failure(protocol, host, port, "wrong username or password");
  }

  if (message.includes("connect") || message.includes("socket")) {
    return failure(protocol, host, port, "connection refused or port blocked");
  }
  return failure(protocol, host, port, "timed out");
}

async function withTimeout<T>(
  promise: Promise<T>,
  ms: number,
  onTimeout: () => ConnectionFailure,
): Promise<T | ConnectionFailure> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<ConnectionFailure>((resolve) => {
        timer = setTimeout(() => resolve(onTimeout()), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function isFailure(value: unknown): value is ConnectionFailure {
  return Boolean(value && typeof value === "object" && "ok" in value && (value as { ok: unknown }).ok === false);
}

async function testImap(
  input: MailEndpointInput,
  config: AppConfig,
  log: Logger,
): Promise<ConnectionFailure | ReturnType<typeof success>> {
  const guarded = await resolveAndGuardHost(input.host, input.port, config);
  if (!guarded.ok) {
    return failure("imap", input.host, input.port, guarded.reason);
  }

  const client = new ImapFlow({
    host: guarded.endpoint.addresses[0] ?? input.host,
    port: input.port,
    secure: input.security === "tls",
    servername: input.host,
    auth: {
      user: input.username,
      pass: input.password,
    },
    logger: false,
    connectionTimeout: config.connectTimeoutMs,
    greetingTimeout: config.connectTimeoutMs,
    socketTimeout: config.commandTimeoutMs,
    tls: {
      servername: input.host,
      rejectUnauthorized: true,
    },
  });

  try {
    const connectResult = await withTimeout(
      client.connect(),
      config.connectTimeoutMs + config.commandTimeoutMs,
      () => failure("imap", input.host, input.port, "timed out"),
    );
    if (isFailure(connectResult)) {
      return connectResult;
    }

    const peer = (client as unknown as { socket?: { remoteAddress?: string } })
      .socket?.remoteAddress;
    if (peer) {
      const peerCheck = assertConnectedPeerAllowed(input.host, peer, config);
      if (!peerCheck.ok) {
        await client.logout().catch(() => undefined);
        return failure("imap", input.host, input.port, peerCheck.reason);
      }
    }

    const listResult = await withTimeout(
      client.list(),
      config.commandTimeoutMs,
      () => failure("imap", input.host, input.port, "timed out"),
    );
    if (isFailure(listResult)) {
      return listResult;
    }

    await client.logout().catch(() => undefined);
    log.info("imap connection test ok", {
      protocol: "imap",
      host: input.host,
      port: input.port,
    });
    return success("imap", input.host, input.port);
  } catch (error) {
    try {
      await client.logout();
    } catch {
      // ignore
    }
    return mapErrorToReason("imap", input.host, input.port, input.security, error);
  } finally {
    try {
      client.close();
    } catch {
      // ignore
    }
  }
}

async function testSmtp(
  input: MailEndpointInput,
  config: AppConfig,
  log: Logger,
): Promise<ConnectionFailure | ReturnType<typeof success>> {
  const guarded = await resolveAndGuardHost(input.host, input.port, config);
  if (!guarded.ok) {
    return failure("smtp", input.host, input.port, guarded.reason);
  }

  const transporter = nodemailer.createTransport({
    host: guarded.endpoint.addresses[0] ?? input.host,
    port: input.port,
    secure: input.security === "tls",
    requireTLS: input.security === "starttls",
    ignoreTLS: input.security === "none",
    auth: {
      user: input.username,
      pass: input.password,
    },
    connectionTimeout: config.connectTimeoutMs,
    greetingTimeout: config.connectTimeoutMs,
    socketTimeout: config.commandTimeoutMs,
    tls: {
      servername: input.host,
      rejectUnauthorized: true,
    },
    name: "sp-mail-connector.example.test",
  });

  try {
    const verifyResult = await withTimeout(
      transporter.verify(),
      config.connectTimeoutMs + config.commandTimeoutMs,
      () => failure("smtp", input.host, input.port, "timed out"),
    );
    if (isFailure(verifyResult)) {
      return verifyResult;
    }

    log.info("smtp connection test ok", {
      protocol: "smtp",
      host: input.host,
      port: input.port,
    });
    return success("smtp", input.host, input.port);
  } catch (error) {
    return mapErrorToReason("smtp", input.host, input.port, input.security, error);
  } finally {
    transporter.close();
  }
}

/**
 * Runs IMAP (login + LIST) and SMTP (EHLO + AUTH, no mail sent).
 * Saves nothing. Returns one fixed failure reason on error (AC-1.2, AC-1.3).
 * Security "none" requires insecureConfirmed before a successful result can be saved (AC-1.6).
 */
export async function runConnectionTest(
  input: ConnectionTestInput,
  config: AppConfig,
  log: Logger,
): Promise<ConnectionTestResult> {
  const insecureConfirmationRequired = requiresInsecureConfirmation(
    input.imap.security,
    input.smtp.security,
  );

  const imapResult = await testImap(input.imap, config, log);
  if (!imapResult.ok) {
    return {
      ok: false,
      failure: imapResult,
      insecureConfirmationRequired,
    };
  }

  const smtpResult = await testSmtp(input.smtp, config, log);
  if (!smtpResult.ok) {
    return {
      ok: false,
      failure: smtpResult,
      insecureConfirmationRequired,
    };
  }

  if (insecureConfirmationRequired && !input.insecureConfirmed) {
    return {
      ok: false,
      insecureConfirmationRequired: true,
      failure: {
        ok: false,
        protocol: input.imap.security === "none" ? "imap" : "smtp",
        host: input.imap.security === "none" ? input.imap.host : input.smtp.host,
        port: input.imap.security === "none" ? input.imap.port : input.smtp.port,
        reason: "security mismatch",
        hint:
          "Security is set to none. Confirm that the password may travel unencrypted before saving.",
      },
    };
  }

  return {
    ok: true,
    imap: imapResult,
    smtp: smtpResult,
    insecureConfirmationRequired,
  };
}
