import net from "node:net";
import tls from "node:tls";
import { ImapFlow } from "imapflow";
import nodemailer from "nodemailer";
import type { AppConfig } from "../config/types.js";
import type { Logger } from "../logging/logger.js";
import {
  failure,
  success,
  type ConnectionFailure,
  type ConnectionTestResult,
} from "./failure-reasons.js";
import { mapAndLogConnectionError } from "./map-error.js";
import { requiresInsecureConfirmation, type MailSecurity } from "./security.js";
import { assertConnectedPeerAllowed, resolveAndGuardHost } from "./ssrf.js";

export { mapConnectionError, mapAndLogConnectionError } from "./map-error.js";

export type ConnectionTestHooks = {
  /**
   * Persistence hook for later slices. Must never run on a failed test (AC-1.3).
   * Slice A does not call this on success either; tests inject it to prove the
   * failure path does not save.
   */
  saveConnection?: (input: ConnectionTestInput) => Promise<void>;
};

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

/** Test-only SSRF overrides so local mock IMAP servers can exercise ImapFlow. */
export type ConnectionProbeGuards = {
  resolveHost?: typeof resolveAndGuardHost;
  assertPeer?: typeof assertConnectedPeerAllowed;
};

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

function connectPlainSocket(
  host: string,
  port: number,
  timeoutMs: number,
): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host, port });
    const onError = (err: Error) => {
      socket.destroy();
      reject(err);
    };
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      reject(Object.assign(new Error("timed out"), { code: "ETIMEDOUT" }));
    });
    socket.once("error", onError);
    socket.once("connect", () => {
      socket.setTimeout(0);
      socket.off("error", onError);
      resolve(socket);
    });
  });
}

export async function testImap(
  input: MailEndpointInput,
  config: AppConfig,
  log: Logger,
  guards: ConnectionProbeGuards = {},
): Promise<ConnectionFailure | ReturnType<typeof success>> {
  const resolveHost = guards.resolveHost ?? resolveAndGuardHost;
  const assertPeer = guards.assertPeer ?? assertConnectedPeerAllowed;

  const guarded = await resolveHost(input.host, input.port, config);
  if (!guarded.ok) {
    return failure("imap", input.host, input.port, guarded.reason);
  }

  const connectHost = guarded.endpoint.addresses[0] ?? input.host;
  const client = new ImapFlow({
    host: connectHost,
    port: input.port,
    secure: input.security === "tls",
    // Explicit: never opportunistic STARTTLS (would silently downgrade "none",
    // or skip required STARTTLS).
    doSTARTTLS: input.security === "starttls",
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

  // N1: ImapFlow may emit 'error' after we have already mapped/returned. Without a
  // listener, that unhandled EventEmitter 'error' exits the Node process.
  let settled = false;
  const markSettled = (): void => {
    settled = true;
  };
  client.on("error", () => {
    // Intentionally empty: presence of the listener prevents process exit.
  });

  // Verify the peer before LOGIN/AUTHENTICATE credentials are sent.
  // ImapFlow keeps authenticate/socket internal; wrap via a narrow escape hatch.
  type ImapFlowAuthHook = {
    authenticate: () => Promise<boolean>;
    socket?: { remoteAddress?: string };
  };
  const hooked = client as unknown as ImapFlowAuthHook;
  const originalAuthenticate = hooked.authenticate.bind(client);
  hooked.authenticate = async () => {
    // N1: after the probe has settled, do not throw — a late authenticate from
    // ImapFlow on a closed socket would otherwise emit an unhandled 'error'.
    if (settled) {
      return false;
    }
    const peer = hooked.socket?.remoteAddress;
    if (!peer) {
      const err = Object.assign(new Error("server address not allowed"), {
        ssrfBlocked: true,
      });
      throw err;
    }
    const peerCheck = assertPeer(input.host, peer, config);
    if (!peerCheck.ok) {
      const err = Object.assign(new Error("server address not allowed"), {
        ssrfBlocked: true,
      });
      throw err;
    }
    return originalAuthenticate();
  };

  try {
    const connectResult = await withTimeout(
      client.connect(),
      config.connectTimeoutMs + config.commandTimeoutMs,
      () => failure("imap", input.host, input.port, "timed out"),
    );
    if (isFailure(connectResult)) {
      markSettled();
      return connectResult;
    }

    const listResult = await withTimeout(
      client.list(),
      config.commandTimeoutMs,
      () => failure("imap", input.host, input.port, "timed out"),
    );
    if (isFailure(listResult)) {
      markSettled();
      return listResult;
    }

    await client.logout().catch(() => undefined);
    log.info("imap connection test ok", {
      protocol: "imap",
      host: input.host,
      port: input.port,
    });
    markSettled();
    return success("imap", input.host, input.port);
  } catch (error) {
    markSettled();
    try {
      await client.logout();
    } catch {
      // ignore
    }
    return mapAndLogConnectionError(
      log,
      "imap",
      input.host,
      input.port,
      input.security,
      error,
    );
  } finally {
    markSettled();
    try {
      client.close();
    } catch {
      // ignore
    }
  }
}

export async function testSmtp(
  input: MailEndpointInput,
  config: AppConfig,
  log: Logger,
): Promise<ConnectionFailure | ReturnType<typeof success>> {
  const guarded = await resolveAndGuardHost(input.host, input.port, config);
  if (!guarded.ok) {
    return failure("smtp", input.host, input.port, guarded.reason);
  }

  const connectHost = guarded.endpoint.addresses[0] ?? input.host;

  const transporter = nodemailer.createTransport({
    host: connectHost,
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
    getSocket: (_options, callback) => {
      void (async () => {
        try {
          const socket = await connectPlainSocket(
            connectHost,
            input.port,
            config.connectTimeoutMs,
          );
          const peer = socket.remoteAddress;
          if (!peer) {
            socket.destroy();
            callback(
              Object.assign(new Error("server address not allowed"), {
                ssrfBlocked: true,
              }),
            );
            return;
          }
          const peerCheck = assertConnectedPeerAllowed(input.host, peer, config);
          if (!peerCheck.ok) {
            socket.destroy();
            callback(
              Object.assign(new Error("server address not allowed"), {
                ssrfBlocked: true,
              }),
            );
            return;
          }

          if (input.security === "tls") {
            const secureSocket = tls.connect({
              socket,
              servername: input.host,
              rejectUnauthorized: true,
            });
            await new Promise<void>((resolve, reject) => {
              secureSocket.once("secureConnect", () => resolve());
              secureSocket.once("error", reject);
            });
            callback(null, { connection: secureSocket, secured: true });
            return;
          }

          callback(null, { connection: socket });
        } catch (err) {
          callback(err instanceof Error ? err : new Error(String(err)));
        }
      })();
    },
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
    return mapAndLogConnectionError(
      log,
      "smtp",
      input.host,
      input.port,
      input.security,
      error,
    );
  } finally {
    transporter.close();
  }
}

export type ConnectionTestOptions = ConnectionTestHooks & {
  /** Test doubles for protocol steps (unit tests). */
  testImapFn?: typeof testImap;
  testSmtpFn?: typeof testSmtp;
};

/**
 * Runs IMAP (login + LIST) and SMTP (EHLO + AUTH, no mail sent).
 * Saves nothing on failure (AC-1.3). Returns one fixed failure reason on error (AC-1.2).
 * Security "none" requires insecureConfirmed before a successful result can be saved (AC-1.6).
 */
export async function runConnectionTest(
  input: ConnectionTestInput,
  config: AppConfig,
  log: Logger,
  options: ConnectionTestOptions = {},
): Promise<ConnectionTestResult> {
  const insecureConfirmationRequired = requiresInsecureConfirmation(
    input.imap.security,
    input.smtp.security,
  );
  const runImap = options.testImapFn ?? testImap;
  const runSmtp = options.testSmtpFn ?? testSmtp;

  const imapResult = await runImap(input.imap, config, log);
  if (!imapResult.ok) {
    // AC-1.3: nothing is saved on this failure path.
    return {
      ok: false,
      failure: imapResult,
      insecureConfirmationRequired,
    };
  }

  const smtpResult = await runSmtp(input.smtp, config, log);
  if (!smtpResult.ok) {
    // AC-1.3: nothing is saved on this failure path.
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

  // Slice A does not persist yet; callers may wire saveConnection in a later slice.
  if (options.saveConnection) {
    await options.saveConnection(input);
  }

  return {
    ok: true,
    imap: imapResult,
    smtp: smtpResult,
    insecureConfirmationRequired,
  };
}
