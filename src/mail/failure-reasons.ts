/**
 * Fixed connection-test failure reasons (AC-1.3).
 * Never include raw server replies, resolved IPs, or secrets.
 */
export const CONNECTION_FAILURE_REASONS = [
  "wrong username or password",
  "host not found",
  "connection refused or port blocked",
  "timed out",
  "security mismatch",
  "certificate not valid for this host",
  "server requires an app password",
  "login disabled by provider",
  "port not allowed",
  "server address not allowed",
  "unexpected error",
] as const;

export type ConnectionFailureReason = (typeof CONNECTION_FAILURE_REASONS)[number];

export type MailProtocol = "imap" | "smtp";

export type ConnectionFailure = {
  ok: false;
  protocol: MailProtocol;
  host: string;
  port: number;
  reason: ConnectionFailureReason;
  hint: string;
};

export type ConnectionSuccess = {
  ok: true;
  protocol: MailProtocol;
  host: string;
  port: number;
};

export type ProtocolTestResult = ConnectionSuccess | ConnectionFailure;

export type ConnectionTestResult =
  | {
      ok: true;
      imap: ConnectionSuccess;
      smtp: ConnectionSuccess;
      insecureConfirmationRequired: boolean;
    }
  | {
      ok: false;
      failure: ConnectionFailure;
      insecureConfirmationRequired: boolean;
    };

const HINTS: Record<ConnectionFailureReason, string> = {
  "wrong username or password":
    "Check the username and password or app password, then try again.",
  "host not found": "Check the host name spelling and DNS for that host.",
  "connection refused or port blocked":
    "Check the port number and that the mail server accepts connections from this host.",
  "timed out": "The mail server did not respond in time. Try again or check network path.",
  "security mismatch":
    "TLS settings do not match the port. Try SSL/TLS, STARTTLS, or ask your provider.",
  "certificate not valid for this host":
    "The server certificate does not match this host name.",
  "server requires an app password":
    "Create an app password with your provider and use that instead of the account password.",
  "login disabled by provider":
    "This provider has disabled password login for IMAP/SMTP. Use their supported method.",
  "port not allowed":
    "That port is not on the allowed list. Ask the operator to add it via MAIL_EXTRA_PORTS if needed.",
  "server address not allowed":
    "That server address is blocked by policy. Ask the operator about MAIL_HOST_ALLOWLIST.",
  "unexpected error":
    "Something went wrong while checking this server. Try again in a few minutes. If it keeps happening, ask whoever runs this connector to check its logs.",
};

/** Exact DN-8 hint for unexpected connection-test failures. */
export const UNEXPECTED_ERROR_HINT = HINTS["unexpected error"];

export function failure(
  protocol: MailProtocol,
  host: string,
  port: number,
  reason: ConnectionFailureReason,
): ConnectionFailure {
  return {
    ok: false,
    protocol,
    host,
    port,
    reason,
    hint: HINTS[reason],
  };
}

export function success(
  protocol: MailProtocol,
  host: string,
  port: number,
): ConnectionSuccess {
  return { ok: true, protocol, host, port };
}
