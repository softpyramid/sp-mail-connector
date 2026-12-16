import type { IncomingMessage, ServerResponse } from "node:http";
import {
  isAddressAllowed,
  isLoginIdentityAllowed,
} from "../access/allowlist.js";
import type { AppConfig } from "../config/types.js";
import { createConnection } from "../connections/store.js";
import { deriveHmacKey } from "../crypto/keys.js";
import type { OperatorKeyMaterial } from "../crypto/keys.js";
import type { Db } from "../db/client.js";
import type { MailSecurity } from "../db/types.js";
import type { Logger } from "../logging/logger.js";
import { runConnectionTest } from "../mail/connection-test.js";
import type { ConnectionFailure } from "../mail/failure-reasons.js";
import {
  AUTHORIZE_COOKIE_NAME,
  decodeAuthorizeSession,
  type AuthorizeSession,
} from "../oauth/authorize-session.js";
import { createAuthorizationCode } from "../oauth/tokens.js";
import { lookupKnownProvider } from "../providers/known-providers.js";
import { createCsrfToken, verifyCsrfToken } from "../security/csrf.js";
import { pageSecurityHeaders } from "../security/headers.js";
import type { RateLimiter } from "../security/rate-limit.js";
import {
  clearCookie,
  getClientIp,
  parseCookies,
  parseFormUrlEncoded,
  readBody,
  sendHtml,
  sendRedirect,
  setCookie,
} from "../util/http.js";
import { COPY, retryAfterMinutesCopy } from "./copy.js";
import { escapeHtml, renderPage } from "./layout.js";

export type ConnectDeps = {
  config: AppConfig;
  keys: OperatorKeyMaterial;
  db: Db;
  log: Logger;
  setupLimiter: RateLimiter;
  /**
   * @internal Test-only override for connection probing.
   */
  runConnectionTestFn?: typeof runConnectionTest;
};

type FormState = {
  mailbox_address: string;
  imap_host: string;
  imap_port: string;
  imap_security: MailSecurity;
  smtp_host: string;
  smtp_port: string;
  smtp_security: MailSecurity;
  imap_username: string;
  different_smtp: boolean;
  smtp_username: string;
  insecure_confirmed: boolean;
};

function emptyForm(): FormState {
  return {
    mailbox_address: "",
    imap_host: "",
    imap_port: "993",
    imap_security: "tls",
    smtp_host: "",
    smtp_port: "465",
    smtp_security: "tls",
    imap_username: "",
    different_smtp: false,
    smtp_username: "",
    insecure_confirmed: false,
  };
}

function parseSecurity(raw: string | undefined, fallback: MailSecurity): MailSecurity {
  if (raw === "tls" || raw === "starttls" || raw === "none") return raw;
  return fallback;
}

function applyProviderDefaults(address: string, form: FormState): FormState {
  const known = lookupKnownProvider(address);
  if (!known) return form;
  return {
    ...form,
    mailbox_address: address,
    imap_host: form.imap_host || known.imap.host,
    imap_port: form.imap_port || String(known.imap.port),
    imap_security: form.imap_host ? form.imap_security : known.imap.security,
    smtp_host: form.smtp_host || known.smtp.host,
    smtp_port: form.smtp_port || String(known.smtp.port),
    smtp_security: form.smtp_host ? form.smtp_security : known.smtp.security,
    imap_username: form.imap_username || address,
  };
}

function failureAlert(failure: ConnectionFailure): string {
  const which =
    failure.protocol === "imap" ? "Incoming (IMAP)" : "Outgoing (SMTP)";
  return `<div class="alert alert-error" role="alert"><strong>${escapeHtml(which)} failed:</strong> ${escapeHtml(failure.reason)}. ${escapeHtml(failure.hint)} Host ${escapeHtml(failure.host)} port ${failure.port}.</div>`;
}

function renderConnectHtml(options: {
  deps: ConnectDeps;
  csrf: string;
  form: FormState;
  errorHtml?: string;
  mode: "form" | "invalid" | "rate_limited";
  showCancel: boolean;
}): string {
  const { deps, csrf, form, errorHtml, mode, showCancel } = options;
  if (mode === "invalid") {
    return renderPage({
      instanceName: deps.config.instanceName,
      title: "Sign-in",
      privacyUrl: deps.config.privacyUrl,
      body: `<div class="panel stack">
        <h2>${COPY.invalidRequestHeading}</h2>
        <p class="lede">${COPY.invalidRequestBody}</p>
      </div>`,
    });
  }

  const body = `<p class="lede">Connect a mailbox. Passwords stay on this page and are never shown in chat or URLs.</p>
${errorHtml ?? ""}
<div class="panel">
<form method="post" action="/connect" class="stack" autocomplete="off">
  <input type="hidden" name="csrf" value="${escapeHtml(csrf)}"/>
  <div>
    <label for="mailbox_address">Email address</label>
    <input id="mailbox_address" name="mailbox_address" type="email" required value="${escapeHtml(form.mailbox_address)}"/>
  </div>
  <div class="row three">
    <div>
      <label for="imap_host">IMAP host</label>
      <input id="imap_host" name="imap_host" type="text" required value="${escapeHtml(form.imap_host)}"/>
    </div>
    <div>
      <label for="imap_port">IMAP port</label>
      <input id="imap_port" name="imap_port" type="number" required value="${escapeHtml(form.imap_port)}"/>
    </div>
    <div>
      <label for="imap_security">IMAP security</label>
      <select id="imap_security" name="imap_security">
        <option value="tls"${form.imap_security === "tls" ? " selected" : ""}>SSL/TLS</option>
        <option value="starttls"${form.imap_security === "starttls" ? " selected" : ""}>STARTTLS</option>
        <option value="none"${form.imap_security === "none" ? " selected" : ""}>None</option>
      </select>
    </div>
  </div>
  <div class="row three">
    <div>
      <label for="smtp_host">SMTP host</label>
      <input id="smtp_host" name="smtp_host" type="text" required value="${escapeHtml(form.smtp_host)}"/>
    </div>
    <div>
      <label for="smtp_port">SMTP port</label>
      <input id="smtp_port" name="smtp_port" type="number" required value="${escapeHtml(form.smtp_port)}"/>
    </div>
    <div>
      <label for="smtp_security">SMTP security</label>
      <select id="smtp_security" name="smtp_security">
        <option value="tls"${form.smtp_security === "tls" ? " selected" : ""}>SSL/TLS</option>
        <option value="starttls"${form.smtp_security === "starttls" ? " selected" : ""}>STARTTLS</option>
        <option value="none"${form.smtp_security === "none" ? " selected" : ""}>None</option>
      </select>
    </div>
  </div>
  <div>
    <label for="imap_username">Username</label>
    <input id="imap_username" name="imap_username" type="text" required value="${escapeHtml(form.imap_username)}"/>
  </div>
  <div>
    <label for="imap_password">Password or app password</label>
    <input id="imap_password" name="imap_password" type="password" required value=""/>
  </div>
  <div class="smtp-toggle-box stack">
    <input id="different_smtp" type="checkbox" name="different_smtp" value="1"${form.different_smtp ? " checked" : ""}/>
    <label class="toggle" for="different_smtp">Use a different SMTP login</label>
    <div class="smtp-extra">
      <div>
        <label for="smtp_username">SMTP username</label>
        <input id="smtp_username" name="smtp_username" type="text" value="${escapeHtml(form.smtp_username)}"/>
      </div>
      <div>
        <label for="smtp_password">SMTP password</label>
        <input id="smtp_password" name="smtp_password" type="password" value=""/>
      </div>
    </div>
  </div>
  <label class="toggle">
    <input type="checkbox" name="insecure_confirmed" value="1"${form.insecure_confirmed ? " checked" : ""}/>
    I understand the password may travel unencrypted when security is None
  </label>
  <div class="actions">
    <button class="btn btn-primary" type="submit" name="action" value="connect">Connect mailbox</button>
    ${
      showCancel
        ? `<button class="btn btn-secondary" type="submit" name="action" value="cancel">${COPY.cancelReturn}</button>`
        : ""
    }
  </div>
</form>
</div>
<p class="footer muted">Credentials are typed only here. They are never echoed back into this page after submit.</p>`;

  return renderPage({
    instanceName: deps.config.instanceName,
    title: "Connect mailbox",
    privacyUrl: deps.config.privacyUrl,
    body,
  });
}

function validatedRedirectOrigin(redirectUri: string): string | null {
  try {
    return new URL(redirectUri).origin;
  } catch {
    return null;
  }
}

function headers(
  deps: ConnectDeps,
  authorize: AuthorizeSession | null = null,
  setCookies: string[] = [],
): Record<string, string> {
  const formActionOrigins: string[] = [];
  if (authorize) {
    const origin = validatedRedirectOrigin(authorize.redirectUri);
    if (origin) formActionOrigins.push(origin);
  }
  const h = pageSecurityHeaders(deps.config.publicUrl, {
    formActionOrigins,
  });
  if (setCookies.length === 1) {
    h["set-cookie"] = setCookies[0]!;
  }
  return h;
}

export async function handleConnectGet(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ConnectDeps,
  authorize: AuthorizeSession | null,
): Promise<void> {
  const hmacKey = deriveHmacKey(deps.keys.primary);
  const csrf = createCsrfToken(hmacKey);
  if (!authorize) {
    // Direct /connect without OAuth still allowed for manage-like setup when open/allowlisted later via authorize.
    sendHtml(
      res,
      400,
      renderConnectHtml({
        deps,
        csrf,
        form: emptyForm(),
        mode: "invalid",
        showCancel: false,
      }),
      headers(deps, null),
    );
    return;
  }

  sendHtml(
    res,
    200,
    renderConnectHtml({
      deps,
      csrf,
      form: emptyForm(),
      mode: "form",
      showCancel: true,
    }),
    headers(deps, authorize),
  );
}

export async function handleConnectPost(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ConnectDeps,
): Promise<void> {
  const hmacKey = deriveHmacKey(deps.keys.primary);
  const cookies = parseCookies(req.headers.cookie);
  const authorize = decodeAuthorizeSession(hmacKey, cookies[AUTHORIZE_COOKIE_NAME]);
  const ip = getClientIp(req, deps.config.trustProxy);
  const limited = deps.setupLimiter.check(`setup:${ip}`);
  const csrfFresh = createCsrfToken(hmacKey);

  if (!authorize) {
    sendHtml(
      res,
      400,
      renderConnectHtml({
        deps,
        csrf: csrfFresh,
        form: emptyForm(),
        mode: "invalid",
        showCancel: false,
      }),
      headers(deps, null),
    );
    return;
  }

  if (!limited.allowed) {
    sendHtml(
      res,
      429,
      renderConnectHtml({
        deps,
        csrf: csrfFresh,
        form: emptyForm(),
        mode: "form",
        showCancel: true,
        errorHtml: `<div class="alert alert-error" role="alert">${escapeHtml(retryAfterMinutesCopy(limited.retryAfterSeconds))}</div>`,
      }),
      headers(deps, authorize),
    );
    return;
  }

  let raw: string;
  try {
    raw = (await readBody(req)).toString("utf8");
  } catch {
    sendHtml(
      res,
      400,
      renderConnectHtml({
        deps,
        csrf: csrfFresh,
        form: emptyForm(),
        mode: "form",
        showCancel: true,
        errorHtml: `<div class="alert alert-error">Could not read the form.</div>`,
      }),
      headers(deps, authorize),
    );
    return;
  }

  const fields = parseFormUrlEncoded(raw);
  if (!verifyCsrfToken(hmacKey, fields.csrf ?? "")) {
    sendHtml(
      res,
      400,
      renderConnectHtml({
        deps,
        csrf: csrfFresh,
        form: emptyForm(),
        mode: "invalid",
        showCancel: false,
      }),
      headers(deps, authorize),
    );
    return;
  }

  if (fields.action === "cancel") {
    const target = new URL(authorize.redirectUri);
    target.searchParams.set("error", "access_denied");
    if (authorize.state) target.searchParams.set("state", authorize.state);
    sendRedirect(res, target.toString(), 302, {
      ...headers(deps, authorize),
      "set-cookie": clearCookie(AUTHORIZE_COOKIE_NAME),
    });
    return;
  }

  const form = applyProviderDefaults(fields.mailbox_address ?? "", {
    mailbox_address: (fields.mailbox_address ?? "").trim(),
    imap_host: (fields.imap_host ?? "").trim(),
    imap_port: (fields.imap_port ?? "993").trim(),
    imap_security: parseSecurity(fields.imap_security, "tls"),
    smtp_host: (fields.smtp_host ?? "").trim(),
    smtp_port: (fields.smtp_port ?? "465").trim(),
    smtp_security: parseSecurity(fields.smtp_security, "tls"),
    imap_username: (fields.imap_username ?? "").trim(),
    different_smtp: fields.different_smtp === "1",
    smtp_username: (fields.smtp_username ?? "").trim(),
    insecure_confirmed: fields.insecure_confirmed === "1",
  });

  // Passwords never re-rendered; only read once here.
  const imapPassword = fields.imap_password ?? "";
  const smtpPassword = form.different_smtp
    ? (fields.smtp_password ?? "")
    : imapPassword;

  const renderError = (msg: string, failure?: ConnectionFailure) => {
    sendHtml(
      res,
      400,
      renderConnectHtml({
        deps,
        csrf: csrfFresh,
        form,
        mode: "form",
        showCancel: true,
        errorHtml: failure
          ? failureAlert(failure)
          : `<div class="alert alert-error" role="alert">${escapeHtml(msg)}</div>`,
      }),
      headers(deps, authorize),
    );
  };

  if (!form.mailbox_address || !form.imap_host || !form.smtp_host || !form.imap_username) {
    renderError("Fill in the required mailbox fields.");
    return;
  }
  if (!imapPassword || (form.different_smtp && !smtpPassword)) {
    renderError("Enter the mailbox password.");
    return;
  }

  const mailboxAllowed = await isAddressAllowed(
    deps.db,
    deps.config.accessMode,
    form.mailbox_address,
  );
  if (!mailboxAllowed) {
    renderError(COPY.allowlistRefused);
    return;
  }

  const imapLoginAllowed = await isLoginIdentityAllowed(
    deps.db,
    deps.config.accessMode,
    form.mailbox_address,
    form.imap_username,
  );
  if (!imapLoginAllowed) {
    renderError(COPY.allowlistRefused);
    return;
  }

  const effectiveSmtpUsername = form.different_smtp
    ? form.smtp_username || form.imap_username
    : form.imap_username;
  if (form.different_smtp && form.smtp_username) {
    const smtpLoginAllowed = await isLoginIdentityAllowed(
      deps.db,
      deps.config.accessMode,
      form.mailbox_address,
      form.smtp_username,
    );
    if (!smtpLoginAllowed) {
      renderError(COPY.allowlistRefused);
      return;
    }
  }

  const imapPort = Number(form.imap_port);
  const smtpPort = Number(form.smtp_port);
  if (!Number.isInteger(imapPort) || !Number.isInteger(smtpPort)) {
    renderError("Ports must be integers.");
    return;
  }

  const probe = deps.runConnectionTestFn ?? runConnectionTest;
  const testResult = await probe(
    {
      imap: {
        host: form.imap_host,
        port: imapPort,
        security: form.imap_security,
        username: form.imap_username,
        password: imapPassword,
      },
      smtp: {
        host: form.smtp_host,
        port: smtpPort,
        security: form.smtp_security,
        username: effectiveSmtpUsername,
        password: smtpPassword,
      },
      insecureConfirmed: form.insecure_confirmed,
    },
    deps.config,
    deps.log,
  );

  if (!testResult.ok) {
    renderError(testResult.failure.reason, testResult.failure);
    return;
  }

  const connection = await createConnection(deps.db, deps.keys, {
    mailboxAddress: form.mailbox_address,
    imapHost: form.imap_host,
    imapPort,
    imapSecurity: form.imap_security,
    smtpHost: form.smtp_host,
    smtpPort,
    smtpSecurity: form.smtp_security,
    imapUsername: form.imap_username,
    smtpUsername: form.different_smtp ? effectiveSmtpUsername : null,
    secret: {
      imap_password: imapPassword,
      smtp_password: form.different_smtp ? smtpPassword : null,
    },
    insecureConfirmed: form.insecure_confirmed,
  });

  const code = await createAuthorizationCode(deps.db, deps.keys, {
    clientId: authorize.clientId,
    connectionId: connection.id,
    redirectUri: authorize.redirectUri,
    codeChallenge: authorize.codeChallenge,
  });

  const target = new URL(authorize.redirectUri);
  target.searchParams.set("code", code);
  if (authorize.state) target.searchParams.set("state", authorize.state);

  deps.log.info("mailbox connected", {
    connection_id: connection.id,
    imap_host: connection.imap_host,
    smtp_host: connection.smtp_host,
  });

  sendRedirect(res, target.toString(), 302, {
    ...headers(deps, authorize),
    "set-cookie": clearCookie(AUTHORIZE_COOKIE_NAME),
  });
}

export function authorizeCookieHeader(
  value: string,
  secure: boolean,
): string {
  return setCookie(AUTHORIZE_COOKIE_NAME, value, {
    httpOnly: true,
    secure,
    sameSite: "Lax",
    path: "/",
    maxAgeSeconds: 30 * 60,
  });
}
