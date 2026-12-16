import type { IncomingMessage, ServerResponse } from "node:http";
import type { AppConfig } from "../config/types.js";
import {
  disconnectConnection,
  findByUsernameHost,
  loadMailboxSecret,
  updateConnectionSecret,
  type PublicConnection,
} from "../connections/store.js";
import { deriveHmacKey } from "../crypto/keys.js";
import type { OperatorKeyMaterial } from "../crypto/keys.js";
import type { Db } from "../db/client.js";
import type { Logger } from "../logging/logger.js";
import { testImap, testSmtp } from "../mail/connection-test.js";
import { lookupKnownProvider } from "../providers/known-providers.js";
import { createCsrfToken, verifyCsrfToken } from "../security/csrf.js";
import { pageSecurityHeaders } from "../security/headers.js";
import type { RateLimiter } from "../security/rate-limit.js";
import {
  decodeManageSession,
  encodeManageSession,
  MANAGE_COOKIE_NAME,
} from "../sessions/manage-session.js";
import {
  clearCookie,
  getClientIp,
  parseCookies,
  parseFormUrlEncoded,
  readBody,
  sendHtml,
  setCookie,
} from "../util/http.js";
import { COPY, retryAfterMinutesCopy } from "./copy.js";
import { escapeHtml, renderPage } from "./layout.js";

export type ManageDeps = {
  config: AppConfig;
  keys: OperatorKeyMaterial;
  db: Db;
  log: Logger;
  setupLimiter: RateLimiter;
  /**
   * @internal Test-only IMAP probe override.
   */
  testImapFn?: typeof testImap;
  /**
   * @internal Test-only SMTP probe override.
   */
  testSmtpFn?: typeof testSmtp;
};

function headers(
  deps: ManageDeps,
  cookie?: string,
): Record<string, string> {
  const h = pageSecurityHeaders(deps.config.publicUrl);
  if (cookie) h["set-cookie"] = cookie;
  return h;
}

function sessionCookie(value: string, secure: boolean): string {
  return setCookie(MANAGE_COOKIE_NAME, value, {
    httpOnly: true,
    secure,
    sameSite: "Strict",
    path: "/manage",
    maxAgeSeconds: 15 * 60,
  });
}

function hasSeparateSmtpPassword(c: PublicConnection): boolean {
  // Non-null smtp_username means outgoing credentials are stored separately.
  return c.smtp_username !== null;
}

function needsOutgoingPassword(c: PublicConnection): boolean {
  return c.status === "needs_reconnect" || hasSeparateSmtpPassword(c);
}

function renderSignIn(options: {
  deps: ManageDeps;
  csrf: string;
  errorHtml?: string;
  username?: string;
  imapHost?: string;
  imapPort?: string;
  imapSecurity?: string;
}): string {
  const known = lookupKnownProvider(options.username ?? "");
  const host =
    options.imapHost || known?.imap.host || "";
  const port =
    options.imapPort || String(known?.imap.port ?? 993);
  const security =
    options.imapSecurity || known?.imap.security || "tls";
  return renderPage({
    instanceName: options.deps.config.instanceName,
    title: "Manage",
    privacyUrl: options.deps.config.privacyUrl,
    body: `<p class="lede">Sign in with your mailbox username and the password the mail server accepts now.</p>
${options.errorHtml ?? ""}
<div class="panel">
<form method="post" action="/manage" class="stack" autocomplete="off">
  <input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}"/>
  <input type="hidden" name="action" value="signin"/>
  <div>
    <label for="username">Username</label>
    <input id="username" name="username" type="text" required value="${escapeHtml(options.username ?? "")}"/>
  </div>
  <div>
    <label for="password">Current mail password</label>
    <input id="password" name="password" type="password" required value=""/>
  </div>
  <div class="row three">
    <div>
      <label for="imap_host">IMAP host</label>
      <input id="imap_host" name="imap_host" type="text" required value="${escapeHtml(host)}"/>
    </div>
    <div>
      <label for="imap_port">IMAP port</label>
      <input id="imap_port" name="imap_port" type="number" required value="${escapeHtml(port)}"/>
    </div>
    <div>
      <label for="imap_security">IMAP security</label>
      <select id="imap_security" name="imap_security">
        <option value="tls"${security === "tls" ? " selected" : ""}>SSL/TLS</option>
        <option value="starttls"${security === "starttls" ? " selected" : ""}>STARTTLS</option>
        <option value="none"${security === "none" ? " selected" : ""}>None</option>
      </select>
    </div>
  </div>
  <div class="actions">
    <button class="btn btn-primary" type="submit">Sign in</button>
  </div>
</form>
</div>`,
  });
}

function outgoingPasswordForm(
  csrf: string,
  connection: PublicConnection,
  options?: { prominent?: boolean },
): string {
  const needs = connection.status === "needs_reconnect";
  const separate = hasSeparateSmtpPassword(connection);
  const heading = needs
    ? "Outgoing (SMTP) password needed"
    : separate
      ? "Update outgoing (SMTP) password"
      : "Optional: set a different outgoing (SMTP) password";
  const className =
    options?.prominent || needs ? "outgoing-box alert alert-warn" : "outgoing-box";
  return `<div class="${className} stack">
  <strong>${escapeHtml(heading)}</strong>
  <form method="post" action="/manage" class="stack" autocomplete="off">
    <input type="hidden" name="csrf" value="${escapeHtml(csrf)}"/>
    <input type="hidden" name="connection_id" value="${escapeHtml(connection.id)}"/>
    <input type="hidden" name="action" value="update_outgoing"/>
    <div>
      <label for="smtp_password_${escapeHtml(connection.id)}">Outgoing (SMTP) password</label>
      <input id="smtp_password_${escapeHtml(connection.id)}" name="smtp_password" type="password" required value=""/>
    </div>
    <div class="actions">
      <button class="btn btn-primary" type="submit">Update outgoing password</button>
    </div>
  </form>
</div>`;
}

function renderManageList(options: {
  deps: ManageDeps;
  csrf: string;
  connections: PublicConnection[];
  bannerHtml?: string;
}): string {
  const items =
    options.connections.length === 0
      ? `<p class="muted">No connections for this username and IMAP host.</p>`
      : `<ul class="list">${options.connections
          .map((c) => {
            const attention =
              c.status === "needs_reconnect"
                ? `<span class="badge badge-attention">needs attention</span>`
                : `<span class="badge">${escapeHtml(c.status)}</span>`;
            const smtpUser =
              c.smtp_username && c.smtp_username !== c.imap_username
                ? `<div class="muted">Separate SMTP username on file</div>`
                : hasSeparateSmtpPassword(c)
                  ? `<div class="muted">Separate outgoing password on file</div>`
                  : "";
            const outgoing = outgoingPasswordForm(options.csrf, c, {
              prominent: needsOutgoingPassword(c),
            });
            return `<li>
              <div><strong>${escapeHtml(c.mailbox_address)}</strong> ${attention}</div>
              <div class="muted">IMAP ${escapeHtml(c.imap_host)}:${c.imap_port} · SMTP ${escapeHtml(c.smtp_host)}:${c.smtp_port}</div>
              ${smtpUser}
              ${outgoing}
              <form method="post" action="/manage" class="actions">
                <input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}"/>
                <input type="hidden" name="connection_id" value="${escapeHtml(c.id)}"/>
                <button class="btn btn-danger" type="submit" name="action" value="disconnect">Disconnect</button>
              </form>
            </li>`;
          })
          .join("")}</ul>`;

  return renderPage({
    instanceName: options.deps.config.instanceName,
    title: "Manage",
    privacyUrl: options.deps.config.privacyUrl,
    body: `<p class="lede">Your connections for this mailbox. Passwords are never shown.</p>
${options.bannerHtml ?? ""}
<div class="panel stack">
${items}
<form method="post" action="/manage" class="actions">
  <input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}"/>
  <button class="btn btn-secondary" type="submit" name="action" value="signout">Sign out</button>
</form>
</div>`,
  });
}

export async function handleManageGet(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ManageDeps,
): Promise<void> {
  const hmacKey = deriveHmacKey(deps.keys.primary);
  const csrf = createCsrfToken(hmacKey);
  const cookies = parseCookies(req.headers.cookie);
  const session = decodeManageSession(hmacKey, cookies[MANAGE_COOKIE_NAME]);
  if (!session) {
    sendHtml(res, 200, renderSignIn({ deps, csrf }), headers(deps));
    return;
  }
  const connections = await findByUsernameHost(
    deps.db,
    session.imapUsername,
    session.imapHost,
  );
  sendHtml(
    res,
    200,
    renderManageList({ deps, csrf, connections }),
    headers(deps),
  );
}

export async function handleManagePost(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ManageDeps,
): Promise<void> {
  const hmacKey = deriveHmacKey(deps.keys.primary);
  const csrfFresh = createCsrfToken(hmacKey);
  const cookies = parseCookies(req.headers.cookie);
  const session = decodeManageSession(hmacKey, cookies[MANAGE_COOKIE_NAME]);
  const ip = getClientIp(req, deps.config.trustProxy);
  const limited = deps.setupLimiter.check(`manage:${ip}`);
  const secure = deps.config.publicUrl.protocol === "https:";
  const runImap = deps.testImapFn ?? testImap;
  const runSmtp = deps.testSmtpFn ?? testSmtp;

  if (!limited.allowed) {
    sendHtml(
      res,
      429,
      renderSignIn({
        deps,
        csrf: csrfFresh,
        errorHtml: `<div class="alert alert-error">${escapeHtml(retryAfterMinutesCopy(limited.retryAfterSeconds))}</div>`,
      }),
      headers(deps),
    );
    return;
  }

  let fields: Record<string, string>;
  try {
    fields = parseFormUrlEncoded((await readBody(req)).toString("utf8"));
  } catch {
    sendHtml(
      res,
      400,
      renderSignIn({
        deps,
        csrf: csrfFresh,
        errorHtml: `<div class="alert alert-error">Could not read the form.</div>`,
      }),
      headers(deps),
    );
    return;
  }

  if (!verifyCsrfToken(hmacKey, fields.csrf ?? "")) {
    sendHtml(
      res,
      400,
      renderSignIn({
        deps,
        csrf: csrfFresh,
        errorHtml: `<div class="alert alert-error">${COPY.invalidRequestBody}</div>`,
      }),
      headers(deps),
    );
    return;
  }

  if (fields.action === "signout") {
    sendHtml(
      res,
      200,
      renderSignIn({ deps, csrf: csrfFresh }),
      headers(deps, clearCookie(MANAGE_COOKIE_NAME, "/manage")),
    );
    return;
  }

  if (fields.action === "disconnect") {
    if (!session) {
      sendHtml(res, 401, renderSignIn({ deps, csrf: csrfFresh }), headers(deps));
      return;
    }
    const connectionId = fields.connection_id ?? "";
    const owned = await findByUsernameHost(
      deps.db,
      session.imapUsername,
      session.imapHost,
    );
    if (!owned.some((c) => c.id === connectionId)) {
      sendHtml(
        res,
        403,
        renderManageList({
          deps,
          csrf: csrfFresh,
          connections: owned,
          bannerHtml: `<div class="alert alert-error">That connection is not in this session.</div>`,
        }),
        headers(deps),
      );
      return;
    }
    await disconnectConnection(deps.db, connectionId);
    const remaining = await findByUsernameHost(
      deps.db,
      session.imapUsername,
      session.imapHost,
    );
    sendHtml(
      res,
      200,
      renderManageList({
        deps,
        csrf: csrfFresh,
        connections: remaining,
        bannerHtml: `<div class="alert alert-ok">Disconnected. Stored credentials and tokens for that connection were removed.</div>`,
      }),
      headers(deps),
    );
    return;
  }

  if (fields.action === "update_outgoing") {
    if (!session) {
      sendHtml(res, 401, renderSignIn({ deps, csrf: csrfFresh }), headers(deps));
      return;
    }
    const connectionId = fields.connection_id ?? "";
    const owned = await findByUsernameHost(
      deps.db,
      session.imapUsername,
      session.imapHost,
    );
    const conn = owned.find((c) => c.id === connectionId);
    if (!conn) {
      sendHtml(
        res,
        403,
        renderManageList({
          deps,
          csrf: csrfFresh,
          connections: owned,
          bannerHtml: `<div class="alert alert-error">That connection is not in this session.</div>`,
        }),
        headers(deps),
      );
      return;
    }

    const smtpPassword = fields.smtp_password ?? "";
    if (!smtpPassword) {
      sendHtml(
        res,
        400,
        renderManageList({
          deps,
          csrf: csrfFresh,
          connections: owned,
          bannerHtml: `<div class="alert alert-error">Enter the outgoing (SMTP) password.</div>`,
        }),
        headers(deps),
      );
      return;
    }

    const existingSecret = await loadMailboxSecret(
      deps.db,
      deps.keys,
      conn.id,
    );
    if (!existingSecret) {
      sendHtml(
        res,
        400,
        renderManageList({
          deps,
          csrf: csrfFresh,
          connections: owned,
          bannerHtml: `<div class="alert alert-error">Could not load this connection.</div>`,
        }),
        headers(deps),
      );
      return;
    }

    const smtpUser = conn.smtp_username ?? conn.imap_username;
    const smtpResult = await runSmtp(
      {
        host: conn.smtp_host,
        port: conn.smtp_port,
        security: conn.smtp_security,
        username: smtpUser,
        password: smtpPassword,
      },
      deps.config,
      deps.log,
    );

    if (!smtpResult.ok) {
      sendHtml(
        res,
        400,
        renderManageList({
          deps,
          csrf: csrfFresh,
          connections: owned,
          bannerHtml: `<div class="alert alert-error">Outgoing (SMTP) failed: ${escapeHtml(smtpResult.reason)}. ${escapeHtml(smtpResult.hint)}</div>`,
        }),
        headers(deps),
      );
      return;
    }

    const wasShared = !conn.smtp_username;
    const becomesSeparate =
      wasShared && smtpPassword !== existingSecret.imap_password;
    const nextSmtpUsername = wasShared
      ? becomesSeparate
        ? conn.imap_username
        : null
      : conn.smtp_username;
    const nextSmtpPassword = nextSmtpUsername ? smtpPassword : null;

    await updateConnectionSecret(
      deps.db,
      deps.keys,
      conn.id,
      {
        imap_password: existingSecret.imap_password,
        smtp_password: nextSmtpPassword,
      },
      "active",
      { smtpUsername: nextSmtpUsername },
    );

    const refreshed = await findByUsernameHost(
      deps.db,
      session.imapUsername,
      session.imapHost,
    );
    sendHtml(
      res,
      200,
      renderManageList({
        deps,
        csrf: csrfFresh,
        connections: refreshed,
        bannerHtml: `<div class="alert alert-ok">${COPY.reconnected}. Outgoing password updated. Grok Bot can reach this mailbox again.</div>`,
      }),
      headers(deps),
    );
    return;
  }

  // Sign-in (and reconnect) path.
  const username = (fields.username ?? "").trim();
  const password = fields.password ?? "";
  const imapHost = (fields.imap_host ?? "").trim();
  const imapPort = Number(fields.imap_port ?? "993");
  const imapSecurity =
    fields.imap_security === "starttls" || fields.imap_security === "none"
      ? fields.imap_security
      : "tls";

  if (!username || !password || !imapHost || !Number.isInteger(imapPort)) {
    sendHtml(
      res,
      400,
      renderSignIn({
        deps,
        csrf: csrfFresh,
        username,
        imapHost,
        errorHtml: `<div class="alert alert-error">Enter username, password, and IMAP host.</div>`,
      }),
      headers(deps),
    );
    return;
  }

  // Live IMAP check before revealing whether connections exist (DN-2).
  const imapResult = await runImap(
    {
      host: imapHost,
      port: imapPort,
      security: imapSecurity,
      username,
      password,
    },
    deps.config,
    deps.log,
  );
  if (!imapResult.ok) {
    sendHtml(
      res,
      401,
      renderSignIn({
        deps,
        csrf: csrfFresh,
        username,
        imapHost,
        imapPort: String(imapPort),
        imapSecurity,
        errorHtml: `<div class="alert alert-error">${escapeHtml(imapResult.reason)}. ${escapeHtml(imapResult.hint)}</div>`,
      }),
      headers(deps),
    );
    return;
  }

  const matching = await findByUsernameHost(deps.db, username, imapHost);
  let reconnected = 0;
  let needsOutgoing = 0;

  for (const conn of matching) {
    const existingSecret = await loadMailboxSecret(deps.db, deps.keys, conn.id);
    const separateSmtp = Boolean(conn.smtp_username);
    const smtpUser = conn.smtp_username ?? conn.imap_username;
    const smtpPass = separateSmtp
      ? (existingSecret?.smtp_password ?? password)
      : password;

    const smtpResult = await runSmtp(
      {
        host: conn.smtp_host,
        port: conn.smtp_port,
        security: conn.smtp_security,
        username: smtpUser,
        password: smtpPass,
      },
      deps.config,
      deps.log,
    );

    if (smtpResult.ok) {
      await updateConnectionSecret(
        deps.db,
        deps.keys,
        conn.id,
        {
          imap_password: password,
          smtp_password: separateSmtp ? smtpPass : null,
        },
        "active",
      );
      reconnected += 1;
    } else {
      await updateConnectionSecret(
        deps.db,
        deps.keys,
        conn.id,
        {
          imap_password: password,
          smtp_password: separateSmtp
            ? (existingSecret?.smtp_password ?? null)
            : null,
        },
        "needs_reconnect",
      );
      needsOutgoing += 1;
    }
  }

  const refreshed = await findByUsernameHost(deps.db, username, imapHost);
  let banner = "";
  if (matching.length === 0) {
    banner = `<div class="alert alert-ok">Signed in. No saved connections for this username and host yet.</div>`;
  } else if (needsOutgoing === 0) {
    banner = `<div class="alert alert-ok">${COPY.reconnected}. Grok Bot can reach this mailbox again.</div>`;
  } else {
    banner = `<div class="alert alert-warn">${reconnected} connection reconnected. ${needsOutgoing} still needs its outgoing password. ${COPY.incomingReconnectedOutgoingNeedsUpdate}</div>`;
  }

  const cookie = sessionCookie(
    encodeManageSession(hmacKey, { imapUsername: username, imapHost }),
    secure,
  );
  sendHtml(
    res,
    200,
    renderManageList({
      deps,
      csrf: csrfFresh,
      connections: refreshed,
      bannerHtml: banner,
    }),
    headers(deps, cookie),
  );
}
