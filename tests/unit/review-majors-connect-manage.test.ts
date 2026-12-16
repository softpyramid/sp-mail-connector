import { createHash, randomBytes } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { addAllowlistEntry } from "../../src/access/allowlist.js";
import {
  createConnection,
  getConnection,
  loadMailboxSecret,
  setConnectionStatus,
} from "../../src/connections/store.js";
import { pageSecurityHeaders } from "../../src/security/headers.js";
import { encodeManageSession, MANAGE_COOKIE_NAME } from "../../src/sessions/manage-session.js";
import { deriveHmacKey } from "../../src/crypto/keys.js";
import { setCookie } from "../../src/util/http.js";
import { startTestApp, type TestApp } from "../helpers/test-app.js";

const apps: TestApp[] = [];

afterEach(async () => {
  while (apps.length) {
    const app = apps.pop();
    if (app) await app.close();
  }
});

function firstCookie(setCookieHeader: string | null): string {
  if (!setCookieHeader) return "";
  return setCookieHeader.split(";")[0] ?? "";
}

async function beginConnectSession(
  app: TestApp,
  redirectUri = "http://127.0.0.1:9999/cb",
): Promise<{ cookie: string; clientId: string; redirectUri: string }> {
  const reg = await fetch(`${app.baseUrl}/oauth/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [redirectUri] }),
  });
  expect(reg.status).toBe(201);
  const clientId = String(((await reg.json()) as { client_id: string }).client_id);
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const authorizeUrl = new URL("/oauth/authorize", app.baseUrl);
  authorizeUrl.searchParams.set("response_type", "code");
  authorizeUrl.searchParams.set("client_id", clientId);
  authorizeUrl.searchParams.set("redirect_uri", redirectUri);
  authorizeUrl.searchParams.set("code_challenge", challenge);
  authorizeUrl.searchParams.set("code_challenge_method", "S256");
  authorizeUrl.searchParams.set("state", "synthetic-state");
  const authRes = await fetch(authorizeUrl, { redirect: "manual" });
  expect([302, 303]).toContain(authRes.status);
  return {
    cookie: firstCookie(authRes.headers.get("set-cookie")),
    clientId,
    redirectUri,
  };
}

function csrfFromHtml(html: string): string {
  const match = /name="csrf" value="([^"]+)"/.exec(html);
  expect(match?.[1]).toBeTruthy();
  return match![1]!;
}

function okProbeResult(protocol: "imap" | "smtp", host: string, port: number) {
  return {
    ok: true as const,
    protocol,
    host,
    port,
  };
}

function failProbeResult(
  protocol: "imap" | "smtp",
  host: string,
  port: number,
  reason = "wrong username or password",
) {
  return {
    ok: false as const,
    protocol,
    host,
    port,
    reason,
    hint: "Check the username and password.",
  };
}

describe("M1 CSP form-action includes validated redirect origin", () => {
  it("pageSecurityHeaders keeps manage-style form-action self by default", () => {
    const headers = pageSecurityHeaders(new URL("https://mail.example.test"));
    const csp = headers["content-security-policy"] ?? "";
    expect(csp).toContain("form-action 'self'");
    expect(csp).not.toContain("http://evil.example");
  });

  it("pageSecurityHeaders adds only safe validated origins", () => {
    const headers = pageSecurityHeaders(new URL("https://mail.example.test"), {
      formActionOrigins: [
        "http://127.0.0.1:9999",
        "http://evil.example; script-src *",
        "not a url",
      ],
    });
    const csp = headers["content-security-policy"] ?? "";
    expect(csp).toContain("form-action 'self' http://127.0.0.1:9999");
    expect(csp).not.toContain("evil.example");
    expect(csp).not.toContain("script-src");
  });

  it("GET /connect CSP includes redirect_uri origin; /manage stays self-only", async () => {
    const app = await startTestApp({ accessMode: "open" });
    apps.push(app);
    const redirectUri = "http://127.0.0.1:9999/cb";
    const { cookie } = await beginConnectSession(app, redirectUri);

    const connectRes = await fetch(`${app.baseUrl}/connect`, {
      headers: { cookie },
    });
    expect(connectRes.status).toBe(200);
    const connectCsp = connectRes.headers.get("content-security-policy") ?? "";
    expect(connectCsp).toContain("form-action 'self' http://127.0.0.1:9999");
    expect(connectCsp).not.toContain("http://attacker.example");

    const manageRes = await fetch(`${app.baseUrl}/manage`);
    const manageCsp = manageRes.headers.get("content-security-policy") ?? "";
    expect(manageCsp).toMatch(/form-action 'self'(;|$)/);
    expect(manageCsp).not.toContain("127.0.0.1:9999");
  });

  it("POST /connect error re-render CSP still includes redirect_uri origin", async () => {
    const probe = vi.fn(async () => {
      throw new Error("connection test must not run");
    });
    const app = await startTestApp({
      accessMode: "allowlist",
      probes: { runConnectionTestFn: probe as never },
    });
    apps.push(app);
    await addAllowlistEntry(app.db, "user@example.test");
    const { cookie } = await beginConnectSession(app);
    const page = await (await fetch(`${app.baseUrl}/connect`, { headers: { cookie } })).text();
    const csrf = csrfFromHtml(page);

    const submitted = await fetch(`${app.baseUrl}/connect`, {
      method: "POST",
      headers: {
        cookie,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        csrf,
        action: "connect",
        mailbox_address: "user@example.test",
        imap_host: "imap.example.test",
        imap_port: "993",
        imap_security: "tls",
        smtp_host: "smtp.example.test",
        smtp_port: "465",
        smtp_security: "tls",
        imap_username: "outsider@other.test",
        imap_password: "synthetic-pass",
      }).toString(),
      redirect: "manual",
    });
    expect(submitted.status).toBe(400);
    const csp = submitted.headers.get("content-security-policy") ?? "";
    expect(csp).toContain("form-action 'self' http://127.0.0.1:9999");
    expect(probe).not.toHaveBeenCalled();
  });
});

describe("M2 allowlist covers mailbox and login identities", () => {
  it("refuses allowed mailbox_address with foreign imap_username before probing", async () => {
    const probe = vi.fn(async () => okProbeResult("imap", "imap.example.test", 993));
    const app = await startTestApp({
      accessMode: "allowlist",
      probes: { runConnectionTestFn: probe as never },
    });
    apps.push(app);
    await addAllowlistEntry(app.db, "user@example.test");
    const { cookie } = await beginConnectSession(app);
    const csrf = csrfFromHtml(
      await (await fetch(`${app.baseUrl}/connect`, { headers: { cookie } })).text(),
    );

    const submitted = await fetch(`${app.baseUrl}/connect`, {
      method: "POST",
      headers: {
        cookie,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        csrf,
        action: "connect",
        mailbox_address: "user@example.test",
        imap_host: "imap.example.test",
        imap_port: "993",
        imap_security: "tls",
        smtp_host: "smtp.example.test",
        smtp_port: "465",
        smtp_security: "tls",
        imap_username: "outsider@other.test",
        imap_password: "synthetic-pass",
      }).toString(),
      redirect: "manual",
    });
    expect(submitted.status).toBe(400);
    const html = await submitted.text();
    expect(html).toContain("only accepts addresses its operator has allowed");
    expect(probe).not.toHaveBeenCalled();
    expect(await getConnection(app.db, "unused")).toBeNull();
  });

  it("refuses domain-allowlisted mailbox with foreign imap_username", async () => {
    const probe = vi.fn(async () => okProbeResult("imap", "imap.example.test", 993));
    const app = await startTestApp({
      accessMode: "allowlist",
      probes: { runConnectionTestFn: probe as never },
    });
    apps.push(app);
    await addAllowlistEntry(app.db, "domain:example.test");
    const { cookie } = await beginConnectSession(app);
    const csrf = csrfFromHtml(
      await (await fetch(`${app.baseUrl}/connect`, { headers: { cookie } })).text(),
    );

    const submitted = await fetch(`${app.baseUrl}/connect`, {
      method: "POST",
      headers: {
        cookie,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        csrf,
        action: "connect",
        mailbox_address: "user@example.test",
        imap_host: "imap.example.test",
        imap_port: "993",
        imap_security: "tls",
        smtp_host: "smtp.example.test",
        smtp_port: "465",
        smtp_security: "tls",
        imap_username: "outsider@other.test",
        imap_password: "synthetic-pass",
      }).toString(),
      redirect: "manual",
    });
    expect(submitted.status).toBe(400);
    expect(probe).not.toHaveBeenCalled();
  });

  it("refuses foreign separate smtp_username", async () => {
    const probe = vi.fn(async () => okProbeResult("imap", "imap.example.test", 993));
    const app = await startTestApp({
      accessMode: "allowlist",
      probes: { runConnectionTestFn: probe as never },
    });
    apps.push(app);
    await addAllowlistEntry(app.db, "user@example.test");
    const { cookie } = await beginConnectSession(app);
    const csrf = csrfFromHtml(
      await (await fetch(`${app.baseUrl}/connect`, { headers: { cookie } })).text(),
    );

    const submitted = await fetch(`${app.baseUrl}/connect`, {
      method: "POST",
      headers: {
        cookie,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        csrf,
        action: "connect",
        mailbox_address: "user@example.test",
        imap_host: "imap.example.test",
        imap_port: "993",
        imap_security: "tls",
        smtp_host: "smtp.example.test",
        smtp_port: "465",
        smtp_security: "tls",
        imap_username: "user@example.test",
        imap_password: "synthetic-pass",
        different_smtp: "1",
        smtp_username: "outsider@other.test",
        smtp_password: "smtp-pass",
      }).toString(),
      redirect: "manual",
    });
    expect(submitted.status).toBe(400);
    expect(probe).not.toHaveBeenCalled();
  });

  it("refuses local-part imap_username that does not match mailbox local-part", async () => {
    const probe = vi.fn(async () => okProbeResult("imap", "imap.example.test", 993));
    const app = await startTestApp({
      accessMode: "allowlist",
      probes: { runConnectionTestFn: probe as never },
    });
    apps.push(app);
    await addAllowlistEntry(app.db, "user@example.test");
    const { cookie } = await beginConnectSession(app);
    const csrf = csrfFromHtml(
      await (await fetch(`${app.baseUrl}/connect`, { headers: { cookie } })).text(),
    );

    const submitted = await fetch(`${app.baseUrl}/connect`, {
      method: "POST",
      headers: {
        cookie,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        csrf,
        action: "connect",
        mailbox_address: "user@example.test",
        imap_host: "imap.example.test",
        imap_port: "993",
        imap_security: "tls",
        smtp_host: "smtp.example.test",
        smtp_port: "465",
        smtp_security: "tls",
        imap_username: "foreign",
        imap_password: "synthetic-pass",
      }).toString(),
      redirect: "manual",
    });
    expect(submitted.status).toBe(400);
    expect(probe).not.toHaveBeenCalled();
  });

  it("allows matching mailbox and login identities and probes once", async () => {
    const probe = vi.fn(async () => ({
      ok: true as const,
      imap: okProbeResult("imap", "imap.example.test", 993),
      smtp: okProbeResult("smtp", "smtp.example.test", 465),
      insecureConfirmationRequired: false,
    }));
    const app = await startTestApp({
      accessMode: "allowlist",
      probes: { runConnectionTestFn: probe as never },
    });
    apps.push(app);
    await addAllowlistEntry(app.db, "user@example.test");
    const { cookie } = await beginConnectSession(app);
    const csrf = csrfFromHtml(
      await (await fetch(`${app.baseUrl}/connect`, { headers: { cookie } })).text(),
    );

    const submitted = await fetch(`${app.baseUrl}/connect`, {
      method: "POST",
      headers: {
        cookie,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        csrf,
        action: "connect",
        mailbox_address: "user@example.test",
        imap_host: "imap.example.test",
        imap_port: "993",
        imap_security: "tls",
        smtp_host: "smtp.example.test",
        smtp_port: "465",
        smtp_security: "tls",
        imap_username: "user@example.test",
        imap_password: "synthetic-pass",
      }).toString(),
      redirect: "manual",
    });
    expect([302, 303]).toContain(submitted.status);
    expect(probe).toHaveBeenCalledTimes(1);
    const location = submitted.headers.get("location") ?? "";
    expect(location.startsWith("http://127.0.0.1:9999/cb")).toBe(true);
    expect(location.toLowerCase()).not.toContain("synthetic-pass");
  });
});

describe("M3 /manage outgoing SMTP password", () => {
  async function seededManageSession(app: TestApp, username: string, host: string): Promise<string> {
    const hmacKey = deriveHmacKey(app.keys.primary);
    const value = encodeManageSession(hmacKey, {
      imapUsername: username,
      imapHost: host,
    });
    return setCookie(MANAGE_COOKIE_NAME, value, {
      httpOnly: true,
      secure: false,
      sameSite: "Strict",
      path: "/manage",
      maxAgeSeconds: 900,
    }).split(";")[0]!;
  }

  it("updates outgoing password after live SMTP pass and clears needs_reconnect", async () => {
    const testSmtpFn = vi.fn(async (input: { password: string }) => {
      if (input.password === "smtp-good") {
        return okProbeResult("smtp", "smtp.example.test", 465);
      }
      return failProbeResult("smtp", "smtp.example.test", 465);
    });
    const app = await startTestApp({
      accessMode: "open",
      probes: { testSmtpFn: testSmtpFn as never },
    });
    apps.push(app);

    const conn = await createConnection(app.db, app.keys, {
      mailboxAddress: "user@example.test",
      imapHost: "imap.example.test",
      imapPort: 993,
      imapSecurity: "tls",
      smtpHost: "smtp.example.test",
      smtpPort: 465,
      smtpSecurity: "tls",
      imapUsername: "user@example.test",
      smtpUsername: "smtp-user@example.test",
      secret: { imap_password: "imap-pass", smtp_password: "smtp-old" },
      insecureConfirmed: false,
    });
    await setConnectionStatus(app.db, conn.id, "needs_reconnect");

    const cookie = await seededManageSession(
      app,
      "user@example.test",
      "imap.example.test",
    );
    const manageGet = await fetch(`${app.baseUrl}/manage`, { headers: { cookie } });
    const page = await manageGet.text();
    expect(page).toContain("Outgoing (SMTP) password needed");
    expect(page).toContain('name="smtp_password"');
    expect(page).toMatch(/name="smtp_password"[^>]*value=""/);
    expect(page).not.toContain("smtp-old");
    const csrf = csrfFromHtml(page);

    const updated = await fetch(`${app.baseUrl}/manage`, {
      method: "POST",
      headers: {
        cookie,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        csrf,
        action: "update_outgoing",
        connection_id: conn.id,
        smtp_password: "smtp-good",
      }).toString(),
    });
    const updatedHtml = await updated.text();
    expect(updated.status).toBe(200);
    expect(updatedHtml).toContain("Outgoing password updated");
    expect(updatedHtml).not.toContain("smtp-good");
    expect(updatedHtml).toContain('name="smtp_password"');
    expect(updatedHtml).toMatch(/name="smtp_password"[^>]*value=""/);
    expect(testSmtpFn).toHaveBeenCalled();

    const refreshed = await getConnection(app.db, conn.id);
    expect(refreshed?.status).toBe("active");
    const secret = await loadMailboxSecret(app.db, app.keys, conn.id);
    expect(secret?.smtp_password).toBe("smtp-good");
    expect(secret?.imap_password).toBe("imap-pass");
  });

  it("refuses failed SMTP outgoing update and keeps needs_reconnect", async () => {
    const testSmtpFn = vi.fn(async () =>
      failProbeResult("smtp", "smtp.example.test", 465),
    );
    const app = await startTestApp({
      accessMode: "open",
      probes: { testSmtpFn: testSmtpFn as never },
    });
    apps.push(app);

    const conn = await createConnection(app.db, app.keys, {
      mailboxAddress: "user@example.test",
      imapHost: "imap.example.test",
      imapPort: 993,
      imapSecurity: "tls",
      smtpHost: "smtp.example.test",
      smtpPort: 465,
      smtpSecurity: "tls",
      imapUsername: "user@example.test",
      smtpUsername: "smtp-user@example.test",
      secret: { imap_password: "imap-pass", smtp_password: "smtp-old" },
      insecureConfirmed: false,
    });
    await setConnectionStatus(app.db, conn.id, "needs_reconnect");

    const cookie = await seededManageSession(
      app,
      "user@example.test",
      "imap.example.test",
    );
    const csrf = csrfFromHtml(
      await (await fetch(`${app.baseUrl}/manage`, { headers: { cookie } })).text(),
    );

    const updated = await fetch(`${app.baseUrl}/manage`, {
      method: "POST",
      headers: {
        cookie,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        csrf,
        action: "update_outgoing",
        connection_id: conn.id,
        smtp_password: "smtp-bad",
      }).toString(),
    });
    expect(updated.status).toBe(400);
    const html = await updated.text();
    expect(html).toContain("Outgoing (SMTP) failed");
    expect(html).not.toContain("smtp-bad");
    expect(html).toContain("needs attention");

    const refreshed = await getConnection(app.db, conn.id);
    expect(refreshed?.status).toBe("needs_reconnect");
    const secret = await loadMailboxSecret(app.db, app.keys, conn.id);
    expect(secret?.smtp_password).toBe("smtp-old");
  });

  it("shared login voluntary different outgoing password becomes separate SMTP secret", async () => {
    const testSmtpFn = vi.fn(async () =>
      okProbeResult("smtp", "smtp.example.test", 465),
    );
    const app = await startTestApp({
      accessMode: "open",
      probes: { testSmtpFn: testSmtpFn as never },
    });
    apps.push(app);

    const conn = await createConnection(app.db, app.keys, {
      mailboxAddress: "user@example.test",
      imapHost: "imap.example.test",
      imapPort: 993,
      imapSecurity: "tls",
      smtpHost: "smtp.example.test",
      smtpPort: 465,
      smtpSecurity: "tls",
      imapUsername: "user@example.test",
      smtpUsername: null,
      secret: { imap_password: "shared-pass", smtp_password: null },
      insecureConfirmed: false,
    });

    const cookie = await seededManageSession(
      app,
      "user@example.test",
      "imap.example.test",
    );
    const page = await (
      await fetch(`${app.baseUrl}/manage`, { headers: { cookie } })
    ).text();
    expect(page).toContain("Optional: set a different outgoing (SMTP) password");
    const csrf = csrfFromHtml(page);

    const updated = await fetch(`${app.baseUrl}/manage`, {
      method: "POST",
      headers: {
        cookie,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        csrf,
        action: "update_outgoing",
        connection_id: conn.id,
        smtp_password: "outgoing-only-pass",
      }).toString(),
    });
    expect(updated.status).toBe(200);
    const html = await updated.text();
    expect(html).not.toContain("outgoing-only-pass");
    expect(html).toContain("Separate outgoing password on file");

    const refreshed = await getConnection(app.db, conn.id);
    expect(refreshed?.status).toBe("active");
    expect(refreshed?.smtp_username).toBe("user@example.test");
    const secret = await loadMailboxSecret(app.db, app.keys, conn.id);
    expect(secret?.imap_password).toBe("shared-pass");
    expect(secret?.smtp_password).toBe("outgoing-only-pass");
  });
});
