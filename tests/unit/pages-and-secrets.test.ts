import { createHash, randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import {
  addAllowlistEntry,
  isAddressAllowed,
} from "../../src/access/allowlist.js";
import {
  createConnection,
  disconnectConnection,
  getConnection,
  loadMailboxSecret,
  setConnectionStatus,
} from "../../src/connections/store.js";
import {
  createAuthorizationCode,
  exchangeAuthorizationCode,
  verifyAccessToken,
} from "../../src/oauth/tokens.js";
import { startTestApp, type TestApp } from "../helpers/test-app.js";

const apps: TestApp[] = [];

afterEach(async () => {
  while (apps.length) {
    const app = apps.pop();
    if (app) await app.close();
  }
});

describe("pages, secrets, disconnect", () => {
  it("AC-1.4/AC-2.3: connect page never echoes passwords; CSP has no external sources", async () => {
    const app = await startTestApp({ accessMode: "open" });
    apps.push(app);
    const htmlRes = await fetch(`${app.baseUrl}/connect`);
    // Without authorize session → invalid request page
    const html = await htmlRes.text();
    expect(html).toContain("You can close this page.");
    expect(html.toLowerCase()).not.toContain("http://fonts");
    expect(html.toLowerCase()).not.toContain("https://cdn");
    expect(html).not.toContain("<script src=");
    const csp = htmlRes.headers.get("content-security-policy") ?? "";
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
  });

  it("AC-1.5: connect form includes different SMTP login toggle fields", async () => {
    const app = await startTestApp({ accessMode: "open" });
    apps.push(app);

    // Drive authorize to land on /connect form
    const reg = await fetch(`${app.baseUrl}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        redirect_uris: ["http://127.0.0.1:9999/cb"],
      }),
    });
    const clientId = String(((await reg.json()) as { client_id: string }).client_id);
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const authorizeUrl = new URL("/oauth/authorize", app.baseUrl);
    authorizeUrl.searchParams.set("response_type", "code");
    authorizeUrl.searchParams.set("client_id", clientId);
    authorizeUrl.searchParams.set("redirect_uri", "http://127.0.0.1:9999/cb");
    authorizeUrl.searchParams.set("code_challenge", challenge);
    authorizeUrl.searchParams.set("code_challenge_method", "S256");
    authorizeUrl.searchParams.set("state", "synthetic-state");

    const authRes = await fetch(authorizeUrl, { redirect: "manual" });
    expect([302, 303]).toContain(authRes.status);
    const cookie = authRes.headers.get("set-cookie") ?? "";
    const connectRes = await fetch(`${app.baseUrl}/connect`, {
      headers: { cookie: cookie.split(";")[0]! },
    });
    const page = await connectRes.text();
    expect(page).toContain("Use a different SMTP login");
    expect(page).toContain('name="different_smtp"');
    expect(page).toContain('name="smtp_password"');
    expect(page).toContain('name="imap_password"');
    // Password inputs must be empty (never echoed).
    expect(page).toMatch(/name="imap_password"[^>]*value=""/);
    expect(page).toMatch(/name="smtp_password"[^>]*value=""/);
  });

  it("AC-1.1/allowlist: empty allowlist refuses unauthorized addresses", async () => {
    const app = await startTestApp({ accessMode: "allowlist" });
    apps.push(app);
    // No entries yet.
    expect(
      await isAddressAllowed(app.db, "allowlist", "anyone@example.test"),
    ).toBe(false);
    await addAllowlistEntry(app.db, "domain:example.test");
    expect(
      await isAddressAllowed(app.db, "allowlist", "anyone@example.test"),
    ).toBe(true);
  });

  it("AC-2.4: disconnect deletes credentials and refuses later calls", async () => {
    const app = await startTestApp({ accessMode: "open" });
    apps.push(app);
    const redirectUri = "http://127.0.0.1:9999/cb";
    const reg = await fetch(`${app.baseUrl}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: [redirectUri] }),
    });
    const clientId = String(((await reg.json()) as { client_id: string }).client_id);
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
      secret: { imap_password: "secret-to-delete", smtp_password: null },
      insecureConfirmed: false,
    });
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const code = await createAuthorizationCode(app.db, app.keys, {
      clientId,
      connectionId: conn.id,
      redirectUri,
      codeChallenge: challenge,
    });
    const tokens = await exchangeAuthorizationCode(app.db, app.keys, app.config, {
      clientId,
      code,
      redirectUri,
      codeVerifier: verifier,
    });

    expect(await loadMailboxSecret(app.db, app.keys, conn.id)).not.toBeNull();
    await disconnectConnection(app.db, conn.id);
    expect(await getConnection(app.db, conn.id)).toBeNull();
    expect(await loadMailboxSecret(app.db, app.keys, conn.id)).toBeNull();
    expect(await verifyAccessToken(app.db, app.keys, tokens.access_token)).toBeNull();

    const mcp = await fetch(`${app.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${tokens.access_token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    expect(mcp.status).toBe(401);
  });

  it("AC-2.5: needs_reconnect surfaces please reconnect via mail_connection_info", async () => {
    const app = await startTestApp({ accessMode: "open" });
    apps.push(app);
    const redirectUri = "http://127.0.0.1:9999/cb";
    const reg = await fetch(`${app.baseUrl}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: [redirectUri] }),
    });
    const clientId = String(((await reg.json()) as { client_id: string }).client_id);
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
      secret: { imap_password: "old-pass", smtp_password: null },
      insecureConfirmed: false,
    });
    await setConnectionStatus(app.db, conn.id, "needs_reconnect");

    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const code = await createAuthorizationCode(app.db, app.keys, {
      clientId,
      connectionId: conn.id,
      redirectUri,
      codeChallenge: challenge,
    });
    const tokens = await exchangeAuthorizationCode(app.db, app.keys, app.config, {
      clientId,
      code,
      redirectUri,
      codeVerifier: verifier,
    });

    const mcp = await fetch(`${app.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${tokens.access_token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "mail_connection_info", arguments: {} },
      }),
    });
    const json = (await mcp.json()) as {
      result: { isError?: boolean; content: Array<{ text: string }> };
    };
    expect(json.result.isError).toBe(true);
    expect(json.result.content[0]!.text).toContain("please reconnect");
    expect(json.result.content[0]!.text).toContain("/manage");
    expect(json.result.content[0]!.text).not.toContain("old-pass");
  });
});
