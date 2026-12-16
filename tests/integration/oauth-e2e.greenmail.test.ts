/**
 * AC-3.2 scripted MCP OAuth client against GreenMail:
 * discovery → DCR → PKCE authorize via /connect → token → MCP → refresh → revoke → 401
 */
import { createHash, randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { addAllowlistEntry } from "../../src/access/allowlist.js";
import { startTestApp, type TestApp } from "../helpers/test-app.js";

const greenmailHost = process.env.TEST_MAIL_HOST;
const run = Boolean(greenmailHost);

function pkce(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString("base64url");
  return {
    verifier,
    challenge: createHash("sha256").update(verifier).digest("base64url"),
  };
}

function firstCookie(setCookie: string | null): string {
  if (!setCookie) return "";
  return setCookie.split(";")[0] ?? "";
}

describe.runIf(run)("AC-3.2 OAuth MCP E2E with GreenMail", () => {
  let app: TestApp;

  beforeAll(async () => {
    if (!greenmailHost) {
      throw new Error("TEST_MAIL_HOST is required for GreenMail OAuth E2E.");
    }
    app = await startTestApp({
      accessMode: "allowlist",
      mailHostAllowlist: greenmailHost,
      mailExtraPorts: "3025,3143,3465,3993",
    });
    await addAllowlistEntry(app.db, "user@example.test");
  });

  afterAll(async () => {
    await app.close();
  });

  it("completes discovery, DCR, /connect PKCE, token, MCP, refresh, revoke", async () => {
    const redirectUri = "http://127.0.0.1:9999/cb";
    const { verifier, challenge } = pkce();

    const pr = await fetch(`${app.baseUrl}/.well-known/oauth-protected-resource`);
    expect(pr.status).toBe(200);
    const as = await fetch(`${app.baseUrl}/.well-known/oauth-authorization-server`);
    expect(as.status).toBe(200);

    const reg = await fetch(`${app.baseUrl}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "scripted-mcp-client",
        redirect_uris: [redirectUri],
      }),
    });
    expect(reg.status).toBe(201);
    const clientId = String(((await reg.json()) as { client_id: string }).client_id);

    const authorizeUrl = new URL("/oauth/authorize", app.baseUrl);
    authorizeUrl.searchParams.set("response_type", "code");
    authorizeUrl.searchParams.set("client_id", clientId);
    authorizeUrl.searchParams.set("redirect_uri", redirectUri);
    authorizeUrl.searchParams.set("code_challenge", challenge);
    authorizeUrl.searchParams.set("code_challenge_method", "S256");
    authorizeUrl.searchParams.set("state", "ci-state");

    const authz = await fetch(authorizeUrl, { redirect: "manual" });
    expect(authz.status).toBe(302);
    const cookie = firstCookie(authz.headers.get("set-cookie"));
    expect(cookie).toContain("sp_oauth_authz=");

    const connectPage = await fetch(`${app.baseUrl}/connect`, {
      headers: { cookie },
    });
    const html = await connectPage.text();
    expect(html).toContain('name="csrf"');
    const csrf = /name="csrf" value="([^"]+)"/.exec(html)?.[1];
    expect(csrf).toBeTruthy();

    const imapPort = Number(process.env.TEST_IMAP_PLAIN_PORT ?? "3143");
    const smtpPort = Number(process.env.TEST_SMTP_PLAIN_PORT ?? "3025");
    const form = new URLSearchParams({
      csrf: csrf!,
      action: "connect",
      mailbox_address: "user@example.test",
      imap_host: greenmailHost!,
      imap_port: String(imapPort),
      imap_security: "none",
      smtp_host: greenmailHost!,
      smtp_port: String(smtpPort),
      smtp_security: "none",
      imap_username: "user@example.test",
      imap_password: "password-example-test",
      insecure_confirmed: "1",
    });

    const submitted = await fetch(`${app.baseUrl}/connect`, {
      method: "POST",
      headers: {
        cookie,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: form.toString(),
      redirect: "manual",
    });
    expect([302, 303]).toContain(submitted.status);
    const location = submitted.headers.get("location") ?? "";
    expect(location.startsWith(redirectUri)).toBe(true);
    const redirected = new URL(location);
    const code = redirected.searchParams.get("code");
    expect(code).toBeTruthy();
    expect(redirected.searchParams.get("state")).toBe("ci-state");
    expect(location.toLowerCase()).not.toContain("password");

    const tokenRes = await fetch(`${app.baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: clientId,
        code: code!,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      }).toString(),
    });
    expect(tokenRes.status).toBe(200);
    const tokens = (await tokenRes.json()) as {
      access_token: string;
      refresh_token: string;
    };
    expect(tokens.access_token).toBeTruthy();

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
    expect(mcp.status).toBe(200);
    const mcpJson = (await mcp.json()) as {
      result: { content: Array<{ text: string }> };
    };
    expect(mcpJson.result.content[0]!.text).toContain("user@example.test");
    expect(mcpJson.result.content[0]!.text).not.toContain("password-example-test");

    const refreshed = await fetch(`${app.baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: clientId,
        refresh_token: tokens.refresh_token,
      }).toString(),
    });
    expect(refreshed.status).toBe(200);
    const next = (await refreshed.json()) as { access_token: string };

    const revoke = await fetch(`${app.baseUrl}/oauth/revoke`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: next.access_token }).toString(),
    });
    expect(revoke.status).toBe(200);

    const after = await fetch(`${app.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${next.access_token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "initialize",
        params: {},
      }),
    });
    expect(after.status).toBe(401);
  });
});
