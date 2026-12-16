import { createHash, randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { createConnection } from "../../src/connections/store.js";
import {
  createAuthorizationCode,
  exchangeAuthorizationCode,
} from "../../src/oauth/tokens.js";
import { startTestApp, type TestApp } from "../helpers/test-app.js";

const apps: TestApp[] = [];

afterEach(async () => {
  while (apps.length) {
    const app = apps.pop();
    if (app) await app.close();
  }
});

function pkce(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

async function tokenFor(
  app: TestApp,
  clientId: string,
  connectionId: string,
  redirectUri: string,
): Promise<string> {
  const { verifier, challenge } = pkce();
  const code = await createAuthorizationCode(app.db, app.keys, {
    clientId,
    connectionId,
    redirectUri,
    codeChallenge: challenge,
  });
  const tokens = await exchangeAuthorizationCode(app.db, app.keys, app.config, {
    clientId,
    code,
    redirectUri,
    codeVerifier: verifier,
  });
  return tokens.access_token;
}

describe("AC-2.2 connection isolation", () => {
  it("token for user A cannot read, search, or send as user B", async () => {
    const app = await startTestApp({ accessMode: "open" });
    apps.push(app);

    const redirectUri = "http://127.0.0.1:9999/cb";
    const reg = await fetch(`${app.baseUrl}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: [redirectUri] }),
    });
    const clientId = String(((await reg.json()) as { client_id: string }).client_id);

    const connA = await createConnection(app.db, app.keys, {
      mailboxAddress: "user-a@example.test",
      imapHost: "imap-a.example.test",
      imapPort: 993,
      imapSecurity: "tls",
      smtpHost: "smtp-a.example.test",
      smtpPort: 465,
      smtpSecurity: "tls",
      imapUsername: "user-a@example.test",
      smtpUsername: null,
      secret: { imap_password: "pass-a-synthetic", smtp_password: null },
      insecureConfirmed: false,
    });
    const connB = await createConnection(app.db, app.keys, {
      mailboxAddress: "user-b@example.test",
      imapHost: "imap-b.example.test",
      imapPort: 993,
      imapSecurity: "tls",
      smtpHost: "smtp-b.example.test",
      smtpPort: 465,
      smtpSecurity: "tls",
      imapUsername: "user-b@example.test",
      smtpUsername: null,
      secret: { imap_password: "pass-b-synthetic", smtp_password: null },
      insecureConfirmed: false,
    });

    const tokenA = await tokenFor(app, clientId, connA.id, redirectUri);
    const tokenB = await tokenFor(app, clientId, connB.id, redirectUri);

    const infoA = await fetch(`${app.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${tokenA}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "mail_connection_info", arguments: {} },
      }),
    });
    const infoAJson = (await infoA.json()) as {
      result: { content: Array<{ text: string }> };
    };
    const aPayload = JSON.parse(infoAJson.result.content[0]!.text) as {
      mailbox_address: string;
    };
    expect(aPayload.mailbox_address).toBe("user-a@example.test");
    expect(JSON.stringify(aPayload)).not.toContain("user-b@example.test");
    expect(JSON.stringify(aPayload)).not.toContain("pass-a-synthetic");

    for (const tool of ["mail_search", "mail_read_message", "mail_send_draft"] as const) {
      const cross = await fetch(`${app.baseUrl}/mcp`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${tokenA}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: tool,
          method: "tools/call",
          params: {
            name: tool,
            arguments: { connection_id: connB.id },
          },
        }),
      });
      expect(cross.status).toBe(200);
      const crossJson = (await cross.json()) as {
        result: { isError?: boolean; content: Array<{ text: string }> };
      };
      expect(crossJson.result.isError).toBe(true);
      const text = crossJson.result.content[0]!.text;
      expect(text).toContain("CONNECTION_SCOPE");
      expect(text).not.toContain("pass-b-synthetic");
      expect(text).not.toContain("user-b@example.test");
    }

    const scoped = await fetch(`${app.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${tokenA}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 9,
        method: "tools/call",
        params: { name: "mail_search", arguments: {} },
      }),
    });
    const scopedJson = (await scoped.json()) as {
      result: { content: Array<{ text: string }> };
    };
    const scopedPayload = JSON.parse(scopedJson.result.content[0]!.text) as {
      connection_id: string;
    };
    expect(scopedPayload.connection_id).toBe(connA.id);
    expect(scopedPayload.connection_id).not.toBe(connB.id);

    // Token B never sees A either.
    const infoB = await fetch(`${app.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${tokenB}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: { name: "mail_connection_info", arguments: {} },
      }),
    });
    const infoBJson = (await infoB.json()) as {
      result: { content: Array<{ text: string }> };
    };
    expect(infoBJson.result.content[0]!.text).toContain("user-b@example.test");
    expect(infoBJson.result.content[0]!.text).not.toContain("user-a@example.test");
  });
});
