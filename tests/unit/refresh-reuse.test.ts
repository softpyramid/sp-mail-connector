import { createHash, randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { createConnection } from "../../src/connections/store.js";
import {
  createAuthorizationCode,
  exchangeAuthorizationCode,
  refreshAccessToken,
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

describe("refresh token rotation reuse detection", () => {
  it("reusing an old refresh token revokes the whole family", async () => {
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
      secret: { imap_password: "synthetic", smtp_password: null },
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
    const first = await exchangeAuthorizationCode(app.db, app.keys, app.config, {
      clientId,
      code,
      redirectUri,
      codeVerifier: verifier,
    });
    const second = await refreshAccessToken(app.db, app.keys, app.config, {
      clientId,
      refreshToken: first.refresh_token,
    });
    expect(second.access_token).not.toBe(first.access_token);

    await expect(
      refreshAccessToken(app.db, app.keys, app.config, {
        clientId,
        refreshToken: first.refresh_token,
      }),
    ).rejects.toThrow("invalid_grant");

    expect(await verifyAccessToken(app.db, app.keys, second.access_token)).toBeNull();
  });
});
