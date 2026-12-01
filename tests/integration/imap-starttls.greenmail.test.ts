import fs from "node:fs";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config/load-config.js";
import { generateOperatorKey } from "../../src/crypto/keys.js";
import { createLogger } from "../../src/logging/logger.js";
import { runConnectionTest } from "../../src/mail/connection-test.js";

const greenmailHost = process.env.TEST_MAIL_HOST;
const imapProxyHost = process.env.TEST_IMAP_PROXY_HOST;
const authLogPath = process.env.TEST_IMAP_AUTH_LOG;
const run = Boolean(greenmailHost && imapProxyHost && authLogPath);

describe.runIf(run)("IMAP STARTTLS against GreenMail plain IMAP", () => {
  it("returns security mismatch and sends no AUTH/LOGIN", async () => {
    const proxyPort = Number(process.env.TEST_IMAP_PROXY_PORT ?? "3143");
    const secret = "password-example-test";

    // Reset capture log from the dedicated compose proxy service.
    fs.writeFileSync(authLogPath!, "");

    // GreenMail does not implement IMAP STARTTLS. Traffic goes through
    // imap-proxy (private allowlisted hostname) which records AUTH/LOGIN.
    const { config } = loadConfig({
      PUBLIC_URL: "https://mail-connector.example.com",
      ENCRYPTION_KEY: generateOperatorKey(),
      MAIL_HOST_ALLOWLIST: `${imapProxyHost},${greenmailHost}`,
      MAIL_EXTRA_PORTS: `${proxyPort},3025,3143,3465,3993`,
    });
    const log = createLogger("error");

    const result = await runConnectionTest(
      {
        imap: {
          host: imapProxyHost!,
          port: proxyPort,
          security: "starttls",
          username: "user@example.test",
          password: secret,
        },
        smtp: {
          // Unused when IMAP fails first; still required by the API.
          host: greenmailHost!,
          port: Number(process.env.TEST_SMTP_PORT ?? "3465"),
          security: "tls",
          username: "user@example.test",
          password: secret,
        },
        insecureConfirmed: true,
      },
      config,
      log,
    );

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.failure.reason).toBe("security mismatch");
      expect(result.failure.protocol).toBe("imap");
    }

    const transcript = fs.readFileSync(authLogPath!, "utf8");
    expect(transcript).not.toMatch(/\bLOGIN\b/i);
    expect(transcript).not.toMatch(/\bAUTHENTICATE\b/i);
  });
});
