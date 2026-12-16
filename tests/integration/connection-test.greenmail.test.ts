import { describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config/load-config.js";
import { generateOperatorKey } from "../../src/crypto/keys.js";
import { createLogger } from "../../src/logging/logger.js";
import {
  runConnectionTest,
  testImap,
  testSmtp,
} from "../../src/mail/connection-test.js";
import { CONNECTION_FAILURE_REASONS } from "../../src/mail/failure-reasons.js";

const greenmailHost = process.env.TEST_MAIL_HOST;
const run = Boolean(greenmailHost);

/**
 * Use GreenMail plain ports with security "none" so auth is reached.
 * GreenMail's TLS ports present a self-signed cert that would map to
 * "certificate not valid for this host" before LOGIN/AUTH.
 */
describe.runIf(run)("connection test against GreenMail", () => {
  it("maps a wrong IMAP password to wrong username or password", async () => {
    const { config } = loadConfig({
      PUBLIC_URL: "https://mail-connector.example.com",
      ENCRYPTION_KEY: generateOperatorKey(),
      MAIL_HOST_ALLOWLIST: greenmailHost,
      MAIL_EXTRA_PORTS: "3025,3143,3465,3993",
    });

    const log = createLogger("error");
    const secret = "password-example-test-wrong";
    const result = await testImap(
      {
        host: greenmailHost!,
        port: Number(process.env.TEST_IMAP_PLAIN_PORT ?? "3143"),
        security: "none",
        username: "user@example.test",
        password: secret,
      },
      config,
      log,
    );

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.protocol).toBe("imap");
      expect(result.reason).toBe("wrong username or password");
      expect(CONNECTION_FAILURE_REASONS).toContain(result.reason);
      const serialized = JSON.stringify(result);
      expect(serialized).not.toContain(secret);
      expect(serialized).not.toMatch(/\d+\.\d+\.\d+\.\d+/);
    }
  });

  it("maps a wrong SMTP password to wrong username or password", async () => {
    const { config } = loadConfig({
      PUBLIC_URL: "https://mail-connector.example.com",
      ENCRYPTION_KEY: generateOperatorKey(),
      MAIL_HOST_ALLOWLIST: greenmailHost,
      MAIL_EXTRA_PORTS: "3025,3143,3465,3993",
    });

    const log = createLogger("error");
    const secret = "password-example-test-wrong-smtp";
    const result = await testSmtp(
      {
        host: greenmailHost!,
        port: Number(process.env.TEST_SMTP_PLAIN_PORT ?? "3025"),
        security: "none",
        username: "user@example.test",
        password: secret,
      },
      config,
      log,
    );

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.protocol).toBe("smtp");
      expect(result.reason).toBe("wrong username or password");
      const serialized = JSON.stringify(result);
      expect(serialized).not.toContain(secret);
    }
  });

  it("accepts the configured GreenMail user with correct credentials", async () => {
    const { config } = loadConfig({
      PUBLIC_URL: "https://mail-connector.example.com",
      ENCRYPTION_KEY: generateOperatorKey(),
      MAIL_HOST_ALLOWLIST: greenmailHost,
      MAIL_EXTRA_PORTS: "3025,3143,3465,3993",
    });
    const log = createLogger("error");
    const secret = "password-example-test";
    const result = await runConnectionTest(
      {
        imap: {
          host: greenmailHost!,
          port: Number(process.env.TEST_IMAP_PLAIN_PORT ?? "3143"),
          security: "none",
          username: "user@example.test",
          password: secret,
        },
        smtp: {
          host: greenmailHost!,
          port: Number(process.env.TEST_SMTP_PLAIN_PORT ?? "3025"),
          security: "none",
          username: "user@example.test",
          password: secret,
        },
        insecureConfirmed: true,
      },
      config,
      log,
    );
    expect(result.ok).toBe(true);
    expect(JSON.stringify(result)).not.toContain(secret);
  });

  it("combined connection test still returns a fixed reason without leaking secrets", async () => {
    const { config } = loadConfig({
      PUBLIC_URL: "https://mail-connector.example.com",
      ENCRYPTION_KEY: generateOperatorKey(),
      MAIL_HOST_ALLOWLIST: greenmailHost,
      MAIL_EXTRA_PORTS: "3025,3143,3465,3993",
    });
    const log = createLogger("error");
    const secret = "password-example-test-wrong";
    const result = await runConnectionTest(
      {
        imap: {
          host: greenmailHost!,
          port: Number(process.env.TEST_IMAP_PLAIN_PORT ?? "3143"),
          security: "none",
          username: "user@example.test",
          password: secret,
        },
        smtp: {
          host: greenmailHost!,
          port: Number(process.env.TEST_SMTP_PLAIN_PORT ?? "3025"),
          security: "none",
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
      expect(CONNECTION_FAILURE_REASONS).toContain(result.failure.reason);
      expect(JSON.stringify(result)).not.toContain(secret);
    }
  });
});
