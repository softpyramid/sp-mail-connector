import { describe, expect, it, vi } from "vitest";
import { loadConfig } from "../../src/config/load-config.js";
import { generateOperatorKey } from "../../src/crypto/keys.js";
import { UNEXPECTED_ERROR_HINT } from "../../src/mail/failure-reasons.js";
import {
  mapAndLogConnectionError,
  mapConnectionError,
  runConnectionTest,
} from "../../src/mail/connection-test.js";
import { createLogger } from "../../src/logging/logger.js";
import { containsCanary } from "../../src/logging/redact.js";

function testConfig() {
  return loadConfig({
    PUBLIC_URL: "https://mail-connector.example.com",
    ENCRYPTION_KEY: generateOperatorKey(),
    DATABASE_URL: "sqlite::memory:",
    ALLOW_INSECURE_LOCAL: "true",
  }).config;
}

const baseInput = {
  imap: {
    host: "imap.example.test",
    port: 993,
    security: "tls" as const,
    username: "user",
    password: "secret",
  },
  smtp: {
    host: "smtp.example.test",
    port: 587,
    security: "starttls" as const,
    username: "user",
    password: "secret",
  },
  insecureConfirmed: false,
};

describe("DN-8 connection-test failure contract", () => {
  it("returns unexpected error with the exact hint for an unknown IMAP-step error", async () => {
    const saveConnection = vi.fn(async () => {
      throw new Error("save must not run");
    });
    const result = await runConnectionTest(
      baseInput,
      testConfig(),
      createLogger("error"),
      {
        saveConnection,
        testImapFn: async (input, _config, log) =>
          mapAndLogConnectionError(
            log,
            "imap",
            input.host,
            input.port,
            input.security,
            new Error("completely novel IMAP failure mode"),
          ),
      },
    );

    expect(result.ok).toBe(false);
    if (result.ok) throw new Error("expected failure");
    expect(result.failure.protocol).toBe("imap");
    expect(result.failure.reason).toBe("unexpected error");
    expect(result.failure.hint).toBe(
      "Something went wrong while checking this server. Try again in a few minutes. If it keeps happening, ask whoever runs this connector to check its logs.",
    );
    expect(result.failure.hint).toBe(UNEXPECTED_ERROR_HINT);
    expect(JSON.stringify(result)).not.toContain("completely novel IMAP failure mode");
    expect(saveConnection).not.toHaveBeenCalled();
  });

  it("returns unexpected error with the exact hint for an unknown SMTP-step error", async () => {
    const saveConnection = vi.fn(async () => undefined);
    const result = await runConnectionTest(
      baseInput,
      testConfig(),
      createLogger("error"),
      {
        saveConnection,
        testImapFn: async (input) => ({
          ok: true,
          protocol: "imap",
          host: input.host,
          port: input.port,
        }),
        testSmtpFn: async (input, _config, log) =>
          mapAndLogConnectionError(
            log,
            "smtp",
            input.host,
            input.port,
            input.security,
            new Error("completely novel SMTP failure mode"),
          ),
      },
    );

    expect(result.ok).toBe(false);
    if (result.ok) throw new Error("expected failure");
    expect(result.failure.protocol).toBe("smtp");
    expect(result.failure.reason).toBe("unexpected error");
    expect(result.failure.hint).toBe(UNEXPECTED_ERROR_HINT);
    expect(JSON.stringify(result)).not.toContain("completely novel SMTP failure mode");
    expect(saveConnection).not.toHaveBeenCalled();
  });

  it("still returns timed out for a real timeout code on the IMAP step", async () => {
    const saveConnection = vi.fn(async () => undefined);
    const result = await runConnectionTest(
      baseInput,
      testConfig(),
      createLogger("error"),
      {
        saveConnection,
        testImapFn: async (input) =>
          mapConnectionError(
            "imap",
            input.host,
            input.port,
            input.security,
            Object.assign(new Error("connect blocked"), { code: "ETIMEDOUT" }),
          ),
      },
    );

    expect(result.ok).toBe(false);
    if (result.ok) throw new Error("expected failure");
    expect(result.failure.reason).toBe("timed out");
    expect(result.failure.reason).not.toBe("unexpected error");
    expect(saveConnection).not.toHaveBeenCalled();
  });

  it("never calls saveConnection on the failure path (AC-1.3)", async () => {
    const saveConnection = vi.fn(async () => undefined);
    const result = await runConnectionTest(
      baseInput,
      testConfig(),
      createLogger("error"),
      {
        saveConnection,
        testImapFn: async (input, _config, log) =>
          mapAndLogConnectionError(
            log,
            "imap",
            input.host,
            input.port,
            input.security,
            new Error("boom"),
          ),
        testSmtpFn: async () => {
          throw new Error("SMTP must not run after IMAP failure");
        },
      },
    );

    expect(result.ok).toBe(false);
    expect(saveConnection).not.toHaveBeenCalled();
    expect(saveConnection.mock.calls.length).toBe(0);
  });

  it("keeps canary raw error text out of the failure result and redacts it in the log", async () => {
    const CANARY = "CANARY-7f3a";
    const FAKE_PASSWORD = `leaked-password-${CANARY}`;
    const lines: string[] = [];
    const errorSpy = vi.spyOn(console, "error").mockImplementation((line: unknown) => {
      lines.push(String(line));
    });

    const result = await runConnectionTest(
      {
        ...baseInput,
        imap: { ...baseInput.imap, password: FAKE_PASSWORD },
      },
      testConfig(),
      createLogger("error"),
      {
        testImapFn: async (input, _config, log) =>
          mapAndLogConnectionError(
            log,
            "imap",
            input.host,
            input.port,
            input.security,
            new Error(`upstream said password=${FAKE_PASSWORD} canary=${CANARY}`),
          ),
      },
    );

    expect(result.ok).toBe(false);
    if (result.ok) throw new Error("expected failure");
    expect(result.failure.reason).toBe("unexpected error");
    expect(result.failure.hint).toBe(UNEXPECTED_ERROR_HINT);

    const rendered = JSON.stringify(result);
    expect(containsCanary(rendered, CANARY)).toBe(false);
    expect(containsCanary(rendered, FAKE_PASSWORD)).toBe(false);
    expect(rendered).not.toContain("upstream said");

    const joined = lines.join("\n");
    expect(joined.length).toBeGreaterThan(0);
    expect(containsCanary(joined, CANARY)).toBe(false);
    expect(containsCanary(joined, FAKE_PASSWORD)).toBe(false);
    expect(joined).toContain("[REDACTED]");

    errorSpy.mockRestore();
  });
});
