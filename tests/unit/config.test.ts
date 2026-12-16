import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { loadConfig, DEFAULT_MAIL_PORTS } from "../../src/config/load-config.js";
import { ConfigError } from "../../src/errors.js";

function validEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    PUBLIC_URL: "https://mail-connector.example.com",
    ENCRYPTION_KEY: randomBytes(32).toString("base64"),
    ACCESS_MODE: "allowlist",
    ...overrides,
  };
}

describe("loadConfig", () => {
  it("loads defaults for allowlist mode and section 8 timeouts", () => {
    const { config } = loadConfig(validEnv());
    expect(config.accessMode).toBe("allowlist");
    expect(config.mailHostAllowlist).toEqual([]);
    expect(config.connectTimeoutMs).toBe(10_000);
    expect(config.commandTimeoutMs).toBe(20_000);
    expect(config.toolTimeoutMs).toBe(30_000);
    expect(config.sendTimeoutMs).toBe(45_000);
    expect(config.sendsPerDay).toBe(100);
  });

  it("refuses missing encryption key", () => {
    expect(() =>
      loadConfig({
        PUBLIC_URL: "https://mail-connector.example.com",
      }),
    ).toThrow(ConfigError);
  });

  it("refuses known sample encryption key", () => {
    expect(() =>
      loadConfig(
        validEnv({
          ENCRYPTION_KEY: Buffer.alloc(32, 0).toString("base64"),
        }),
      ),
    ).toThrow(/sample|default/i);
  });

  it("refuses non-https PUBLIC_URL without ALLOW_INSECURE_LOCAL", () => {
    expect(() =>
      loadConfig(
        validEnv({
          PUBLIC_URL: "http://mail-connector.example.com",
        }),
      ),
    ).toThrow(/https/i);
  });

  it("allows localhost http only with ALLOW_INSECURE_LOCAL", () => {
    const { config } = loadConfig(
      validEnv({
        PUBLIC_URL: "http://localhost:8080",
        ALLOW_INSECURE_LOCAL: "true",
      }),
    );
    expect(config.allowInsecureLocal).toBe(true);
  });

  it("refuses sends-per-day above the safe ceiling", () => {
    expect(() => loadConfig(validEnv({ SENDS_PER_DAY: "501" }))).toThrow(/SENDS_PER_DAY/);
  });

  it("includes default mail ports 25 and 2525", () => {
    expect(DEFAULT_MAIL_PORTS.has(25)).toBe(true);
    expect(DEFAULT_MAIL_PORTS.has(2525)).toBe(true);
    expect(DEFAULT_MAIL_PORTS.has(993)).toBe(true);
  });
});
