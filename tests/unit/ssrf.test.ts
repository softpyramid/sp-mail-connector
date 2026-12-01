import { describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config/load-config.js";
import { generateOperatorKey } from "../../src/crypto/keys.js";
import {
  isBlockedAddress,
  resolveAndGuardHost,
} from "../../src/mail/ssrf.js";

function config(overrides: Record<string, string> = {}) {
  return loadConfig({
    PUBLIC_URL: "https://mail-connector.example.com",
    ENCRYPTION_KEY: generateOperatorKey(),
    ...overrides,
  }).config;
}

describe("ssrf guard", () => {
  it("blocks loopback, link-local, metadata, ULA, and private by default", () => {
    const allowlist: string[] = [];
    const own = new Set<string>(["203.0.113.10"]);
    expect(isBlockedAddress("x", "127.0.0.1", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "169.254.169.254", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "fd12::1", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "10.0.0.5", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "203.0.113.10", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "198.51.100.9", allowlist, own)).toBe(false);
  });

  it("lets MAIL_HOST_ALLOWLIST bypass only private addresses", () => {
    const allowlist = ["10.0.0.0/8", "mail.internal.example.com"];
    const own = new Set<string>();
    expect(isBlockedAddress("mail.internal.example.com", "10.1.2.3", allowlist, own)).toBe(
      false,
    );
    expect(isBlockedAddress("mail.internal.example.com", "127.0.0.1", allowlist, own)).toBe(
      true,
    );
    expect(isBlockedAddress("mail.internal.example.com", "169.254.1.1", allowlist, own)).toBe(
      true,
    );
  });

  it("refuses disallowed ports with port not allowed", async () => {
    const decision = await resolveAndGuardHost(
      "198.51.100.9",
      26,
      config(),
      new Set(),
    );
    expect(decision).toEqual({ ok: false, reason: "port not allowed" });
  });

  it("allows default ports including 25 and 2525 for public addresses", async () => {
    const own = new Set<string>();
    const a = await resolveAndGuardHost("198.51.100.9", 25, config(), own);
    const b = await resolveAndGuardHost("198.51.100.9", 2525, config(), own);
    expect(a.ok).toBe(true);
    expect(b.ok).toBe(true);
  });

  it("returns server address not allowed without detail for private IPs", async () => {
    const decision = await resolveAndGuardHost("10.0.0.8", 993, config(), new Set());
    expect(decision).toEqual({ ok: false, reason: "server address not allowed" });
  });
});
