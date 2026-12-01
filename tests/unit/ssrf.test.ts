import { describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config/load-config.js";
import { generateOperatorKey } from "../../src/crypto/keys.js";
import {
  canonicalizeAddress,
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
  const allowlist: string[] = [];
  const own = new Set<string>(["203.0.113.10"]);

  it("unwraps IPv4-mapped hex form ::ffff:7f00:1 to loopback", () => {
    expect(canonicalizeAddress("::ffff:7f00:1").checkIp).toBe("127.0.0.1");
    expect(isBlockedAddress("x", "::ffff:7f00:1", allowlist, own)).toBe(true);
  });

  it("unwraps IPv4-mapped metadata form ::ffff:a9fe:a9fe", () => {
    expect(canonicalizeAddress("::ffff:a9fe:a9fe").checkIp).toBe("169.254.169.254");
    expect(isBlockedAddress("x", "::ffff:a9fe:a9fe", allowlist, own)).toBe(true);
  });

  it("unwraps IPv4-compatible ::127.0.0.1", () => {
    expect(canonicalizeAddress("::127.0.0.1").checkIp).toBe("127.0.0.1");
    expect(isBlockedAddress("x", "::127.0.0.1", allowlist, own)).toBe(true);
  });

  it("unwraps NAT64 64:ff9b::/96 embedded IPv4", () => {
    expect(canonicalizeAddress("64:ff9b::7f00:1").checkIp).toBe("127.0.0.1");
    expect(canonicalizeAddress("64:ff9b::a9fe:a9fe").checkIp).toBe("169.254.169.254");
    expect(isBlockedAddress("x", "64:ff9b::7f00:1", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "64:ff9b::a9fe:a9fe", allowlist, own)).toBe(true);
  });

  it("blocks 0.0.0.0/8", () => {
    expect(isBlockedAddress("x", "0.0.0.0", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "0.1.2.3", allowlist, own)).toBe(true);
  });

  it("blocks IPv6 unspecified ::", () => {
    expect(isBlockedAddress("x", "::", allowlist, own)).toBe(true);
  });

  it("blocks IPv6 loopback forms including 0:0:0:0:0:0:0:1", () => {
    expect(isBlockedAddress("x", "::1", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "0:0:0:0:0:0:0:1", allowlist, own)).toBe(true);
  });

  it("blocks 192.0.0.0/24", () => {
    expect(isBlockedAddress("x", "192.0.0.1", allowlist, own)).toBe(true);
  });

  it("blocks 198.18.0.0/15", () => {
    expect(isBlockedAddress("x", "198.18.0.1", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "198.19.255.1", allowlist, own)).toBe(true);
  });

  it("blocks 240.0.0.0/4", () => {
    expect(isBlockedAddress("x", "240.0.0.1", allowlist, own)).toBe(true);
  });

  it("blocks 255.255.255.255", () => {
    expect(isBlockedAddress("x", "255.255.255.255", allowlist, own)).toBe(true);
  });

  it("blocks IPv4 multicast 224.0.0.0/4", () => {
    expect(isBlockedAddress("x", "224.0.0.1", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "239.255.255.250", allowlist, own)).toBe(true);
  });

  it("blocks IPv6 multicast ff00::/8", () => {
    expect(isBlockedAddress("x", "ff00::1", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "ff02::1", allowlist, own)).toBe(true);
  });

  it("blocks all of fe80::/10", () => {
    expect(isBlockedAddress("x", "fe80::1", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "febf::1", allowlist, own)).toBe(true);
  });

  it("blocks loopback 127.0.0.0/8", () => {
    expect(isBlockedAddress("x", "127.0.0.1", allowlist, own)).toBe(true);
  });

  it("blocks link-local 169.254.0.0/16 and metadata 169.254.169.254", () => {
    expect(isBlockedAddress("x", "169.254.1.1", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "169.254.169.254", allowlist, own)).toBe(true);
  });

  it("blocks private, CGNAT, ULA, and own addresses", () => {
    expect(isBlockedAddress("x", "10.0.0.5", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "100.64.0.1", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "fd12::1", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "203.0.113.10", allowlist, own)).toBe(true);
    expect(isBlockedAddress("x", "198.51.100.9", allowlist, own)).toBe(false);
  });

  it("lets MAIL_HOST_ALLOWLIST bypass only private addresses", () => {
    const list = ["10.0.0.0/8", "mail.internal.example.com"];
    const emptyOwn = new Set<string>();
    expect(isBlockedAddress("mail.internal.example.com", "10.1.2.3", list, emptyOwn)).toBe(
      false,
    );
    expect(isBlockedAddress("mail.internal.example.com", "127.0.0.1", list, emptyOwn)).toBe(
      true,
    );
    expect(isBlockedAddress("mail.internal.example.com", "169.254.1.1", list, emptyOwn)).toBe(
      true,
    );
    expect(isBlockedAddress("mail.internal.example.com", "0.0.0.0", list, emptyOwn)).toBe(true);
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
    const emptyOwn = new Set<string>();
    const a = await resolveAndGuardHost("198.51.100.9", 25, config(), emptyOwn);
    const b = await resolveAndGuardHost("198.51.100.9", 2525, config(), emptyOwn);
    expect(a.ok).toBe(true);
    expect(b.ok).toBe(true);
  });

  it("returns server address not allowed without detail for private IPs", async () => {
    const decision = await resolveAndGuardHost("10.0.0.8", 993, config(), new Set());
    expect(decision).toEqual({ ok: false, reason: "server address not allowed" });
  });

  it('resolveAndGuardHost("0.0.0.0", 993) returns server address not allowed', async () => {
    const decision = await resolveAndGuardHost("0.0.0.0", 993, config(), new Set());
    expect(decision).toEqual({ ok: false, reason: "server address not allowed" });
  });

  it("refuses IPv6 CIDRs in MAIL_HOST_ALLOWLIST at config load", () => {
    expect(() =>
      config({ MAIL_HOST_ALLOWLIST: "2001:db8::/32" }),
    ).toThrow(/IPv6 CIDRs are not supported/);
  });
});
