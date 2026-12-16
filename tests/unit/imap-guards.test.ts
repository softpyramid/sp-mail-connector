import { describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config/load-config.js";
import { generateOperatorKey } from "../../src/crypto/keys.js";
import { createLogger } from "../../src/logging/logger.js";
import {
  createDefaultImapProbeGuards,
  testImap,
} from "../../src/mail/connection-test.js";
import {
  assertConnectedPeerAllowed,
  resolveAndGuardHost,
} from "../../src/mail/ssrf.js";

function testConfig() {
  return loadConfig({
    PUBLIC_URL: "https://mail-connector.example.com",
    ENCRYPTION_KEY: generateOperatorKey(),
    DATABASE_URL: "sqlite::memory:",
  }).config;
}

describe("IMAP probe guards factory", () => {
  it("pins production default guards to the SSRF helpers (R4 Minor)", () => {
    const guards = createDefaultImapProbeGuards();
    expect(guards.resolveHost).toBe(resolveAndGuardHost);
    expect(guards.assertPeer).toBe(assertConnectedPeerAllowed);
  });

  it("rejects loopback without guard overrides using production defaults", async () => {
    const result = await testImap(
      {
        host: "127.0.0.1",
        port: 993,
        security: "tls",
        username: "user@example.test",
        password: "example-password",
      },
      testConfig(),
      createLogger("error"),
    );
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reason).toBe("server address not allowed");
    }
  });
});
