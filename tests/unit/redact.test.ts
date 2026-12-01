import { describe, expect, it } from "vitest";
import { createLogger } from "../../src/logging/logger.js";
import { containsCanary, redactString, redactValue } from "../../src/logging/redact.js";

describe("redaction", () => {
  it("redacts passwords, tokens, subjects, bodies and addresses", () => {
    const redacted = redactValue({
      password: "super-secret",
      token: "tok_123",
      subject: "Invoice",
      body: "hello",
      address: "user@example.com",
      note: "Bearer abc.def and user@example.com",
    }) as Record<string, unknown>;

    expect(redacted.password).toBe("[REDACTED]");
    expect(redacted.token).toBe("[REDACTED]");
    expect(redacted.subject).toBe("[REDACTED]");
    expect(redacted.body).toBe("[REDACTED]");
    expect(redacted.address).toBe("[REDACTED]");
    expect(String(redacted.note)).toContain("[REDACTED]");
    expect(String(redacted.note)).not.toContain("abc.def");
  });

  it("scrubs user:pass@ credentials in postgres and other URLs", () => {
    const secret = "url-CaNaRy-pass-9xq2";
    const redacted = redactString(
      `db=${`postgres://connector:${secret}@db.example.test:5432/app`} other=mysql://root:${secret}@127.0.0.1/db`,
    );
    expect(containsCanary(redacted, secret)).toBe(false);
    expect(redacted).toContain("postgres://connector:[REDACTED]@db.example.test:5432/app");
    expect(redacted).toContain("mysql://root:[REDACTED]@127.0.0.1/db");
  });

  it("detects a canary password in log output", () => {
    const lines: string[] = [];
    const original = console.info;
    console.info = (line: string) => {
      lines.push(String(line));
    };
    try {
      const log = createLogger("info");
      log.info("login attempt", { username: "demo@example.com" });
      log.info("should not appear", { password: "CANARY_PASSWORD_example_test_only" });
      const joined = lines.join("\n");
      expect(containsCanary(joined, "CANARY_PASSWORD_example_test_only")).toBe(false);
      expect(joined).toContain("[REDACTED]");
    } finally {
      console.info = original;
    }
  });
});
