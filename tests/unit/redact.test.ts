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

  it("redacts connectionString and databaseUrl keys entirely", () => {
    const redacted = redactValue({
      connectionString: "postgres://u:secret@db.example.test/app",
      databaseUrl: "postgres://u:secret@db.example.test/app",
      database_url: "postgres://u:secret@db.example.test/app",
    }) as Record<string, unknown>;
    expect(redacted.connectionString).toBe("[REDACTED]");
    expect(redacted.databaseUrl).toBe("[REDACTED]");
    expect(redacted.database_url).toBe("[REDACTED]");
  });

  it("scrubs scheme://user:pass@host and keeps the host readable", () => {
    const secret = "plain-CaNaRy-pass-1";
    const redacted = redactString(
      `postgres://connector:${secret}@db.example.test:5432/app`,
    );
    expect(containsCanary(redacted, secret)).toBe(false);
    expect(redacted).toContain("postgres://connector:[REDACTED]@db.example.test:5432/app");
    expect(redacted).toContain("db.example.test");
  });

  it("scrubs scheme://:pass@host (empty user) and keeps the host readable", () => {
    const secret = "emptyuser-CaNaRy-2";
    const redacted = redactString(`postgres://:${secret}@db.example.test:5432/app`);
    expect(containsCanary(redacted, secret)).toBe(false);
    expect(redacted).toContain("postgres://:[REDACTED]@db.example.test:5432/app");
    expect(redacted).toContain("db.example.test");
  });

  it("scrubs scheme://user:p@ss@host (@ inside password) and keeps the host readable", () => {
    const secret = "p@ss-CaNaRy-3";
    const redacted = redactString(
      `postgres://connector:${secret}@db.example.test:5432/app`,
    );
    expect(containsCanary(redacted, secret)).toBe(false);
    expect(containsCanary(redacted, "p@ss")).toBe(false);
    expect(redacted).toContain("postgres://connector:[REDACTED]@db.example.test:5432/app");
    expect(redacted).toContain("db.example.test");
  });

  it("scrubs scheme://user:pa%40ss@host (percent-encoded) and keeps the host readable", () => {
    const secret = "pa%40ss-CaNaRy-4";
    const redacted = redactString(
      `postgres://connector:${secret}@db.example.test:5432/app`,
    );
    expect(containsCanary(redacted, secret)).toBe(false);
    expect(containsCanary(redacted, "pa%40ss")).toBe(false);
    expect(redacted).toContain("postgres://connector:[REDACTED]@db.example.test:5432/app");
    expect(redacted).toContain("db.example.test");
  });

  it("scrubs ?password= and &password= query params and keeps the host readable", () => {
    const secret = "query-CaNaRy-5";
    const redacted = redactString(
      `postgres://db.example.test:5432/app?password=${secret}&sslmode=require`,
    );
    expect(containsCanary(redacted, secret)).toBe(false);
    expect(redacted).toContain("db.example.test");
    expect(redacted).toMatch(/\?password=\[REDACTED\]/);
  });

  it("scrubs pass=, pwd=, and sslpassword= in URLs and key=value connection strings", () => {
    const secretA = "CANARY_kv_pass_6a_example_test_only";
    const secretB = "CANARY_kv_pwd_6b_example_test_only";
    const secretC = "CANARY_kv_ssl_6c_example_test_only";
    const redacted = redactString(
      [
        `postgres://db.example.test/app?pass=${secretA}`,
        `mysql://db.example.test/app?pwd=${secretB}`,
        `host=db.example.test port=5432 password=${secretA} user=connector`,
        `host=db.example.test sslpassword=${secretC}`,
      ].join(" | "),
    );
    expect(containsCanary(redacted, secretA)).toBe(false);
    expect(containsCanary(redacted, secretB)).toBe(false);
    expect(containsCanary(redacted, secretC)).toBe(false);
    expect(redacted).toContain("db.example.test");
    expect(redacted).toMatch(/pass=\[REDACTED\]/i);
    expect(redacted).toMatch(/pwd=\[REDACTED\]/i);
    expect(redacted).toMatch(/password=\[REDACTED\]/i);
    expect(redacted).toMatch(/sslpassword=\[REDACTED\]/i);
  });

  it("leaves a non-sensitive URL without credentials unchanged", () => {
    const url = "postgres://db.example.test:5432/sp_mail_connector";
    expect(redactString(url)).toBe(url);
    const https = "https://status.example.test/healthz";
    expect(redactString(https)).toBe(https);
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
