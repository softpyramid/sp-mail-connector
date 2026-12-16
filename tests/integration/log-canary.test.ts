import { describe, expect, it } from "vitest";
import { createLogger } from "../../src/logging/logger.js";
import { containsCanary } from "../../src/logging/redact.js";

const CANARY = "CANARY_PASSWORD_example_test_only_not_real";

describe("log canary scan", () => {
  it("fails if the canary password appears in logger output", () => {
    const lines: string[] = [];
    const originalInfo = console.info;
    const originalError = console.error;
    console.info = (msg: string) => {
      lines.push(String(msg));
    };
    console.error = (msg: string) => {
      lines.push(String(msg));
    };

    try {
      const log = createLogger("info");
      log.info("connection test", {
        password: CANARY,
        subject: "Secret subject",
        address: "victim@example.com",
        authorization: `Bearer ${CANARY}`,
      });
      const joined = lines.join("\n");
      expect(containsCanary(joined, CANARY)).toBe(false);
      expect(joined).not.toContain("Secret subject");
      expect(joined).not.toContain("victim@example.com");
    } finally {
      console.info = originalInfo;
      console.error = originalError;
    }
  });
});
