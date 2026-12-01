import { EventEmitter } from "node:events";
import { describe, expect, it, vi } from "vitest";
import type pg from "pg";
import { attachPgPoolErrorHandler } from "../../src/db/client.js";
import { createLogger } from "../../src/logging/logger.js";
import { containsCanary } from "../../src/logging/redact.js";

describe("postgres pool error handler", () => {
  it("logs pool errors without exiting the process and redacts URL secrets", () => {
    const SECRET = "p00l-CaNaRy-7f3a-not-real";
    const connectionString = `postgres://connector:${SECRET}@db.example.test:5432/sp_mail_connector`;
    const pool = new EventEmitter() as unknown as pg.Pool;
    const lines: string[] = [];
    const errorSpy = vi.spyOn(console, "error").mockImplementation((line: unknown) => {
      lines.push(String(line));
    });
    const exitSpy = vi.spyOn(process, "exit").mockImplementation((() => {
      throw new Error("process.exit must not be called");
    }) as never);

    attachPgPoolErrorHandler(
      pool,
      createLogger("error", { component: "pg-pool-test" }),
      { connectionString },
    );
    pool.emit(
      "error",
      Object.assign(
        new Error(`terminating connection via ${connectionString}`),
        { code: "57P01" },
      ),
    );

    expect(exitSpy).not.toHaveBeenCalled();
    const joined = lines.join("\n");
    expect(joined).toContain("postgres pool error");
    expect(containsCanary(joined, SECRET)).toBe(false);
    expect(joined).toContain("[REDACTED]");
    expect(joined).toContain("postgres://connector:[REDACTED]@db.example.test:5432/sp_mail_connector");

    errorSpy.mockRestore();
    exitSpy.mockRestore();
  });
});
