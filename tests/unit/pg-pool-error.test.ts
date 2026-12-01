import { EventEmitter } from "node:events";
import { describe, expect, it, vi } from "vitest";
import type pg from "pg";
import { attachPgPoolErrorHandler } from "../../src/db/client.js";
import { createLogger } from "../../src/logging/logger.js";
import { containsCanary } from "../../src/logging/redact.js";

describe("postgres pool error handler", () => {
  it("logs pool errors without exiting and never includes connectionString or password", () => {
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
      Object.assign(new Error("terminating connection"), { code: "57P01" }),
    );

    expect(exitSpy).not.toHaveBeenCalled();
    expect(lines.length).toBe(1);
    const logged = JSON.parse(lines[0]!) as Record<string, unknown>;
    expect(logged.msg).toBe("postgres pool error");
    expect(Object.prototype.hasOwnProperty.call(logged, "connectionString")).toBe(
      false,
    );
    expect(Object.prototype.hasOwnProperty.call(logged, "databaseUrl")).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(logged, "password")).toBe(false);
    expect(containsCanary(JSON.stringify(logged), SECRET)).toBe(false);
    expect(logged.host).toBe("db.example.test");
    expect(logged.port).toBe(5432);

    errorSpy.mockRestore();
    exitSpy.mockRestore();
  });

  it("logs nothing about the URL when connection string parse fails", () => {
    const SECRET = "parse-fail-CaNaRy-8";
    const pool = new EventEmitter() as unknown as pg.Pool;
    const lines: string[] = [];
    const errorSpy = vi.spyOn(console, "error").mockImplementation((line: unknown) => {
      lines.push(String(line));
    });

    attachPgPoolErrorHandler(
      pool,
      createLogger("error", { component: "pg-pool-test" }),
      { connectionString: `not a url but has ${SECRET}` },
    );
    pool.emit("error", Object.assign(new Error("boom"), { code: "57P01" }));

    const logged = JSON.parse(lines[0]!) as Record<string, unknown>;
    expect(Object.prototype.hasOwnProperty.call(logged, "host")).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(logged, "port")).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(logged, "connectionString")).toBe(
      false,
    );
    expect(containsCanary(JSON.stringify(logged), SECRET)).toBe(false);

    errorSpy.mockRestore();
  });
});
