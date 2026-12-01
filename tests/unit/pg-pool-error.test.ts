import { EventEmitter } from "node:events";
import { describe, expect, it, vi } from "vitest";
import type pg from "pg";
import { attachPgPoolErrorHandler } from "../../src/db/client.js";
import { createLogger } from "../../src/logging/logger.js";

describe("postgres pool error handler", () => {
  it("logs pool errors without exiting the process", () => {
    const pool = new EventEmitter() as unknown as pg.Pool;
    const lines: string[] = [];
    const errorSpy = vi.spyOn(console, "error").mockImplementation((line: unknown) => {
      lines.push(String(line));
    });
    const exitSpy = vi.spyOn(process, "exit").mockImplementation((() => {
      throw new Error("process.exit must not be called");
    }) as never);

    attachPgPoolErrorHandler(pool, createLogger("error", { component: "pg-pool-test" }));
    pool.emit("error", Object.assign(new Error("terminating connection"), { code: "57P01" }));

    expect(exitSpy).not.toHaveBeenCalled();
    expect(lines.some((line) => line.includes("postgres pool error"))).toBe(true);
    expect(lines.join("\n")).not.toContain("password");

    errorSpy.mockRestore();
    exitSpy.mockRestore();
  });
});
