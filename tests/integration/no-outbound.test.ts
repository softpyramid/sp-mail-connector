import net from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { loadConfig } from "../../src/config/load-config.js";
import { generateOperatorKey } from "../../src/crypto/keys.js";

/**
 * ARCH 6.8: assert no outbound connections except configured mail hosts and database.
 * This harness patches net.connect / Socket.connect during a config+db open cycle.
 */
describe("no unexpected outbound connections", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("opens only the sqlite database path during migrate bootstrap", async () => {
    const seenHosts: string[] = [];
    const originalConnect = net.Socket.prototype.connect;

    vi.spyOn(net.Socket.prototype, "connect").mockImplementation(function (
      this: net.Socket,
      ...args: unknown[]
    ) {
      const first = args[0];
      if (typeof first === "object" && first && "host" in first) {
        seenHosts.push(String((first as { host: string }).host));
      } else if (typeof args[1] === "string") {
        seenHosts.push(args[1]);
      }
      throw new Error("outbound connection blocked by test harness");
    });

    const { config } = loadConfig({
      PUBLIC_URL: "https://mail-connector.example.com",
      ENCRYPTION_KEY: generateOperatorKey(),
      DATABASE_URL: "sqlite::memory:",
    });

    const { createDb, destroyDb } = await import("../../src/db/client.js");
    const { migrateUp } = await import("../../src/db/migrate.js");
    const db = createDb(config);
    try {
      await migrateUp(db, "sqlite");
    } finally {
      await destroyDb(db);
      net.Socket.prototype.connect = originalConnect;
    }

    expect(seenHosts).toEqual([]);
  });
});
