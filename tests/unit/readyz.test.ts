import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config/load-config.js";
import { generateOperatorKey } from "../../src/crypto/keys.js";
import { createDb, destroyDb } from "../../src/db/client.js";
import { migrateUp } from "../../src/db/migrate.js";
import { checkReady, createReadyChecker } from "../../src/server/ready.js";

const dirs: string[] = [];

afterEach(async () => {
  while (dirs.length > 0) {
    const dir = dirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("/readyz live check", () => {
  it("goes from not-ready to ready after migrate runs", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sp-mail-readyz-"));
    dirs.push(dir);
    const dbPath = join(dir, "connector.db");
    const { config } = loadConfig({
      PUBLIC_URL: "https://mail-connector.example.com",
      ENCRYPTION_KEY: generateOperatorKey(),
      DATABASE_URL: `sqlite:${dbPath}`,
      AUTO_MIGRATE: "false",
    });
    const db = createDb(config);

    try {
      const before = await checkReady({
        keyLoaded: true,
        db,
        dialect: "sqlite",
      });
      expect(before).toBe(false);

      await migrateUp(db, "sqlite");

      const after = await checkReady({
        keyLoaded: true,
        db,
        dialect: "sqlite",
      });
      expect(after).toBe(true);
    } finally {
      await destroyDb(db);
    }
  });

  it("stays not-ready when the encryption key is missing", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sp-mail-readyz-"));
    dirs.push(dir);
    const { config } = loadConfig({
      PUBLIC_URL: "https://mail-connector.example.com",
      ENCRYPTION_KEY: generateOperatorKey(),
      DATABASE_URL: `sqlite:${join(dir, "connector.db")}`,
      AUTO_MIGRATE: "false",
    });
    const db = createDb(config);
    try {
      await migrateUp(db, "sqlite");
      expect(
        await checkReady({
          keyLoaded: false,
          db,
          dialect: "sqlite",
        }),
      ).toBe(false);
    } finally {
      await destroyDb(db);
    }
  });

  it("returns not-ready quickly when the DB ping hangs", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sp-mail-readyz-"));
    dirs.push(dir);
    const { config } = loadConfig({
      PUBLIC_URL: "https://mail-connector.example.com",
      ENCRYPTION_KEY: generateOperatorKey(),
      DATABASE_URL: `sqlite:${join(dir, "connector.db")}`,
      AUTO_MIGRATE: "false",
    });
    const db = createDb(config);
    try {
      await migrateUp(db, "sqlite");
      const started = Date.now();
      const ready = await checkReady({
        keyLoaded: true,
        db,
        dialect: "sqlite",
        pingTimeoutMs: 50,
        ping: () => new Promise(() => undefined),
      });
      const elapsed = Date.now() - started;
      expect(ready).toBe(false);
      expect(elapsed).toBeLessThan(500);
    } finally {
      await destroyDb(db);
    }
  });

  it("dedupes concurrent readiness checks onto one ping", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sp-mail-readyz-"));
    dirs.push(dir);
    const { config } = loadConfig({
      PUBLIC_URL: "https://mail-connector.example.com",
      ENCRYPTION_KEY: generateOperatorKey(),
      DATABASE_URL: `sqlite:${join(dir, "connector.db")}`,
      AUTO_MIGRATE: "false",
    });
    const db = createDb(config);
    try {
      await migrateUp(db, "sqlite");
      let pingCalls = 0;
      const isReady = createReadyChecker(
        {
          keyLoaded: true,
          db,
          dialect: "sqlite",
          ping: async () => {
            pingCalls += 1;
            await new Promise((resolve) => setTimeout(resolve, 40));
          },
        },
        5_000,
      );

      const [a, b] = await Promise.all([isReady(), isReady()]);
      expect(a).toBe(true);
      expect(b).toBe(true);
      expect(pingCalls).toBe(1);
    } finally {
      await destroyDb(db);
    }
  });
});
