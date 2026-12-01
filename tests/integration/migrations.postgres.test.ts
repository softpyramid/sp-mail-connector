import { describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config/load-config.js";
import { generateOperatorKey } from "../../src/crypto/keys.js";
import { createDb, destroyDb } from "../../src/db/client.js";
import { migrateDown, migrateUp, migrationsCurrent } from "../../src/db/migrate.js";

const postgresUrl = process.env.TEST_DATABASE_URL;

describe.runIf(Boolean(postgresUrl))("postgres migrations", () => {
  it("applies and rolls back on Postgres", async () => {
    const { config } = loadConfig({
      PUBLIC_URL: "https://mail-connector.example.com",
      ENCRYPTION_KEY: generateOperatorKey(),
      DATABASE_URL: postgresUrl,
    });
    const db = createDb(config);
    try {
      await migrateDown(db, "postgres");
      const up = await migrateUp(db, "postgres");
      expect(up.length).toBeGreaterThanOrEqual(0);
      expect(await migrationsCurrent(db, "postgres")).toBe(true);
      const down = await migrateDown(db, "postgres");
      expect(down.length).toBeGreaterThanOrEqual(0);
      expect(await migrationsCurrent(db, "postgres")).toBe(false);
    } finally {
      await destroyDb(db);
    }
  });
});
