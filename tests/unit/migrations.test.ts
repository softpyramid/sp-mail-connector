import { describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config/load-config.js";
import { generateOperatorKey } from "../../src/crypto/keys.js";
import { createDb, destroyDb } from "../../src/db/client.js";
import { migrateDown, migrateUp, migrationsCurrent } from "../../src/db/migrate.js";

describe("sqlite migrations", () => {
  it("applies and rolls back the initial schema", async () => {
    const { config } = loadConfig({
      PUBLIC_URL: "https://mail-connector.example.com",
      ENCRYPTION_KEY: generateOperatorKey(),
      DATABASE_URL: "sqlite::memory:",
    });
    const db = createDb(config);
    try {
      const up = await migrateUp(db, "sqlite");
      expect(up).toHaveLength(1);
      expect(await migrationsCurrent(db, "sqlite")).toBe(true);

      const tables = await db.introspection.getTables();
      const names = tables.map((t) => t.name).sort();
      for (const required of [
        "connections",
        "oauth_clients",
        "oauth_codes",
        "oauth_tokens",
        "send_records",
        "allowlist_entries",
        "audit_events",
      ]) {
        expect(names).toContain(required);
      }

      const down = await migrateDown(db, "sqlite");
      expect(down).toHaveLength(1);
      expect(await migrationsCurrent(db, "sqlite")).toBe(false);
    } finally {
      await destroyDb(db);
    }
  });
});
