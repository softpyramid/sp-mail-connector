#!/usr/bin/env node
import { loadConfig } from "./config/load-config.js";
import { generateOperatorKey } from "./crypto/keys.js";
import { rotateConnectionKeys } from "./crypto/rotate.js";
import { createDb, destroyDb } from "./db/client.js";
import { migrateDown, migrateUp } from "./db/migrate.js";
import { createLogger } from "./logging/logger.js";
import { ConfigError } from "./errors.js";

async function main(argv: string[]): Promise<void> {
  const [, , command, ...rest] = argv;
  const log = createLogger("info", { component: "cli" });

  switch (command) {
    case "keygen": {
      process.stdout.write(`${generateOperatorKey()}\n`);
      return;
    }
    case "migrate": {
      const direction = rest[0] === "down" ? "down" : "up";
      const { config } = loadConfig();
      const db = createDb(config);
      try {
        const results =
          direction === "down"
            ? await migrateDown(db, config.databaseDialect)
            : await migrateUp(db, config.databaseDialect);
        log.info("migrate complete", { direction, results });
      } finally {
        await destroyDb(db);
      }
      return;
    }
    case "rotate-key": {
      const { config, keys } = loadConfig();
      const db = createDb(config);
      try {
        if (config.autoMigrate) {
          await migrateUp(db, config.databaseDialect);
        }
        const result = await rotateConnectionKeys(db, keys);
        log.info("rotate-key complete", result);
      } finally {
        await destroyDb(db);
      }
      return;
    }
    case "help":
    case "--help":
    case "-h":
    case undefined: {
      process.stdout.write(
        [
          "sp-mail-connector <command>",
          "",
          "Commands:",
          "  keygen       Print a new 32-byte operator key (base64)",
          "  migrate      Apply pending migrations (use migrate down in CI tests only)",
          "  rotate-key   Rewrap connection data keys onto ENCRYPTION_KEY",
          "  help         Show this help",
          "",
        ].join("\n"),
      );
      return;
    }
    default: {
      throw new ConfigError(`Unknown command: ${command}`);
    }
  }
}

main(process.argv).catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error(message);
  process.exitCode = 1;
});
