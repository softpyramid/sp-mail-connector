#!/usr/bin/env node
import {
  addAllowlistEntry,
  listAllowlist,
  removeAllowlistEntry,
} from "./access/allowlist.js";
import { loadConfig } from "./config/load-config.js";
import {
  disconnectConnection,
  listConnectionsPublic,
} from "./connections/store.js";
import { generateOperatorKey } from "./crypto/keys.js";
import { rotateConnectionKeys } from "./crypto/rotate.js";
import { createDb, destroyDb } from "./db/client.js";
import { migrateDown, migrateUp } from "./db/migrate.js";
import { createLogger } from "./logging/logger.js";
import { ConfigError } from "./errors.js";

function printHelp(): void {
  process.stdout.write(
    [
      "sp-mail-connector <command>",
      "",
      "Commands:",
      "  keygen                 Print a new 32-byte operator key (base64)",
      "  migrate                Apply pending migrations (use migrate down in CI tests only)",
      "  rotate-key             Rewrap connection data keys onto ENCRYPTION_KEY",
      "  allowlist list         List allowlist patterns",
      "  allowlist add <pattern> [--note text]",
      "  allowlist remove <pattern>",
      "  connections list       List connections (address and hosts only)",
      "  connections revoke <id>",
      "  connections purge <id> Same as revoke for this release",
      "  help                   Show this help",
      "",
    ].join("\n"),
  );
}

function parseNote(args: string[]): string | null {
  const idx = args.indexOf("--note");
  if (idx === -1) return null;
  return args.slice(idx + 1).join(" ").trim() || null;
}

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
    case "allowlist": {
      const sub = rest[0];
      const { config } = loadConfig();
      const db = createDb(config);
      try {
        if (config.autoMigrate) {
          await migrateUp(db, config.databaseDialect);
        }
        if (sub === "list") {
          const entries = await listAllowlist(db);
          for (const entry of entries) {
            process.stdout.write(
              `${entry.pattern}${entry.note ? `\t${entry.note}` : ""}\n`,
            );
          }
          return;
        }
        if (sub === "add") {
          const pattern = rest[1];
          if (!pattern) throw new ConfigError("allowlist add requires a pattern");
          const note = parseNote(rest.slice(2));
          const entry = await addAllowlistEntry(db, pattern, note);
          process.stdout.write(`${entry.pattern}\n`);
          return;
        }
        if (sub === "remove") {
          const pattern = rest[1];
          if (!pattern) throw new ConfigError("allowlist remove requires a pattern");
          const removed = await removeAllowlistEntry(db, pattern);
          process.stdout.write(removed ? "removed\n" : "not_found\n");
          return;
        }
        throw new ConfigError("allowlist commands: list | add | remove");
      } finally {
        await destroyDb(db);
      }
    }
    case "connections": {
      const sub = rest[0];
      const { config } = loadConfig();
      const db = createDb(config);
      try {
        if (config.autoMigrate) {
          await migrateUp(db, config.databaseDialect);
        }
        if (sub === "list") {
          const rows = await listConnectionsPublic(db);
          for (const row of rows) {
            process.stdout.write(
              [
                row.id,
                row.status,
                row.mailbox_address,
                `imap=${row.imap_host}:${row.imap_port}`,
                `smtp=${row.smtp_host}:${row.smtp_port}`,
              ].join("\t") + "\n",
            );
          }
          return;
        }
        if (sub === "revoke" || sub === "purge") {
          const id = rest[1];
          if (!id) throw new ConfigError(`connections ${sub} requires an id`);
          const ok = await disconnectConnection(db, id);
          process.stdout.write(ok ? "disconnected\n" : "not_found\n");
          return;
        }
        throw new ConfigError("connections commands: list | revoke | purge");
      } finally {
        await destroyDb(db);
      }
    }
    case "help":
    case "--help":
    case "-h":
    case undefined: {
      printHelp();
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
