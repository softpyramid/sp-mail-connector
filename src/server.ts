import { createServer } from "node:http";
import { loadConfig } from "./config/load-config.js";
import { createDb, destroyDb } from "./db/client.js";
import { migrateUp } from "./db/migrate.js";
import { createLogger } from "./logging/logger.js";
import { ConfigError } from "./errors.js";
import { createApp } from "./http/app.js";

async function main(): Promise<void> {
  let loaded;
  try {
    loaded = loadConfig();
  } catch (error) {
    const message = error instanceof ConfigError ? error.message : "Invalid configuration.";
    console.error(message);
    process.exit(1);
  }

  const { config, keys } = loaded;
  const log = createLogger(config.logLevel, { component: "server" });

  if (config.allowInsecureLocal) {
    log.warn(
      "ALLOW_INSECURE_LOCAL is enabled. This is for local testing only and must not be used with real mail.",
    );
  }

  const db = createDb(config, log);

  if (config.autoMigrate) {
    await migrateUp(db, config.databaseDialect);
  }

  const handler = createApp({
    config,
    keys,
    db,
    log,
    dialect: config.databaseDialect,
    keyLoaded: Boolean(keys.primary),
  });

  const server = createServer(handler);

  const port = Number(process.env.PORT ?? "8080");
  server.listen(port, () => {
    log.info("listening", { port });
  });

  const shutdown = async (signal: string) => {
    log.info("shutdown", { signal });
    server.close();
    await destroyDb(db);
    process.exit(0);
  };
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
});
