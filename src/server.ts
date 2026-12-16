import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { loadConfig } from "./config/load-config.js";
import { createDb, destroyDb, type Db } from "./db/client.js";
import { migrateUp } from "./db/migrate.js";
import { createLogger } from "./logging/logger.js";
import { ConfigError } from "./errors.js";
import { createReadyChecker } from "./server/ready.js";

type AppState = {
  db: Db;
  keyLoaded: boolean;
  dialect: "sqlite" | "postgres";
};

async function readJson(
  _req: IncomingMessage,
  res: ServerResponse,
  status: number,
  body: Record<string, unknown>,
): Promise<void> {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(payload),
    "cache-control": "no-store",
  });
  res.end(payload);
}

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
  const state: AppState = {
    db,
    keyLoaded: Boolean(keys.primary),
    dialect: config.databaseDialect,
  };

  if (config.autoMigrate) {
    await migrateUp(db, config.databaseDialect);
  }

  const isReady = createReadyChecker({
    keyLoaded: state.keyLoaded,
    db: state.db,
    dialect: state.dialect,
  });

  const server = createServer((req, res) => {
    const url = req.url ?? "/";
    if (req.method === "GET" && url.startsWith("/healthz")) {
      void readJson(req, res, 200, { ok: true });
      return;
    }
    if (req.method === "GET" && url.startsWith("/readyz")) {
      void (async () => {
        const ready = await isReady();
        if (!ready) {
          await readJson(req, res, 503, { ok: false });
          return;
        }
        await readJson(req, res, 200, { ok: true });
      })();
      return;
    }
    void readJson(req, res, 404, { ok: false, error: "not_found" });
  });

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
