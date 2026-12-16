import { createServer, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../../src/config/load-config.js";
import { generateOperatorKey } from "../../src/crypto/keys.js";
import { createDb, destroyDb, type Db } from "../../src/db/client.js";
import { migrateUp } from "../../src/db/migrate.js";
import { createApp, type AppDeps } from "../../src/http/app.js";
import { createLogger } from "../../src/logging/logger.js";
import type { OperatorKeyMaterial } from "../../src/crypto/keys.js";
import type { AppConfig } from "../../src/config/types.js";

export type TestApp = {
  server: Server;
  baseUrl: string;
  db: Db;
  config: AppConfig;
  keys: OperatorKeyMaterial;
  close: () => Promise<void>;
};

export type TestAppProbeHooks = Pick<
  AppDeps,
  "runConnectionTestFn" | "testImapFn" | "testSmtpFn"
>;

export async function startTestApp(options?: {
  accessMode?: "allowlist" | "open";
  mailHostAllowlist?: string;
  mailExtraPorts?: string;
  probes?: TestAppProbeHooks;
}): Promise<TestApp> {
  const dir = mkdtempSync(join(tmpdir(), "sp-mail-"));
  const dbPath = join(dir, "test.sqlite");
  const loaded = loadConfig({
    PUBLIC_URL: "http://127.0.0.1:0",
    ENCRYPTION_KEY: generateOperatorKey(),
    DATABASE_URL: `sqlite:${dbPath}`,
    ALLOW_INSECURE_LOCAL: "true",
    ACCESS_MODE: options?.accessMode ?? "allowlist",
    AUTO_MIGRATE: "true",
    INSTANCE_NAME: "Test Connector",
    ...(options?.mailHostAllowlist
      ? { MAIL_HOST_ALLOWLIST: options.mailHostAllowlist }
      : {}),
    ...(options?.mailExtraPorts
      ? { MAIL_EXTRA_PORTS: options.mailExtraPorts }
      : {}),
  });
  const runtimeConfig: AppConfig = { ...loaded.config };
  const db = createDb(runtimeConfig);
  await migrateUp(db, runtimeConfig.databaseDialect);
  const log = createLogger("error", { component: "test" });
  const probes = options?.probes ?? {};

  let baseUrl = "";
  const server = createServer((req, res) => {
    runtimeConfig.publicUrl = new URL(baseUrl);
    const handler = createApp({
      config: runtimeConfig,
      keys: loaded.keys,
      db,
      log,
      dialect: "sqlite",
      keyLoaded: true,
      ...probes,
    });
    handler(req, res);
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new Error("failed to bind test server");
  }
  baseUrl = `http://127.0.0.1:${addr.port}`;
  runtimeConfig.publicUrl = new URL(baseUrl);

  return {
    server,
    baseUrl,
    db,
    config: runtimeConfig,
    keys: loaded.keys,
    close: async () => {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await destroyDb(db);
    },
  };
}

export async function fetchJson(
  url: string,
  init?: RequestInit,
): Promise<{ status: number; json: Record<string, unknown>; headers: Headers }> {
  const res = await fetch(url, init);
  const json = (await res.json()) as Record<string, unknown>;
  return { status: res.status, json, headers: res.headers };
}
