import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { generateOperatorKey } from "../../src/crypto/keys.js";

describe("operator CLI allowlist and connections", () => {
  it("adds, lists, and removes allowlist patterns without printing secrets", () => {
    const dir = mkdtempSync(join(tmpdir(), "sp-mail-cli-"));
    const dbPath = join(dir, "cli.sqlite");
    const key = generateOperatorKey();
    const env = {
      ...process.env,
      PUBLIC_URL: "http://127.0.0.1:8080",
      ALLOW_INSECURE_LOCAL: "true",
      ENCRYPTION_KEY: key,
      DATABASE_URL: `sqlite:${dbPath}`,
      AUTO_MIGRATE: "true",
      ACCESS_MODE: "allowlist",
    };

    const add = spawnSync(
      "node",
      ["--import", "tsx", "src/cli.ts", "allowlist", "add", "user@example.test", "--note", "synthetic"],
      { cwd: process.cwd(), env, encoding: "utf8" },
    );
    expect(add.status).toBe(0);
    expect(add.stdout).toContain("user@example.test");
    expect(add.stdout).not.toContain(key);

    const list = spawnSync(
      "node",
      ["--import", "tsx", "src/cli.ts", "allowlist", "list"],
      { cwd: process.cwd(), env, encoding: "utf8" },
    );
    expect(list.status).toBe(0);
    expect(list.stdout).toContain("user@example.test");
    expect(list.stdout).not.toContain(key);

    const remove = spawnSync(
      "node",
      ["--import", "tsx", "src/cli.ts", "allowlist", "remove", "user@example.test"],
      { cwd: process.cwd(), env, encoding: "utf8" },
    );
    expect(remove.status).toBe(0);
    expect(remove.stdout).toContain("removed");

    const help = spawnSync(
      "node",
      ["--import", "tsx", "src/cli.ts", "help"],
      { cwd: process.cwd(), env, encoding: "utf8" },
    );
    expect(help.stdout).toContain("allowlist");
    expect(help.stdout).toContain("connections");
  });
});
