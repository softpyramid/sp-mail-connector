import net from "node:net";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config/load-config.js";
import { generateOperatorKey } from "../../src/crypto/keys.js";
import { createLogger } from "../../src/logging/logger.js";
import {
  testImap,
  type ConnectionProbeGuards,
} from "../../src/mail/connection-test.js";
import type { SsrfDecision } from "../../src/mail/ssrf.js";

type MockMode = "greet-then-drop" | "login-bad" | "login-garbage" | "login-no";

type MockServer = {
  host: string;
  port: number;
  close: () => Promise<void>;
};

const servers: MockServer[] = [];

afterEach(async () => {
  while (servers.length > 0) {
    const server = servers.pop();
    if (server) await server.close();
  }
});

function allowLocalGuards(host: string, port: number): ConnectionProbeGuards {
  const ok = (): SsrfDecision => ({
    ok: true,
    endpoint: { hostname: host, port, addresses: [host] },
  });
  return {
    resolveHost: async () => ok(),
    assertPeer: () => ok(),
  };
}

function startMockImap(mode: MockMode): Promise<MockServer> {
  return new Promise((resolve, reject) => {
    const server = net.createServer((socket) => {
      socket.write("* OK IMAP4rev1 mock ready\r\n");
      let buffer = "";
      socket.on("data", (chunk) => {
        if (mode === "greet-then-drop") {
          socket.destroy();
          return;
        }
        buffer += chunk.toString("binary");
        for (;;) {
          const idx = buffer.indexOf("\r\n");
          if (idx < 0) break;
          const line = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          const match = /^(\S+)\s+(\S+)/i.exec(line);
          if (!match?.[1] || !match[2]) continue;
          const tag = match[1];
          const cmd = match[2].toUpperCase();
          if (cmd === "CAPABILITY") {
            socket.write(
              `* CAPABILITY IMAP4rev1 AUTH=PLAIN AUTH=LOGIN\r\n${tag} OK CAPABILITY completed\r\n`,
            );
            continue;
          }
          if (cmd === "LOGIN" || cmd === "AUTHENTICATE") {
            if (mode === "login-bad") {
              socket.write(`${tag} BAD Command argument error\r\n`);
            } else if (mode === "login-garbage") {
              // Malformed tagged status (not OK/NO/BAD). ImapFlow sets
              // authenticationFailed without responseStatus=NO.
              socket.write(`${tag} WAT not-a-valid-imap-status\r\n`);
            } else if (mode === "login-no") {
              socket.write(`${tag} NO [AUTHENTICATIONFAILED] Authentication failed\r\n`);
            }
            continue;
          }
          socket.write(`${tag} BAD unexpected\r\n`);
        }
      });
    });

    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as AddressInfo;
      const mock: MockServer = {
        host: "127.0.0.1",
        port: addr.port,
        close: () =>
          new Promise((res, rej) => {
            server.close((err) => (err ? rej(err) : res()));
          }),
      };
      servers.push(mock);
      resolve(mock);
    });
  });
}

function testConfig(port: number) {
  return loadConfig({
    PUBLIC_URL: "https://mail-connector.example.com",
    ENCRYPTION_KEY: generateOperatorKey(),
    ALLOW_INSECURE_LOCAL: "true",
    DATABASE_URL: "sqlite::memory:",
    MAIL_EXTRA_PORTS: String(port),
  }).config;
}

describe("IMAP probe N1/N2 against mock servers", () => {
  it("N1: greet-then-drop with security none keeps the process up and returns unexpected error", async () => {
    const mock = await startMockImap("greet-then-drop");
    const crashes: unknown[] = [];
    const onUncaught = (err: unknown) => {
      crashes.push(err);
    };
    const onRejection = (err: unknown) => {
      crashes.push(err);
    };
    process.on("uncaughtException", onUncaught);
    process.on("unhandledRejection", onRejection);

    try {
      const result = await testImap(
        {
          host: mock.host,
          port: mock.port,
          security: "none",
          username: "user@example.test",
          password: "secret",
        },
        testConfig(mock.port),
        createLogger("error"),
        allowLocalGuards(mock.host, mock.port),
      );

      // Allow late ImapFlow 'error' / authenticate activity after return.
      await new Promise((r) => setTimeout(r, 250));

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.reason).toBe("unexpected error");
        expect(result.reason).not.toBe("server address not allowed");
      }
      expect(crashes).toEqual([]);
    } finally {
      process.off("uncaughtException", onUncaught);
      process.off("unhandledRejection", onRejection);
    }
  });

  it("N2: LOGIN BAD maps to unexpected error", async () => {
    const mock = await startMockImap("login-bad");
    const result = await testImap(
      {
        host: mock.host,
        port: mock.port,
        security: "none",
        username: "user@example.test",
        password: "secret",
      },
      testConfig(mock.port),
      createLogger("error"),
      allowLocalGuards(mock.host, mock.port),
    );
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reason).toBe("unexpected error");
    }
  });

  it("N2: garbage LOGIN response maps to unexpected error", async () => {
    const mock = await startMockImap("login-garbage");
    const result = await testImap(
      {
        host: mock.host,
        port: mock.port,
        security: "none",
        username: "user@example.test",
        password: "secret",
      },
      testConfig(mock.port),
      createLogger("error"),
      allowLocalGuards(mock.host, mock.port),
    );
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reason).toBe("unexpected error");
    }
  });

  it("N2: LOGIN NO authentication failure still maps to wrong username or password", async () => {
    const mock = await startMockImap("login-no");
    const result = await testImap(
      {
        host: mock.host,
        port: mock.port,
        security: "none",
        username: "user@example.test",
        password: "wrong-password",
      },
      testConfig(mock.port),
      createLogger("error"),
      allowLocalGuards(mock.host, mock.port),
    );
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reason).toBe("wrong username or password");
    }
  });
});
