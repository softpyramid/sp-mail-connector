import net from "node:net";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config/load-config.js";
import { generateOperatorKey } from "../../src/crypto/keys.js";
import { createLogger } from "../../src/logging/logger.js";
import { runConnectionTest } from "../../src/mail/connection-test.js";

const greenmailHost = process.env.TEST_MAIL_HOST;
const proxyAdvertiseHost = process.env.TEST_PROXY_HOST;
const run = Boolean(greenmailHost && proxyAdvertiseHost);

/**
 * Capturing TCP proxy: records whether AUTH/LOGIN bytes appear on the wire
 * toward GreenMail's plain IMAP port while the client requires STARTTLS.
 *
 * Listens on all interfaces; clients connect via TEST_PROXY_HOST (compose DNS
 * alias for this container) so SSRF sees a private allowlisted hostname, not loopback.
 */
async function withCapturingProxy(
  upstreamHost: string,
  upstreamPort: number,
  advertiseHost: string,
  runTest: (proxyHost: string, proxyPort: number) => Promise<void>,
): Promise<{ sawAuthOrLogin: boolean; transcript: string }> {
  let transcript = "";
  let sawAuthOrLogin = false;

  const server = net.createServer((clientSocket) => {
    const upstream = net.connect({ host: upstreamHost, port: upstreamPort });
    clientSocket.on("data", (chunk) => {
      const text = chunk.toString("utf8");
      transcript += text;
      if (/\b(AUTHENTICATE|LOGIN)\b/i.test(text)) {
        sawAuthOrLogin = true;
      }
      upstream.write(chunk);
    });
    upstream.on("data", (chunk) => clientSocket.write(chunk));
    const closeBoth = () => {
      clientSocket.destroy();
      upstream.destroy();
    };
    clientSocket.on("error", closeBoth);
    upstream.on("error", closeBoth);
    clientSocket.on("close", () => upstream.destroy());
    upstream.on("close", () => clientSocket.destroy());
  });

  await new Promise<void>((resolve, reject) => {
    server.listen(0, "0.0.0.0", () => resolve());
    server.on("error", reject);
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    server.close();
    throw new Error("failed to bind capturing proxy");
  }

  try {
    await runTest(advertiseHost, address.port);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  return { sawAuthOrLogin, transcript };
}

describe.runIf(run)("IMAP STARTTLS against GreenMail plain IMAP", () => {
  it("returns security mismatch and sends no AUTH/LOGIN", async () => {
    const plainImapPort = Number(process.env.TEST_IMAP_PLAIN_PORT ?? "3143");
    const secret = "password-example-test";

    // GreenMail does not implement IMAP STARTTLS. Requiring STARTTLS against the
    // plain IMAP port must fail before credentials are sent.
    const capture = await withCapturingProxy(
      greenmailHost!,
      plainImapPort,
      proxyAdvertiseHost!,
      async (proxyHost, proxyPort) => {
        const { config } = loadConfig({
          PUBLIC_URL: "https://mail-connector.example.com",
          ENCRYPTION_KEY: generateOperatorKey(),
          MAIL_HOST_ALLOWLIST: `${proxyHost},${greenmailHost}`,
          MAIL_EXTRA_PORTS: `${proxyPort},3025,3143,3465,3993`,
        });
        const log = createLogger("error");

        const result = await runConnectionTest(
          {
            imap: {
              host: proxyHost,
              port: proxyPort,
              security: "starttls",
              username: "user@example.test",
              password: secret,
            },
            smtp: {
              // Unused when IMAP fails first; still required by the API.
              host: greenmailHost!,
              port: Number(process.env.TEST_SMTP_PORT ?? "3465"),
              security: "tls",
              username: "user@example.test",
              password: secret,
            },
            insecureConfirmed: true,
          },
          config,
          log,
        );

        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.failure.reason).toBe("security mismatch");
          expect(result.failure.protocol).toBe("imap");
        }
      },
    );

    expect(capture.sawAuthOrLogin).toBe(false);
    expect(capture.transcript).not.toMatch(/\bLOGIN\b/i);
    expect(capture.transcript).not.toMatch(/\bAUTHENTICATE\b/i);
  });
});
