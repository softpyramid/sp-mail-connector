#!/usr/bin/env node
/* eslint-env node */
/**
 * Minimal TCP proxy that forwards to GreenMail plain IMAP and records whether
 * AUTHENTICATE/LOGIN appear on the client→server path.
 */
import net from "node:net";
import fs from "node:fs";

const listenPort = Number(process.env.LISTEN_PORT ?? "3143");
const upstreamHost = process.env.UPSTREAM_HOST ?? "mail";
const upstreamPort = Number(process.env.UPSTREAM_PORT ?? "3143");
const logPath = process.env.AUTH_LOG_PATH ?? "/tmp/imap-auth.log";

fs.writeFileSync(logPath, "");

const server = net.createServer((client) => {
  const upstream = net.connect({ host: upstreamHost, port: upstreamPort });
  client.on("data", (chunk) => {
    const text = chunk.toString("utf8");
    if (/\b(AUTHENTICATE|LOGIN)\b/i.test(text)) {
      fs.appendFileSync(logPath, text);
    }
    upstream.write(chunk);
  });
  upstream.on("data", (chunk) => client.write(chunk));
  const closeBoth = () => {
    client.destroy();
    upstream.destroy();
  };
  client.on("error", closeBoth);
  upstream.on("error", closeBoth);
  client.on("close", () => upstream.destroy());
  upstream.on("close", () => client.destroy());
});

server.listen(listenPort, "0.0.0.0", () => {
  console.log(`imap-capturing-proxy listening on ${listenPort} -> ${upstreamHost}:${upstreamPort}`);
});
