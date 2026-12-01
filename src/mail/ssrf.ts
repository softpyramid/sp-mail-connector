import { isIP } from "node:net";
import { lookup } from "node:dns/promises";
import { networkInterfaces } from "node:os";
import type { AppConfig } from "../config/types.js";
import { allowedMailPorts } from "../config/load-config.js";

export type ResolvedEndpoint = {
  hostname: string;
  port: number;
  /** Checked addresses. Connect to one of these; do not look up the hostname again. */
  addresses: string[];
};

export type SsrfDecision =
  | { ok: true; endpoint: ResolvedEndpoint }
  | { ok: false; reason: "port not allowed" | "server address not allowed" | "host not found" };

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return -1;
  }
  return (
    (((parts[0] as number) << 24) >>> 0) +
    ((parts[1] as number) << 16) +
    ((parts[2] as number) << 8) +
    (parts[3] as number)
  ) >>> 0;
}

function inCidrV4(ip: string, cidr: string): boolean {
  const [base, bitsRaw] = cidr.split("/");
  if (!base || bitsRaw === undefined) {
    return ip === cidr;
  }
  const bits = Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) {
    return false;
  }
  const ipInt = ipv4ToInt(ip);
  const baseInt = ipv4ToInt(base);
  if (ipInt < 0 || baseInt < 0) {
    return false;
  }
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

function normalizeIp(ip: string): string {
  if (ip.startsWith("::ffff:")) {
    return ip.slice("::ffff:".length);
  }
  return ip.toLowerCase();
}

function isLoopback(ip: string): boolean {
  const n = normalizeIp(ip);
  return n === "::1" || n.startsWith("127.");
}

function isLinkLocal(ip: string): boolean {
  const n = normalizeIp(ip);
  if (n.startsWith("169.254.")) {
    return true;
  }
  return n.startsWith("fe80:");
}

function isMulticast(ip: string): boolean {
  const n = normalizeIp(ip);
  if (n.startsWith("224.") || n.startsWith("239.")) {
    return true;
  }
  return n.startsWith("ff");
}

function isCloudMetadata(ip: string): boolean {
  const n = normalizeIp(ip);
  return n === "169.254.169.254" || n === "fd00:ec2::254";
}

function isUniqueLocalV6(ip: string): boolean {
  const n = normalizeIp(ip);
  return n.startsWith("fc") || n.startsWith("fd");
}

function isPrivateOrCgnat(ip: string): boolean {
  const n = normalizeIp(ip);
  if (n.startsWith("10.")) return true;
  if (n.startsWith("192.168.")) return true;
  if (n.startsWith("172.")) {
    const second = Number(n.split(".")[1]);
    if (second >= 16 && second <= 31) return true;
  }
  if (n.startsWith("100.")) {
    const second = Number(n.split(".")[1]);
    if (second >= 64 && second <= 127) return true; // CGNAT
  }
  return false;
}

export function localConnectorAddresses(): Set<string> {
  const out = new Set<string>();
  const ifaces = networkInterfaces();
  for (const entries of Object.values(ifaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      out.add(normalizeIp(entry.address));
    }
  }
  out.add("127.0.0.1");
  out.add("::1");
  return out;
}

function allowlistBypassesPrivate(hostname: string, ip: string, allowlist: string[]): boolean {
  const n = normalizeIp(ip);
  for (const entry of allowlist) {
    if (entry.includes("/")) {
      if (isIP(n) === 4 && inCidrV4(n, entry)) {
        return true;
      }
      continue;
    }
    if (entry.toLowerCase() === hostname.toLowerCase()) {
      return true;
    }
    if (normalizeIp(entry) === n) {
      return true;
    }
  }
  return false;
}

/**
 * Returns true when the address must be refused.
 * MAIL_HOST_ALLOWLIST may bypass only private/CGNAT refusals.
 * Loopback, link-local, metadata, multicast, ULA, and own addresses stay refused.
 */
export function isBlockedAddress(
  hostname: string,
  ip: string,
  allowlist: string[],
  ownAddresses: Set<string> = localConnectorAddresses(),
): boolean {
  const n = normalizeIp(ip);
  if (ownAddresses.has(n)) {
    return true;
  }
  if (isLoopback(n) || isLinkLocal(n) || isCloudMetadata(n) || isMulticast(n)) {
    return true;
  }
  if (isUniqueLocalV6(n)) {
    return true;
  }
  if (isPrivateOrCgnat(n)) {
    return !allowlistBypassesPrivate(hostname, n, allowlist);
  }
  return false;
}

export async function resolveAndGuardHost(
  hostname: string,
  port: number,
  config: AppConfig,
  ownAddresses: Set<string> = localConnectorAddresses(),
): Promise<SsrfDecision> {
  const ports = allowedMailPorts(config);
  if (!ports.has(port)) {
    return { ok: false, reason: "port not allowed" };
  }

  let addresses: string[];
  try {
    if (isIP(hostname)) {
      addresses = [normalizeIp(hostname)];
    } else {
      const results = await lookup(hostname, { all: true, verbatim: true });
      addresses = results.map((r) => normalizeIp(r.address));
    }
  } catch {
    return { ok: false, reason: "host not found" };
  }

  if (addresses.length === 0) {
    return { ok: false, reason: "host not found" };
  }

  for (const address of addresses) {
    if (isBlockedAddress(hostname, address, config.mailHostAllowlist, ownAddresses)) {
      // Distinct reason only. Never reveal resolved IPs or why.
      return { ok: false, reason: "server address not allowed" };
    }
  }

  return {
    ok: true,
    endpoint: { hostname, port, addresses },
  };
}

export function assertConnectedPeerAllowed(
  hostname: string,
  peerAddress: string,
  config: AppConfig,
  ownAddresses: Set<string> = localConnectorAddresses(),
): SsrfDecision {
  if (isBlockedAddress(hostname, peerAddress, config.mailHostAllowlist, ownAddresses)) {
    return { ok: false, reason: "server address not allowed" };
  }
  return {
    ok: true,
    endpoint: { hostname, port: 0, addresses: [normalizeIp(peerAddress)] },
  };
}
