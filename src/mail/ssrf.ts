import { BlockList, isIP } from "node:net";
import { lookup } from "node:dns/promises";
import { networkInterfaces } from "node:os";
import ipaddr from "ipaddr.js";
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

type CanonicalAddress = {
  /** Address string used for BlockList / comparisons after unwrapping. */
  checkIp: string;
  /** 4 or 6 for the address family of checkIp. */
  family: 4 | 6;
  /** Original normalized form (for connecting / logging avoidance). */
  connectIp: string;
};

const hardBlocked = new BlockList();
// IPv4 hard-refused ranges (never allowlist-bypassable)
hardBlocked.addSubnet("0.0.0.0", 8, "ipv4"); // "this" network
hardBlocked.addSubnet("127.0.0.0", 8, "ipv4"); // loopback
hardBlocked.addSubnet("169.254.0.0", 16, "ipv4"); // link-local (incl. metadata)
hardBlocked.addSubnet("192.0.0.0", 24, "ipv4"); // IETF protocol assignments
hardBlocked.addSubnet("198.18.0.0", 15, "ipv4"); // benchmarking
hardBlocked.addSubnet("224.0.0.0", 4, "ipv4"); // multicast
hardBlocked.addSubnet("240.0.0.0", 4, "ipv4"); // reserved / class E
hardBlocked.addAddress("255.255.255.255", "ipv4"); // broadcast
// IPv6 hard-refused ranges
hardBlocked.addAddress("::", "ipv6"); // unspecified
hardBlocked.addAddress("::1", "ipv6"); // loopback
hardBlocked.addSubnet("fe80::", 10, "ipv6"); // link-local
hardBlocked.addSubnet("ff00::", 8, "ipv6"); // multicast
hardBlocked.addAddress("fd00:ec2::254", "ipv6"); // AWS IMDS v2 IPv6

const privateOrCgnat = new BlockList();
privateOrCgnat.addSubnet("10.0.0.0", 8, "ipv4");
privateOrCgnat.addSubnet("172.16.0.0", 12, "ipv4");
privateOrCgnat.addSubnet("192.168.0.0", 16, "ipv4");
privateOrCgnat.addSubnet("100.64.0.0", 10, "ipv4"); // CGNAT
privateOrCgnat.addSubnet("fc00::", 7, "ipv6"); // unique local

function ipv4FromBytes(bytes: number[]): string {
  return `${bytes[0]}.${bytes[1]}.${bytes[2]}.${bytes[3]}`;
}

/**
 * Canonicalize an IP string: unwrap IPv4-mapped (::ffff:x), IPv4-compatible (::x.x.x.x),
 * and NAT64 (64:ff9b::/96) embedded IPv4 so blocking applies to the real v4 address.
 */
export function canonicalizeAddress(raw: string): CanonicalAddress {
  const trimmed = raw.trim();
  let parsed: ipaddr.IPv4 | ipaddr.IPv6;
  try {
    parsed = ipaddr.parse(trimmed);
  } catch {
    // Fall back to Node's view; unknown forms are refused by the caller.
    const family = isIP(trimmed);
    if (family === 4 || family === 6) {
      return { checkIp: trimmed.toLowerCase(), family, connectIp: trimmed };
    }
    throw new Error("invalid address");
  }

  if (parsed.kind() === "ipv4") {
    const ip = parsed.toString();
    return { checkIp: ip, family: 4, connectIp: ip };
  }

  const v6 = parsed as ipaddr.IPv6;
  const normalized = v6.toNormalizedString();
  const bytes = v6.toByteArray();

  // IPv4-mapped: ::ffff:x.x.x.x and hex form ::ffff:7f00:1
  if (v6.isIPv4MappedAddress()) {
    const v4 = v6.toIPv4Address().toString();
    return { checkIp: v4, family: 4, connectIp: normalized };
  }

  // NAT64 well-known prefix 64:ff9b::/96 → 0064:ff9b:0000:0000:0000:0000:xxxx:xxxx
  if (
    bytes[0] === 0x00 &&
    bytes[1] === 0x64 &&
    bytes[2] === 0xff &&
    bytes[3] === 0x9b &&
    bytes.slice(4, 12).every((b) => b === 0)
  ) {
    const v4 = ipv4FromBytes(bytes.slice(12));
    return { checkIp: v4, family: 4, connectIp: normalized };
  }

  // Deprecated IPv4-compatible: ::x.x.x.x (96 zero bits), excluding :: and ::1
  const first96Zero = bytes.slice(0, 12).every((b) => b === 0);
  const last32 = bytes.slice(12);
  const isUnspecified = last32.every((b) => b === 0);
  const isLoopbackV6 = last32[0] === 0 && last32[1] === 0 && last32[2] === 0 && last32[3] === 1;
  if (first96Zero && !isUnspecified && !isLoopbackV6) {
    const v4 = ipv4FromBytes(last32);
    return { checkIp: v4, family: 4, connectIp: normalized };
  }

  return { checkIp: normalized, family: 6, connectIp: normalized };
}

function inCidrV4(ip: string, cidr: string): boolean {
  try {
    const [base, bitsRaw] = cidr.split("/");
    if (!base || bitsRaw === undefined) {
      return ipaddr.parse(ip).toString() === ipaddr.parse(cidr).toString();
    }
    const bits = Number(bitsRaw);
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) {
      return false;
    }
    const addr = ipaddr.parse(ip);
    const network = ipaddr.parse(base);
    if (addr.kind() !== "ipv4" || network.kind() !== "ipv4") {
      return false;
    }
    return addr.match(network, bits);
  } catch {
    return false;
  }
}

export function localConnectorAddresses(): Set<string> {
  const out = new Set<string>();
  const ifaces = networkInterfaces();
  for (const entries of Object.values(ifaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      try {
        const canonical = canonicalizeAddress(entry.address);
        out.add(canonical.checkIp);
      } catch {
        out.add(entry.address.toLowerCase());
      }
    }
  }
  out.add("127.0.0.1");
  out.add("::1");
  return out;
}

function allowlistBypassesPrivate(hostname: string, checkIp: string, allowlist: string[]): boolean {
  for (const entry of allowlist) {
    if (entry.includes("/")) {
      if (isIP(checkIp) === 4 && inCidrV4(checkIp, entry)) {
        return true;
      }
      continue;
    }
    if (entry.toLowerCase() === hostname.toLowerCase()) {
      return true;
    }
    try {
      if (canonicalizeAddress(entry).checkIp === checkIp) {
        return true;
      }
    } catch {
      if (entry.toLowerCase() === checkIp.toLowerCase()) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Returns true when the address must be refused.
 * MAIL_HOST_ALLOWLIST may bypass only private/CGNAT/ULA refusals.
 * Loopback, link-local, metadata, multicast, reserved, and own addresses stay refused.
 */
export function isBlockedAddress(
  hostname: string,
  ip: string,
  allowlist: string[],
  ownAddresses: Set<string> = localConnectorAddresses(),
): boolean {
  let canonical: CanonicalAddress;
  try {
    canonical = canonicalizeAddress(ip);
  } catch {
    return true;
  }

  const { checkIp, family } = canonical;
  const type = family === 4 ? "ipv4" : "ipv6";

  if (ownAddresses.has(checkIp)) {
    return true;
  }

  if (hardBlocked.check(checkIp, type)) {
    return true;
  }

  // Cloud metadata IPv4 is inside 169.254.0.0/16 (already hard-blocked); keep explicit for clarity.
  if (checkIp === "169.254.169.254") {
    return true;
  }

  if (privateOrCgnat.check(checkIp, type)) {
    return !allowlistBypassesPrivate(hostname, checkIp, allowlist);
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
      const canonical = canonicalizeAddress(hostname);
      addresses = [canonical.connectIp];
    } else {
      const results = await lookup(hostname, { all: true, verbatim: true });
      addresses = results.map((r) => canonicalizeAddress(r.address).connectIp);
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
  let connectIp = peerAddress;
  try {
    connectIp = canonicalizeAddress(peerAddress).connectIp;
  } catch {
    return { ok: false, reason: "server address not allowed" };
  }
  return {
    ok: true,
    endpoint: { hostname, port: 0, addresses: [connectIp] },
  };
}
