import {
  assertConnectedPeerAllowed,
  resolveAndGuardHost,
} from "./ssrf.js";

/**
 * SSRF probe guards used by IMAP connection tests.
 * @internal Not part of the public API. Tests may inject overrides.
 */
export type ConnectionProbeGuards = {
  resolveHost?: typeof resolveAndGuardHost;
  assertPeer?: typeof assertConnectedPeerAllowed;
};

/**
 * Production default guards for IMAP probes.
 * @internal Prefer this factory over inlining SSRF imports at call sites.
 */
export function createDefaultImapProbeGuards(): Required<ConnectionProbeGuards> {
  return {
    resolveHost: resolveAndGuardHost,
    assertPeer: assertConnectedPeerAllowed,
  };
}
