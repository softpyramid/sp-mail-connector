export const COPY = {
  allowlistRefused:
    "This instance only accepts addresses its operator has allowed.",
  invalidRequestHeading: "You can close this page.",
  invalidRequestBody:
    "This sign-in link is not valid, so nothing happens here.",
  tooManyAttempts:
    "Too many attempts. Wait a few minutes, then try again.",
  cancelReturn: "Cancel and return to Grok Bot",
  returnToGrok: "Return to Grok Bot",
  incomingReconnectedOutgoingNeedsUpdate:
    "Incoming reconnected. Outgoing login needs updating.",
  reconnected: "Reconnected",
  serverAddressNotAllowed:
    "This server address can't be used. Use the public server name from your mail provider.",
  loginDisabledByProvider:
    "This mail provider has turned off password sign-in for mail apps, so the Mail Connector can't use this mailbox. Your provider may offer another way to connect it to Grok Bot.",
  pleaseReconnect: "please reconnect",
} as const;

export function retryAfterMinutesCopy(retryAfterSeconds: number): string {
  const minutes = Math.max(1, Math.ceil(retryAfterSeconds / 60));
  return `Too many attempts. Try again in about ${minutes} minute${minutes === 1 ? "" : "s"}.`;
}
