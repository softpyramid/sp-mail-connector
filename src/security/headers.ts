export type PageSecurityHeaderOptions = {
  /**
   * Extra origins allowed in CSP `form-action` (in addition to `'self'`).
   * Must be derived only from already-validated URLs (e.g. registered OAuth
   * `redirect_uri` via `new URL(redirectUri).origin`).
   */
  formActionOrigins?: readonly string[];
};

function isSafeCspOrigin(origin: string): boolean {
  try {
    const parsed = new URL(origin);
    // Reject anything that is not a pure origin or that injects CSP tokens.
    if (parsed.origin !== origin) return false;
    if (/[;\s,]/.test(origin)) return false;
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function pageSecurityHeaders(
  publicUrl: URL,
  options?: PageSecurityHeaderOptions,
): Record<string, string> {
  const formActions = ["'self'"];
  for (const origin of options?.formActionOrigins ?? []) {
    if (isSafeCspOrigin(origin) && !formActions.includes(origin)) {
      formActions.push(origin);
    }
  }
  const headers: Record<string, string> = {
    "content-security-policy":
      `default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action ${formActions.join(" ")}; base-uri 'none'; frame-ancestors 'none'; object-src 'none'`,
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
  };
  if (publicUrl.protocol === "https:") {
    headers["strict-transport-security"] =
      "max-age=31536000; includeSubDomains";
  }
  return headers;
}

export function apiSecurityHeaders(): Record<string, string> {
  return {
    "x-content-type-options": "nosniff",
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
  };
}
