const SENSITIVE_KEY =
  /(pass(word)?|secret|token|authorization|cookie|set-cookie|api[_-]?key|private[_-]?key|refresh|client_secret|imap_password|smtp_password|ciphertext|wrapped_dek|body|subject|attachment|content|message|address|mailbox|recipient|to|cc|bcc|from|email|connection[_-]?string|database[_-]?url)/i;

const BEARER_RE = /\bBearer\s+[A-Za-z0-9._\-+=/]+/gi;
const BASIC_RE = /\bBasic\s+[A-Za-z0-9._\-+=/]+/gi;
const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
/**
 * Query / key=value password params (URLs and libpq-style strings).
 * Matches password=, pass=, pwd=, sslpassword= (case-insensitive).
 * Bounded character class keeps matching linear-time.
 */
const KV_PASSWORD_RE =
  /([?&]|[\s;]|^)((?:password|pass|pwd|sslpassword)\s*=\s*)([^\s&#;]+)/gi;

function isSchemeChar(ch: string): boolean {
  return /[a-z0-9+.-]/i.test(ch);
}

function isSchemeStart(ch: string): boolean {
  return /[a-z]/i.test(ch);
}

/**
 * Scrub URL userinfo in linear time. Userinfo runs to the LAST @ before the
 * host so passwords may contain @ or be percent-encoded; empty user (:pass@host)
 * is allowed. Avoids polynomial regex backtracking (CodeQL).
 */
function redactUrlAuthority(value: string): string {
  let result = "";
  let i = 0;
  while (i < value.length) {
    const schemeSep = value.indexOf("://", i);
    if (schemeSep === -1) {
      result += value.slice(i);
      break;
    }

    let schemeStart = schemeSep;
    while (schemeStart > i && isSchemeChar(value[schemeStart - 1]!)) {
      schemeStart -= 1;
    }
    if (schemeStart >= schemeSep || !isSchemeStart(value[schemeStart]!)) {
      result += value.slice(i, schemeSep + 3);
      i = schemeSep + 3;
      continue;
    }

    result += value.slice(i, schemeSep + 3);
    const authStart = schemeSep + 3;
    let authEnd = authStart;
    while (authEnd < value.length) {
      const ch = value[authEnd]!;
      if (ch === "/" || ch === "?" || ch === "#" || ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
        break;
      }
      authEnd += 1;
    }

    const authority = value.slice(authStart, authEnd);
    const lastAt = authority.lastIndexOf("@");
    if (lastAt === -1) {
      result += authority;
    } else {
      const userinfo = authority.slice(0, lastAt);
      const hostPort = authority.slice(lastAt + 1);
      const colon = userinfo.indexOf(":");
      if (colon === -1) {
        result += authority;
      } else {
        const user = userinfo.slice(0, colon);
        result += `${user}:[REDACTED]@${hostPort}`;
      }
    }
    i = authEnd;
  }
  return result;
}

export function redactString(value: string): string {
  return redactUrlAuthority(value)
    .replace(KV_PASSWORD_RE, "$1$2[REDACTED]")
    .replace(BEARER_RE, "Bearer [REDACTED]")
    .replace(BASIC_RE, "Basic [REDACTED]")
    .replace(EMAIL_RE, "[REDACTED_ADDRESS]");
}

export function redactValue(value: unknown, keyHint = ""): unknown {
  if (SENSITIVE_KEY.test(keyHint)) {
    return "[REDACTED]";
  }
  if (typeof value === "string") {
    return redactString(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item));
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
      out[key] = redactValue(nested, key);
    }
    return out;
  }
  return value;
}

export function containsCanary(haystack: string, canary: string): boolean {
  return haystack.includes(canary);
}
