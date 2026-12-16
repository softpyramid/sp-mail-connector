import { describe, expect, it, vi } from "vitest";
import { UNEXPECTED_ERROR_HINT } from "../../src/mail/failure-reasons.js";
import {
  mapAndLogConnectionError,
  mapConnectionError,
} from "../../src/mail/map-error.js";
import { createLogger } from "../../src/logging/logger.js";
import { containsCanary } from "../../src/logging/redact.js";

describe("mapConnectionError", () => {
  it("maps IMAP NO authenticationFailed to wrong username or password", () => {
    const err = Object.assign(new Error("Command failed"), {
      authenticationFailed: true,
      responseStatus: "NO",
    });
    expect(mapConnectionError("imap", "mail.example.test", 993, "tls", err).reason).toBe(
      "wrong username or password",
    );
  });

  it("maps IMAP BAD authenticationFailed to unexpected error", () => {
    const err = Object.assign(new Error("Command failed"), {
      authenticationFailed: true,
      responseStatus: "BAD",
    });
    expect(mapConnectionError("imap", "mail.example.test", 993, "tls", err).reason).toBe(
      "unexpected error",
    );
  });

  it("does not treat bare IMAP authenticationFailed without NO as wrong password", () => {
    const err = Object.assign(new Error("Command failed"), {
      authenticationFailed: true,
    });
    expect(mapConnectionError("imap", "mail.example.test", 993, "tls", err).reason).toBe(
      "unexpected error",
    );
  });

  it("maps SMTP EAUTH and 535 to wrong username or password", () => {
    expect(
      mapConnectionError("smtp", "mail.example.test", 465, "tls", {
        message: "Invalid login",
        code: "EAUTH",
      }).reason,
    ).toBe("wrong username or password");
    expect(
      mapConnectionError("smtp", "mail.example.test", 465, "tls", {
        message: "auth rejected",
        responseCode: 535,
      }).reason,
    ).toBe("wrong username or password");
  });

  it("maps Gmail 534 application-specific password before wrong-password", () => {
    const mapped = mapConnectionError("smtp", "smtp.gmail.com", 587, "starttls", {
      message: "534-5.7.9 Application-specific password required",
      code: "EAUTH",
      responseCode: 534,
    });
    expect(mapped.reason).toBe("server requires an app password");
  });

  it("maps M365 basic authentication is disabled before wrong-password", () => {
    const mapped = mapConnectionError("smtp", "smtp.office365.com", 587, "starttls", {
      message: "535 5.7.139 Authentication unsuccessful, basic authentication is disabled",
      code: "EAUTH",
      responseCode: 535,
    });
    expect(mapped.reason).toBe("login disabled by provider");
  });

  it("maps CONNECT_TIMEOUT, GREETING_TIMEOUT, and ETIMEDOUT to timed out", () => {
    for (const code of ["CONNECT_TIMEOUT", "GREETING_TIMEOUT", "ETIMEDOUT"]) {
      expect(
        mapConnectionError("imap", "mail.example.test", 993, "tls", {
          message: "socket closed while connecting",
          code,
        }).reason,
      ).toBe("timed out");
    }
  });

  it("does not map unknown errors to timed out via message text", () => {
    expect(
      mapConnectionError(
        "imap",
        "mail.example.test",
        993,
        "tls",
        new Error("operation timed out waiting for widget"),
      ).reason,
    ).toBe("unexpected error");
  });

  it("maps ETLS and STARTTLS-not-supported to security mismatch", () => {
    expect(
      mapConnectionError("imap", "mail.example.test", 993, "none", {
        message: "TLS socket error",
        code: "ETLS",
      }).reason,
    ).toBe("security mismatch");
    expect(
      mapConnectionError(
        "smtp",
        "mail.example.test",
        587,
        "starttls",
        new Error("STARTTLS not supported"),
      ).reason,
    ).toBe("security mismatch");
    expect(
      mapConnectionError(
        "imap",
        "mail.example.test",
        993,
        "tls",
        new Error("1408F10B:SSL routines:ssl3_get_record:wrong version number"),
      ).reason,
    ).toBe("security mismatch");
  });

  it("does not map bare ESOCKET or broad tls/ssl text to security mismatch", () => {
    expect(
      mapConnectionError("smtp", "mail.example.test", 587, "starttls", {
        message: "socket closed",
        code: "ESOCKET",
      }).reason,
    ).toBe("unexpected error");
    expect(
      mapConnectionError(
        "imap",
        "mail.example.test",
        993,
        "tls",
        new Error("upstream mentioned tls briefly"),
      ).reason,
    ).toBe("unexpected error");
    expect(
      mapConnectionError(
        "imap",
        "mail.example.test",
        993,
        "none",
        new Error("ssl is available on another port"),
      ).reason,
    ).toBe("unexpected error");
  });

  it("maps unknown errors to unexpected error with the exact DN-8 hint", () => {
    const imap = mapConnectionError(
      "imap",
      "mail.example.test",
      993,
      "tls",
      new Error("completely novel failure mode"),
    );
    expect(imap.reason).toBe("unexpected error");
    expect(imap.hint).toBe(UNEXPECTED_ERROR_HINT);
    expect(imap.hint).toBe(
      "Something went wrong while checking this server. Try again in a few minutes. If it keeps happening, ask whoever runs this connector to check its logs.",
    );

    const smtp = mapConnectionError(
      "smtp",
      "smtp.example.test",
      587,
      "starttls",
      new Error("completely novel failure mode"),
    );
    expect(smtp.reason).toBe("unexpected error");
    expect(smtp.hint).toBe(UNEXPECTED_ERROR_HINT);
  });
});

describe("mapAndLogConnectionError redaction", () => {
  it("redacts canary secrets from logs and keeps them out of the mapped result", () => {
    const CANARY = "CANARY-7f3a";
    const FAKE_PASSWORD = `not-a-real-password-${CANARY}`;
    const lines: string[] = [];
    const errorSpy = vi.spyOn(console, "error").mockImplementation((line: unknown) => {
      lines.push(String(line));
    });

    const mapped = mapAndLogConnectionError(
      createLogger("error", { component: "map-error-canary" }),
      "imap",
      "mail.example.test",
      993,
      "tls",
      new Error(
        `library blew up with password=${FAKE_PASSWORD} canary=${CANARY}`,
      ),
    );

    expect(mapped.reason).toBe("unexpected error");
    expect(mapped.hint).toBe(UNEXPECTED_ERROR_HINT);
    const resultJson = JSON.stringify(mapped);
    expect(containsCanary(resultJson, CANARY)).toBe(false);
    expect(containsCanary(resultJson, FAKE_PASSWORD)).toBe(false);
    expect(resultJson).not.toContain("library blew up");

    const joined = lines.join("\n");
    expect(joined.length).toBeGreaterThan(0);
    expect(containsCanary(joined, CANARY)).toBe(false);
    expect(containsCanary(joined, FAKE_PASSWORD)).toBe(false);
    expect(joined).toContain("[REDACTED]");

    errorSpy.mockRestore();
  });
});
