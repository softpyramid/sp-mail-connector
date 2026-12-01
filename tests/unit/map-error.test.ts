import { describe, expect, it } from "vitest";
import { mapConnectionError } from "../../src/mail/map-error.js";

describe("mapConnectionError", () => {
  it("maps authenticationFailed to wrong username or password", () => {
    const err = Object.assign(new Error("Login failed"), {
      authenticationFailed: true,
    });
    expect(mapConnectionError("imap", "mail.example.test", 993, "tls", err).reason).toBe(
      "wrong username or password",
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

  it("maps CONNECT_TIMEOUT, GREETING_TIMEOUT, and ETIMEDOUT to timed out before message text", () => {
    for (const code of ["CONNECT_TIMEOUT", "GREETING_TIMEOUT", "ETIMEDOUT"]) {
      expect(
        mapConnectionError("imap", "mail.example.test", 993, "tls", {
          message: "socket closed while connecting",
          code,
        }).reason,
      ).toBe("timed out");
    }
  });

  it("maps ETLS, ESOCKET, and STARTTLS-not-supported to security mismatch", () => {
    expect(
      mapConnectionError("imap", "mail.example.test", 993, "none", {
        message: "TLS socket error",
        code: "ETLS",
      }).reason,
    ).toBe("security mismatch");
    expect(
      mapConnectionError("smtp", "mail.example.test", 587, "starttls", {
        message: "ESOCKET TLS wrap failed",
        code: "ESOCKET",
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
  });

  it("maps plaintext-to-TLS-port greeting garbage/timeout to security mismatch", () => {
    expect(
      mapConnectionError(
        "imap",
        "mail.example.test",
        993,
        "tls",
        new Error("unexpected greeting garbage after timeout"),
      ).reason,
    ).toBe("security mismatch");
  });

  it("maps unknown errors to unexpected error instead of timed out", () => {
    expect(
      mapConnectionError(
        "imap",
        "mail.example.test",
        993,
        "tls",
        new Error("completely novel failure mode"),
      ).reason,
    ).toBe("unexpected error");
  });
});
