import { afterEach, describe, expect, it, vi } from "vitest";

/**
 * AC-9.5 / ARCH 6.8: no phone-home by default.
 */
describe("no telemetry / no unexpected outbound", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("does not call fetch during config and crypto imports", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    await import("../../src/config/load-config.js");
    await import("../../src/crypto/envelope.js");
    await import("../../src/logging/logger.js");
    await import("../../src/db/migrate.js");
    await import("../../src/mail/ssrf.js");

    expect(fetchMock).not.toHaveBeenCalled();
  });
});
