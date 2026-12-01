import { describe, expect, it } from "vitest";
import { requiresInsecureConfirmation } from "../../src/mail/security.js";

describe("AC-1.6 insecure confirmation", () => {
  it("requires confirmation when either side is none", () => {
    expect(requiresInsecureConfirmation("none", "tls")).toBe(true);
    expect(requiresInsecureConfirmation("tls", "none")).toBe(true);
    expect(requiresInsecureConfirmation("tls", "starttls")).toBe(false);
  });
});
