import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts"],
    pool: "forks",
    hookTimeout: 60_000,
    testTimeout: 60_000,
  },
});
