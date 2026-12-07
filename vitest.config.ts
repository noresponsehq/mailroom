import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    setupFiles: ["test/helpers/setup.ts"],
    include: ["test/**/*.test.ts"],
    globals: false,
    testTimeout: 15000
  }
});
