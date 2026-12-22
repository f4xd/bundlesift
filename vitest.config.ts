import { defineConfig } from "vitest/config";
import { toolDefines } from "./scripts/tool-meta.mjs";

export default defineConfig({
  define: toolDefines(),
  test: {
    include: ["packages/*/test/**/*.test.ts", "test/**/*.test.ts"],
    environment: "node",
    setupFiles: ["./test/no-network.ts"],
    testTimeout: 60_000,
  },
});
