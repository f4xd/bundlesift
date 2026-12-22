import { chmodSync } from "node:fs";
import path from "node:path";
import { defineConfig } from "vite";
import { toolDefines } from "../../scripts/tool-meta.mjs";

/**
 * Builds the command line tool into one file. The engine is bundled in, so the
 * file works from a checkout and from an install straight from the repository.
 * The parser and the YAML reader stay ordinary dependencies.
 */
export default defineConfig({
  root: import.meta.dirname,
  define: toolDefines(),
  plugins: [
    {
      name: "executable-output",
      apply: "build",
      closeBundle() {
        // So that the file can also be started directly from a checkout.
        chmodSync(path.join(import.meta.dirname, "dist", "cli.js"), 0o755);
      },
    },
  ],
  ssr: {
    noExternal: true,
    external: ["acorn", "acorn-loose", "yaml"],
  },
  build: {
    ssr: "src/cli.ts",
    outDir: "dist",
    emptyOutDir: true,
    target: "node22",
    minify: false,
    rolldownOptions: {
      output: {
        entryFileNames: "cli.js",
        banner: "#!/usr/bin/env node",
      },
    },
  },
});
