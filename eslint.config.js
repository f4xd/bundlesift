// @ts-check
import js from "@eslint/js";
import { defineConfig, globalIgnores } from "eslint/config";
import globals from "globals";
import tseslint from "typescript-eslint";

export default defineConfig(
  globalIgnores([
    "**/dist/**",
    "**/node_modules/**",
    "coverage/**",
    "packages/web/sample/**",
    "packages/core/src/env.d.ts",
  ]),
  {
    files: ["**/*.{ts,mts}"],
    extends: [js.configs.recommended, tseslint.configs.recommendedTypeChecked],
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      eqeqeq: ["error", "always", { null: "ignore" }],
      "no-console": "error",
      "@typescript-eslint/consistent-type-imports": ["error", { fixStyle: "inline-type-imports" }],
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      "@typescript-eslint/no-floating-promises": "error",
      "@typescript-eslint/switch-exhaustiveness-check": ["error", { considerDefaultExhaustiveForUnions: true }],
    },
  },
  {
    // The engine must run unchanged in Node, in a browser and in a Web Worker,
    // and it must not be able to reach the network. The type checker enforces
    // the first part (packages/core/tsconfig.src.json loads no platform types);
    // these rules say why, right where someone would try.
    files: ["packages/core/src/**/*.ts"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: ["node:*", "fs", "path", "os", "http", "https", "net", "child_process", "crypto"],
              message: "The engine uses no Node APIs.",
            },
          ],
        },
      ],
      "no-restricted-globals": [
        "error",
        ...["process", "Buffer", "require", "global", "__dirname", "__filename"].map((name) => ({
          name,
          message: "The engine uses no Node APIs.",
        })),
        ...["window", "document", "navigator", "self", "localStorage"].map((name) => ({
          name,
          message: "The engine uses no browser APIs.",
        })),
        ...["fetch", "XMLHttpRequest", "WebSocket", "EventSource", "importScripts"].map((name) => ({
          name,
          message: "The engine never uses the network.",
        })),
      ],
    },
  },
  {
    files: ["**/*.{js,mjs}"],
    extends: [js.configs.recommended, tseslint.configs.disableTypeChecked],
    languageOptions: { globals: globals.node },
  },
);
