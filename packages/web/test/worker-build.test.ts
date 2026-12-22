import { parse } from "acorn";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { describe, expect, test } from "vitest";
import { findNetworkUse, FORBIDDEN_NAMES } from "../scripts/network-scan.mjs";
import { built, DIST } from "./built.ts";

describe("the built worker cannot reach the network", () => {
  const worker = built("worker.js");

  test("the scan of the built file finds nothing", () => {
    expect(findNetworkUse(worker)).toEqual([]);
  });

  test("none of the network API names appear anywhere in the text", () => {
    // Stated here directly as well, so that this test does not rest on the scan helper alone.
    for (const name of ["fetch", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "importScripts"]) {
      expect(worker.includes(name), name).toBe(false);
    }
    expect(/\bimport\s*\(/.test(worker)).toBe(false);
  });

  test("it is one module with no imports, no re-exports and no dynamic import", () => {
    const program = parse(worker, { ecmaVersion: "latest", sourceType: "module" });
    const kinds = new Set<string>();
    const visit = (value: unknown): void => {
      if (value === null || typeof value !== "object") return;
      if (Array.isArray(value)) {
        value.forEach(visit);
        return;
      }
      const node = value as { type?: unknown };
      if (typeof node.type === "string") kinds.add(node.type);
      Object.values(node).forEach(visit);
    };
    visit(program);
    for (const kind of [
      "ImportDeclaration",
      "ImportExpression",
      "ExportAllDeclaration",
      "ExportNamedDeclaration",
      "ExportDefaultDeclaration",
      "MetaProperty",
    ]) {
      expect(kinds.has(kind), kind).toBe(false);
    }
    expect(kinds.has("CallExpression")).toBe(true);
  });

  test("it stays small", () => {
    const bytes = Buffer.byteLength(worker);
    const gzipped = gzipSync(worker).length;
    process.stderr.write(`worker.js: ${(bytes / 1024).toFixed(1)} kB, ${(gzipped / 1024).toFixed(1)} kB gzipped\n`);
    // A budget, to notice when a change or a dependency makes it grow a lot.
    expect(bytes).toBeLessThan(330 * 1024);
    expect(gzipped).toBeLessThan(100 * 1024);
  });
});

describe("the scan itself catches what it should", () => {
  const caught: Array<[string, string]> = [
    ["a direct call", 'fetch("/x");'],
    ["a call through the global object", 'self.fetch("/x");'],
    ["a name in a string, for a computed lookup", 'self["fetch"]("/x");'],
    ["a name in a template", "const n = `fetch`; self[n]('/x');"],
    ["an identifier written with an escape", 'f\\u0065tch("/x");'],
    ["the classic request class", "new XMLHttpRequest();"],
    ["a socket", 'new WebSocket("wss://x.example");'],
    ["a server-sent event stream", 'new EventSource("/s");'],
    ["a beacon", 'navigator.sendBeacon("/b");'],
    ["loading more script", 'importScripts("x.js");'],
    ["a dynamic import", 'import("./x.js");'],
    ["a dynamic import with white space", 'import ("./x.js");'],
    ["a static import", 'import x from "./x.js"; x();'],
    ["a side-effect import", 'import "./x.js";'],
    ["a re-export", 'export * from "./x.js";'],
    ["a named re-export", 'export { a } from "./x.js";'],
    ["a name inside a comment", "/* uses fetch */ a();"],
  ];

  test.each(caught)("%s", (_title, source) => {
    expect(findNetworkUse(source).length).toBeGreaterThan(0);
  });

  test("ordinary code passes", () => {
    expect(
      findNetworkUse('const a = [1, 2].map((n) => n * 2); postMessage({ a, text: "imports and exports are words" });'),
    ).toEqual([]);
    expect(FORBIDDEN_NAMES).toHaveLength(6);
  });

  test("text that does not parse is reported, not passed", () => {
    expect(findNetworkUse("this is not javascript {")).toEqual([expect.stringContaining("does not parse") as string]);
  });
});

describe("the other files of the build", () => {
  test("index.js is self-contained and exports the client", async () => {
    const source = built("index.js");
    expect(source).not.toMatch(/^\s*import\s/m);
    expect(findNetworkUse(source)).toEqual([]);
    const module = (await import(/* @vite-ignore */ `${DIST}index.js`)) as Record<string, unknown>;
    expect(Object.keys(module).sort()).toEqual([
      "DEFAULT_MAX_BYTES",
      "HARD_MAX_BYTES",
      "MAX_FILES",
      "SAMPLE_OPTIONS",
      "createClient",
    ]);
    expect(module["DEFAULT_MAX_BYTES"]).toBe(20 * 1024 * 1024);
    expect(module["SAMPLE_OPTIONS"]).toEqual({ site: "example.com" });
  });

  test("index.d.ts has no imports and compiles on its own, with a browser Worker", () => {
    const types = built("index.d.ts");
    expect(types).not.toMatch(/\bfrom\s+["']/);
    expect(types).not.toMatch(/^\s*import\s/m);
    for (const name of [
      "Report",
      "Findings",
      "EndpointFinding",
      "AnalyzeRequest",
      "ProgressMessage",
      "ResultMessage",
      "ErrorMessage",
      "WorkerResponse",
      "createClient",
      "AnalysisClient",
    ]) {
      expect(types, name).toMatch(new RegExp(`export (?:declare )?(?:interface|type|function|const) ${name}\\b`));
    }
    // A page outside this workspace: only the built files, the DOM types and the compiler.
    const directory = mkdtempSync(path.join(tmpdir(), "types-check-"));
    try {
      writeFileSync(path.join(directory, "index.d.ts"), types);
      writeFileSync(
        path.join(directory, "page.ts"),
        [
          'import { createClient, type Report, type WorkerResponse, type AnalyzeRequest } from "./index.js";',
          'const worker = new Worker("blob:x", { type: "module" });',
          "const client = createClient(worker);",
          'const request: AnalyzeRequest = { type: "analyze", id: "1", files: [{ name: "a.js", source: "" }], options: { site: "example.com" } };',
          "worker.postMessage(request);",
          "worker.onmessage = (event: MessageEvent<WorkerResponse>) => {",
          '  if (event.data.type === "result") { const report: Report = event.data.report; console.log(report.findings.endpoints.length); }',
          '  if (event.data.type === "progress") console.log(event.data.stage, event.data.done, event.data.total);',
          '  if (event.data.type === "error") console.log(event.data.message);',
          "};",
          'export const outcome = client.analyze([{ name: "a.js", source: "" }], { revealSecrets: false }, (progress) => console.log(progress.stage));',
          "",
        ].join("\n"),
      );
      writeFileSync(
        path.join(directory, "tsconfig.json"),
        JSON.stringify({
          compilerOptions: {
            strict: true,
            noEmit: true,
            target: "ES2022",
            module: "ESNext",
            moduleResolution: "bundler",
            lib: ["ES2022", "DOM"],
            types: [],
            skipLibCheck: false,
          },
          files: ["page.ts", "index.d.ts"],
        }),
      );
      const tsc = fileURLToPath(new URL("../../../node_modules/typescript/bin/tsc", import.meta.url));
      let output = "";
      try {
        execFileSync(process.execPath, [tsc, "-p", directory], { encoding: "utf8", stdio: "pipe" });
      } catch (error) {
        output = String((error as { stdout?: unknown }).stdout ?? error);
      }
      expect(output).toBe("");
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  test("the sample is the source sample, byte for byte", () => {
    const source = readFileSync(new URL("../sample/sample-bundle.js", import.meta.url), "utf8");
    expect(built("sample-bundle.js")).toBe(source);
  });

  test("the licences of the bundled parsers ship with the worker", () => {
    const licences = built("THIRD-PARTY-LICENSES.txt");
    expect(licences).toContain("acorn ");
    expect(licences).toContain("acorn-loose ");
    expect(licences).toContain("Permission is hereby granted");
    expect(built("worker.js").split("\n")[0]).toContain("THIRD-PARTY-LICENSES.txt");
  });
});
