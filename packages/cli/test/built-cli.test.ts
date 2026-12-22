import type { Report } from "@repo/core";
import { spawnSync } from "node:child_process";
import { accessSync, constants, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, test } from "vitest";

/**
 * The file people actually run: the built command line tool, started as its
 * own process. The other tests call the code in this process; these make sure
 * the bundle works. Addresses here are loopback only, so that even a bug could
 * not send anything off this machine.
 */
const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const SAMPLE = fileURLToPath(new URL("../../web/sample/sample-bundle.js", import.meta.url));
const directory = mkdtempSync(path.join(tmpdir(), "built-cli-"));

afterAll(() => {
  rmSync(directory, { recursive: true, force: true });
});

function run(args: string[], input?: string): { code: number | null; stdout: string; stderr: string } {
  if (!existsSync(CLI)) throw new Error(`${CLI} is missing. Build first: npm run build (npm test does it for you).`);
  const result = spawnSync(process.execPath, [CLI, ...args], {
    cwd: directory,
    encoding: "utf8",
    input: input ?? "",
    timeout: 60_000,
  });
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

describe("the built command line tool", () => {
  test("it is one executable file that starts with a shebang", () => {
    const source = readFileSync(CLI, "utf8");
    expect(source.startsWith("#!/usr/bin/env node\n")).toBe(true);
    expect(() => {
      accessSync(CLI, constants.X_OK);
    }).not.toThrow();
    // The engine is bundled in; only the parser, the YAML reader and Node itself are imported.
    const imports = [...source.matchAll(/^import .* from "([^"]+)";$/gm)].map((match) => match[1] ?? "");
    expect(imports.length).toBeGreaterThan(3);
    expect(imports.filter((name) => !name.startsWith("node:")).sort()).toEqual(["acorn", "acorn-loose", "yaml"]);
  });

  test("--version and --help", () => {
    const manifest = JSON.parse(readFileSync(new URL("../../../package.json", import.meta.url), "utf8")) as {
      name: string;
      version: string;
    };
    expect(run(["--version"])).toEqual({ code: 0, stdout: `${manifest.version}\n`, stderr: "" });
    const help = run(["--help"]);
    expect(help.code).toBe(0);
    expect(help.stdout.startsWith(`${manifest.name} ${manifest.version}\n`)).toBe(true);
    expect(help.stdout).toContain(`${manifest.name} diff [options] <old> <new>`);
  });

  test("it analyses the sample bundle, the same way every time", () => {
    const first = run([SAMPLE, "--site", "example.com", "--quiet"]);
    const second = run([SAMPLE, "--site", "example.com", "--quiet"]);
    expect(first.code).toBe(0);
    expect(first.stderr).toBe("");
    expect(second.stdout).toBe(first.stdout);
    const report = JSON.parse(first.stdout) as Report;
    expect(report.summary.findings.endpoints).toBeGreaterThan(10);
    expect(report.summary.hosts.unclassified).toBe(0);
    expect(first.stdout).not.toMatch(/"generatedAt"/);
  });

  test("standard input, and Markdown on standard output", () => {
    const result = run(["-", "--format", "markdown", "-q"], 'fetch("/api/from-stdin");');
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("`/api/from-stdin`");
  });

  test("exit codes: wrong usage 2, invalid scope 3, unreadable input 4", () => {
    expect(run([]).code).toBe(2);
    const noScope = run(["http://127.0.0.1:9/app.js"]);
    expect(noScope.code).toBe(2);
    expect(noScope.stderr).toContain("--scope <file>");
    writeFileSync(path.join(directory, "bad.yaml"), "version: 1\nprogrammes: []\n");
    const badScope = run(["http://127.0.0.1:9/app.js", "--scope", "bad.yaml"]);
    expect(badScope.code).toBe(3);
    expect(badScope.stderr).toContain("must list at least one programme");
    writeFileSync(path.join(directory, "ok.js"), "a();");
    expect(run(["ok.js", "nope.js", "-q"]).code).toBe(4);
  });

  test("an out-of-scope address is listed and nothing is requested", () => {
    writeFileSync(
      path.join(directory, "scope.yaml"),
      'version: 1\nprogrammes:\n  - name: demo\n    include: ["example.com"]\n',
    );
    const result = run(["http://127.0.0.1:9/app.js", "--scope", "scope.yaml", "-q"]);
    expect(result.code).toBe(0);
    const report = JSON.parse(result.stdout) as Report;
    expect(report.network).toEqual({
      programmes: ["demo"],
      downloaded: [],
      seenNotTouched: [{ url: "http://127.0.0.1:9/app.js", host: "127.0.0.1", via: "input", from: null }],
      failed: [],
    });
  });
});
