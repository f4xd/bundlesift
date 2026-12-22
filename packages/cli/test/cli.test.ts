import type { DiffReport, Report } from "@repo/core";
import { symlink } from "node:fs/promises";
import path from "node:path";
import { afterEach, describe, expect, test } from "vitest";
import { parseUrlList } from "../src/inputs.ts";
import { cleanUp, cli } from "./harness.ts";

afterEach(cleanUp);

const report = (text: string): Report => JSON.parse(text) as Report;

// Filler with the look of a secret, joined here so that no complete value sits in this file.
const SECRET = ["Zx9Qv7Lm2Kp4", "Rt6Wy8Ab3Cd5", "Ef1Gh0Ij"].join("");

describe("basics", () => {
  test("--help explains inputs, the scope rule, outputs and exit codes", async () => {
    const run = await cli(["--help"]);
    expect(run.code).toBe(0);
    for (const part of [
      "Usage",
      "--scope <file>",
      "seen,",
      "not touched",
      "--reveal-secrets",
      "--sources-dir",
      "diff",
      "Exit codes",
      "Examples",
      "authorised to test",
    ]) {
      expect(run.stdout, part).toContain(part);
    }
    expect(run.stderr).toBe("");
    expect(Math.max(...run.stdout.split("\n").map((line) => line.length))).toBeLessThanOrEqual(80);
  });

  test("--version prints the version from the manifest", async () => {
    const run = await cli(["--version"]);
    expect(run.code).toBe(0);
    expect(run.stdout).toMatch(/^\d+\.\d+\.\d+\n$/);
  });

  test("wrong usage exits with 2 and says what is wrong", async () => {
    const none = await cli([]);
    expect(none.code).toBe(2);
    expect(none.stderr).toContain("Nothing to analyse");
    const unknown = await cli(["--frobnicate", "a.js"]);
    expect(unknown.code).toBe(2);
    expect(unknown.stderr).toContain("--frobnicate");
    const format = await cli(["a.js", "--format", "xml"]);
    expect(format.code).toBe(2);
    expect(format.stderr).toContain('"xml" is not a format');
    const size = await cli(["a.js", "--max-bytes", "lots"]);
    expect(size.code).toBe(2);
    const both = await cli(["-", "--urls", "-", "--scope", "s.yaml"]);
    expect(both.code).toBe(2);
    expect(both.stderr).toContain("not both");
    expect([none.stdout, unknown.stdout, format.stdout]).toEqual(["", "", ""]);
  });
});

describe("local inputs", () => {
  test("a file is analysed and the JSON report goes to standard output", async () => {
    const run = await cli(["src/app.js"], { files: { "src/app.js": 'fetch("/api/local");' } });
    expect(run.code).toBe(0);
    const parsed = report(run.stdout);
    expect(parsed.kind).toBe("analysis");
    expect(parsed.files.map((file) => file.name)).toEqual(["src/app.js"]);
    expect(parsed.findings.endpoints[0]?.location).toMatchObject({ file: "src/app.js", line: 1, column: 1 });
    expect("network" in parsed).toBe(false);
    expect(run.stdout.endsWith("}\n")).toBe(true);
    expect(run.stderr).toBe("Analysed 1 file\n");
  });

  test("a directory is walked in a fixed order; other files, hidden folders, node_modules and links are skipped", async () => {
    const files = {
      "build/b.js": 'fetch("/api/b");',
      "build/a.mjs": 'fetch("/api/a");',
      "build/nested/c.cjs": 'fetch("/api/c");',
      "build/readme.md": "# no",
      "build/data.json": "{}",
      "build/node_modules/dep/index.js": 'fetch("/api/dep");',
      "build/.cache/x.js": 'fetch("/api/hidden");',
      "elsewhere/secret.js": 'fetch("/api/elsewhere");',
    };
    const first = await cli(["--version"], { files });
    await symlink(path.join(first.dir, "elsewhere"), path.join(first.dir, "build", "linked"));
    const run = await cli(["build/"], { dir: first.dir });
    expect(run.code).toBe(0);
    expect(report(run.stdout).files.map((file) => file.name)).toEqual([
      "build/a.mjs",
      "build/b.js",
      "build/nested/c.cjs",
    ]);
  });

  test("standard input", async () => {
    const run = await cli(["-", "--quiet"], { stdin: 'fetch("/api/piped");' });
    expect(run.code).toBe(0);
    expect(report(run.stdout).files[0]?.name).toBe("stdin");
    expect(run.stderr).toBe("");
  });

  test("output files, Markdown and the compact form", async () => {
    const files = { "app.js": 'fetch("/api/out");' };
    const toFiles = await cli(["app.js", "-o", "out/report.json", "--markdown", "out/report.md", "-q"], { files });
    expect(toFiles.code).toBe(0);
    expect(toFiles.stdout).toBe("");
    expect(report(await toFiles.read("out/report.json")).findings.endpoints).toHaveLength(1);
    expect(await toFiles.read("out/report.md")).toContain("## Endpoints (1)");

    const markdown = await cli(["app.js", "--format", "markdown", "-q"], { files });
    expect(markdown.stdout).toContain("## Endpoints (1)");
    expect(markdown.stdout.startsWith("# ")).toBe(true);

    const compact = await cli(["app.js", "--compact", "-q"], { files });
    expect(compact.stdout.trimEnd().split("\n")).toHaveLength(1);
    expect(report(compact.stdout).kind).toBe("analysis");
  });

  test("--site, --reveal-secrets and --timestamp reach the report", async () => {
    const files = {
      "app.js": `const a = "https://api.example.com/x"; const s = { clientSecret: "${SECRET}" };`,
    };
    const plain = report((await cli(["app.js", "-q"], { files })).stdout);
    expect(plain.findings.hosts[0]?.group).toBe("unclassified");
    expect(plain.findings.secrets[0]?.redacted).toBe(true);
    expect("generatedAt" in plain).toBe(false);

    const run = await cli(["app.js", "-q", "--site", "example.com", "--reveal-secrets", "--timestamp"], {
      files,
      now: () => new Date("2026-03-04T05:06:07.000Z"),
    });
    const parsed = report(run.stdout);
    expect(parsed.options).toEqual({ sites: ["example.com"], revealSecrets: true });
    expect(parsed.findings.hosts[0]?.group).toBe("same-site");
    expect(parsed.findings.secrets[0]?.value).toBe(SECRET);
    expect(parsed.generatedAt).toBe("2026-03-04T05:06:07.000Z");
  });

  test("an input that cannot be read is reported, the rest is analysed, and the exit code is 4", async () => {
    const run = await cli(["app.js", "missing.js"], { files: { "app.js": 'fetch("/api/ok");' } });
    expect(run.code).toBe(4);
    expect(run.stderr).toContain("missing.js: No such file or directory.");
    expect(report(run.stdout).files.map((file) => file.name)).toEqual(["app.js"]);
  });

  test("input above --max-bytes is refused", async () => {
    const run = await cli(["app.js", "--max-bytes", "1k"], { files: { "app.js": "x".repeat(5000) } });
    expect(run.code).toBe(2);
    expect(run.stderr).toContain("the limit is 1.0 kB");
    expect(run.stdout).toBe("");
  });

  test("the same input gives the same bytes", async () => {
    const files = { "a.js": 'fetch("/api/a"); const h = "https://one.example.com/";', "b.js": "el.innerHTML = x;" };
    const one = await cli(["a.js", "b.js", "-q"], { files });
    const two = await cli(["b.js", "a.js", "-q"], { files });
    expect(two.stdout).toBe(one.stdout);
  });
});

describe("address lists", () => {
  test("plain lines, JSON Lines, comments and mistakes", () => {
    const text = [
      "# exported addresses",
      "https://www.example.com/a.js",
      "",
      '{"url": "https://www.example.com/b.js", "status": 200, "source": "crawl"}',
      "  https://www.example.com/c.js  ",
      "https://www.example.com/a.js",
      '{"href": "https://www.example.com/d.js"}',
      "{broken json",
      "www.example.com/e.js",
      "ftp://www.example.com/f.js",
      '{"url": " https://www.example.com/g.js"}',
      '  {"url": "https://www.example.com/h.js "}  ',
    ].join("\r\n");
    const parsed = parseUrlList(text, "urls.txt");
    // White space around a line is not part of it. Inside a "url" field it is part of the address.
    expect(parsed.urls).toEqual([
      "https://www.example.com/a.js",
      "https://www.example.com/b.js",
      "https://www.example.com/c.js",
      "https://www.example.com/h.js ",
    ]);
    expect(parsed.problems.map((problem) => `${problem.input}: ${problem.message}`)).toEqual([
      'urls.txt:7: The JSON line has no "url" field with a string value.',
      "urls.txt:8: The line starts like JSON and is not valid JSON.",
      "urls.txt:9: Not an http or https address.",
      "urls.txt:10: Not an http or https address.",
      "urls.txt:11: Not an http or https address.",
    ]);
  });
});

describe("comparing", () => {
  const OLD = 'fetch("/api/kept"); fetch("/api/gone"); const featureFlags = { beta: false };';
  const NEW = 'fetch("/api/kept"); fetch("/api/new", { method: "POST" }); const featureFlags = { beta: true };';

  test("two files", async () => {
    const run = await cli(["diff", "old.js", "new.js"], { files: { "old.js": OLD, "new.js": NEW } });
    expect(run.code).toBe(0);
    const diff = JSON.parse(run.stdout) as DiffReport;
    expect(diff.kind).toBe("diff");
    expect(diff.added.endpoints.map((endpoint) => endpoint.path)).toEqual(["/api/new"]);
    expect(diff.removed.endpoints.map((endpoint) => endpoint.path)).toEqual(["/api/gone"]);
    expect(diff.changed.flags).toEqual([{ name: "beta", old: false, new: true }]);
  });

  test("two reports, a report and a directory, and Markdown output", async () => {
    const files = { "v1/app.js": OLD, "v2/app.js": NEW };
    const first = await cli(["v1", "-o", "v1.json", "-q"], { files });
    await cli(["v2", "-o", "v2.json", "-q"], { dir: first.dir });
    const reports = await cli(["diff", "v1.json", "v2.json", "--format", "markdown"], { dir: first.dir });
    expect(reports.code).toBe(0);
    expect(reports.stdout).toContain("## New: endpoints (1)");
    expect(reports.stdout).toContain("## Changed: feature flags (1)");
    const mixed = await cli(["diff", "v1.json", "v2"], { dir: first.dir });
    expect((JSON.parse(mixed.stdout) as DiffReport).summary.endpoints).toEqual({ added: 1, removed: 1, unchanged: 1 });
  });

  test("--exit-code turns a difference into exit code 5", async () => {
    const files = { "old.js": OLD, "new.js": NEW, "same.js": OLD };
    expect((await cli(["diff", "old.js", "new.js", "--exit-code"], { files })).code).toBe(5);
    expect((await cli(["diff", "old.js", "same.js", "--exit-code"], { files })).code).toBe(0);
    expect((await cli(["diff", "old.js", "new.js"], { files })).code).toBe(0);
  });

  test("wrong use of diff", async () => {
    const files = { "old.js": OLD, "notes.json": '{"hello": "world"}', "broken.json": "{" };
    const one = await cli(["diff", "old.js"], { files });
    expect(one.code).toBe(2);
    expect(one.stderr).toContain("diff takes two inputs");
    const notReport = await cli(["diff", "old.js", "notes.json"], { files });
    expect(notReport.code).toBe(2);
    expect(notReport.stderr).toContain("not an analysis report");
    expect((await cli(["diff", "old.js", "broken.json"], { files })).code).toBe(2);
    expect((await cli(["diff", "old.js", "missing.js"], { files })).code).toBe(2);
    const remote = await cli(["diff", "old.js", "https://www.example.com/new.js"], { files });
    expect(remote.code).toBe(2);
    expect(remote.stderr).toContain("Analyse addresses first");
    const scoped = await cli(["diff", "old.js", "old.js", "--scope", "scope.yaml"], { files });
    expect(scoped.code).toBe(2);
    expect(scoped.stderr).toContain("never uses the network");
  });
});
