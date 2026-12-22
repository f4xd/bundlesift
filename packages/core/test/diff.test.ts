import { analyze, diffReports, isReport, renderDiffMarkdown, type DiffCategory, type Report } from "@repo/core";
import { describe, expect, test } from "vitest";
import { fake } from "./helpers.ts";

const OLD = [
  'fetch("/api/a");',
  "fetch(`/api/b/${id}`);",
  'fetch("/api/removed", { method: "DELETE" });',
  'const h = "https://one.example.com/";',
  "const featureFlags = { f1: false, f2: true };",
  `const k = "${fake.githubToken()}";`,
  'const Q1 = "query Q1 { a }";',
  "const p = new URLSearchParams({ keep: 1, dropped: 2 });",
  'const s = "wss://live.example.com/v1";',
  'const b = "https://amzn-s3-demo-bucket.s3.eu-west-1.amazonaws.com/x";',
].join("\n");

const NEW = [
  "// a comment that moves everything down",
  'fetch("/api/a");',
  "fetch(`/api/b/${userId}`);",
  'fetch("/api/c", { method: "POST" });',
  'const h = "https://one.example.com/"; const h2 = "https://two.example.com/";',
  "const featureFlags = { f1: true, f3: true };",
  `const k = "${fake.gitlabToken()}";`,
  'const Q1 = "query Q1 { a }"; const Q2 = "mutation Q2 { b }";',
  "const p = new URLSearchParams({ keep: 1, added: 2 });",
  'const s = "wss://live.example.com/v2";',
  'const b = "https://amzn-s3-demo-bucket.s3.eu-west-1.amazonaws.com/x";',
].join("\n");

function report(source: string, name: string, reveal: boolean = false): Report {
  return analyze([{ name, source }], { revealSecrets: reveal }).report;
}

describe("comparing two versions of a bundle", () => {
  const diff = diffReports(report(OLD, "app.v1.js"), report(NEW, "app.v2.js"));

  test("new and gone endpoints; a renamed placeholder is not a change", () => {
    expect(diff.added.endpoints.map((endpoint) => `${endpoint.method ?? ""} ${endpoint.path}`)).toEqual([
      "POST /api/c",
    ]);
    expect(diff.removed.endpoints.map((endpoint) => `${endpoint.method ?? ""} ${endpoint.path}`)).toEqual([
      "DELETE /api/removed",
    ]);
    expect(diff.summary.endpoints).toEqual({ added: 1, removed: 1, unchanged: 2 });
  });

  test("hosts, flags, secret candidates and GraphQL operations", () => {
    expect(diff.added.hosts.map((host) => host.host)).toEqual(["two.example.com"]);
    expect(diff.removed.hosts).toEqual([]);
    expect(diff.added.flags.map((flag) => flag.name)).toEqual(["f3"]);
    expect(diff.removed.flags.map((flag) => flag.name)).toEqual(["f2"]);
    expect(diff.changed.flags).toEqual([{ name: "f1", old: false, new: true }]);
    expect(diff.added.secrets.map((secret) => secret.rule)).toEqual(["gitlab-token"]);
    expect(diff.removed.secrets.map((secret) => secret.rule)).toEqual(["github-token"]);
    expect(diff.added.graphql.map((operation) => operation.name)).toEqual(["Q2"]);
    expect(diff.summary.graphql).toEqual({ added: 1, removed: 0, unchanged: 1 });
  });

  test("the other compared categories", () => {
    expect(diff.added.parameters.map((parameter) => parameter.name)).toEqual(["added"]);
    expect(diff.removed.parameters.map((parameter) => parameter.name)).toEqual(["dropped"]);
    expect(diff.added.websockets.map((socket) => socket.url)).toEqual(["wss://live.example.com/v2"]);
    expect(diff.removed.websockets.map((socket) => socket.url)).toEqual(["wss://live.example.com/v1"]);
    expect(diff.summary.cloud).toEqual({ added: 0, removed: 0, unchanged: 1 });
  });

  test("entries come from the report they belong to, with their locations", () => {
    expect(diff.added.endpoints[0]?.location).toMatchObject({ file: "app.v2.js", line: 4 });
    expect(diff.removed.endpoints[0]?.location).toMatchObject({ file: "app.v1.js", line: 3 });
    expect(diff.old.files).toEqual([{ name: "app.v1.js", sha256: expect.stringMatching(/^[0-9a-f]{64}$/) as string }]);
    expect(diff).toMatchObject({ schemaVersion: "1.0", kind: "diff", identical: false });
  });

  test("a report compared with itself is identical", () => {
    const same = diffReports(report(OLD, "a.js"), report(OLD, "b.js"));
    expect(same.identical).toBe(true);
    const categories = Object.keys(same.added) as DiffCategory[];
    expect(categories).toHaveLength(8);
    expect(
      categories.every((category) => same.added[category].length === 0 && same.removed[category].length === 0),
    ).toBe(true);
    expect(renderDiffMarkdown(same)).toContain("No differences");
  });

  test("a redacted report and a revealed one compare as equal", () => {
    const mixed = diffReports(report(OLD, "a.js", false), report(OLD, "a.js", true));
    expect(mixed.summary.secrets).toEqual({ added: 0, removed: 0, unchanged: 1 });
  });

  test("the Markdown summary lists what changed", () => {
    const markdown = renderDiffMarkdown(diff);
    expect(markdown).toContain("## New: endpoints (1)");
    expect(markdown).toContain("`/api/c`");
    expect(markdown).toContain("## Gone: feature flags (1)");
    expect(markdown).toContain("## Changed: feature flags (1)");
    expect(markdown).toContain("`f1`: `false` → `true`");
    expect(markdown).not.toContain(fake.gitlabToken());
  });

  test("telling a report from other JSON", () => {
    expect(isReport(report(OLD, "a.js"))).toBe(true);
    expect(isReport(JSON.parse(JSON.stringify(report(OLD, "a.js"))))).toBe(true);
    expect(isReport(diff)).toBe(false);
    expect(isReport({})).toBe(false);
    expect(isReport(null)).toBe(false);
    expect(isReport({ kind: "analysis", schemaVersion: "2.0", findings: {}, files: [] })).toBe(false);
  });
});
