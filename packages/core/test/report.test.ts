import {
  analyze,
  AnalysisError,
  renderMarkdown,
  SCHEMA_VERSION,
  TOOL_NAME,
  TOOL_VERSION,
  type Progress,
} from "@repo/core";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { everythingBundle } from "./fixtures.ts";
import { allFindings, fake, run } from "./helpers.ts";

describe("the report as a whole", () => {
  const report = run(everythingBundle(), { site: "example.com" }, "app.js");

  test("header fields", () => {
    const manifest = JSON.parse(readFileSync(new URL("../../../package.json", import.meta.url), "utf8")) as {
      name: string;
      version: string;
    };
    expect(report.schemaVersion).toBe("1.0");
    expect(SCHEMA_VERSION).toBe("1.0");
    expect(report.kind).toBe("analysis");
    expect(report.tool).toEqual({ name: manifest.name, version: manifest.version });
    expect([TOOL_NAME, TOOL_VERSION]).toEqual([manifest.name, manifest.version]);
    expect(report.options).toEqual({ sites: ["example.com"], revealSecrets: false });
  });

  test("the fixture reaches every category", () => {
    for (const [category, count] of Object.entries(report.summary.findings)) {
      expect(count, category).toBeGreaterThan(0);
    }
    expect(report.summary.hosts).toEqual({ sameSite: 3, thirdParty: 2, internal: 1, unclassified: 0 });
    expect(report.summary.secrets).toEqual({ high: 1, medium: 1, low: 0 });
  });

  test("every finding carries a location and an excerpt", () => {
    for (const { category, finding } of allFindings(report)) {
      expect(finding.location.file, category).toBe("app.js");
      expect(finding.location.line, category).toBeGreaterThan(0);
      expect(finding.location.column, category).toBeGreaterThan(0);
      expect(finding.context.length, category).toBeGreaterThan(0);
      expect(finding.occurrences, category).toBeGreaterThanOrEqual(1);
      expect(finding.alsoAt.length, category).toBeLessThanOrEqual(5);
    }
  });

  test("the number of further locations kept per finding can be set", () => {
    const source = Array.from({ length: 10 }, () => 'fetch("/api/many");').join("\n");
    expect(run(source).findings.endpoints[0]).toMatchObject({ occurrences: 10 });
    expect(run(source).findings.endpoints[0]?.alsoAt).toHaveLength(5);
    expect(run(source, { maxLocations: 2 }).findings.endpoints[0]?.alsoAt).toHaveLength(2);
    expect(run(source, { maxLocations: 0 }).findings.endpoints[0]?.alsoAt).toEqual([]);
  });
});

describe("the Markdown summary", () => {
  const report = run(everythingBundle(), { site: "example.com" }, "app.js");
  const markdown = renderMarkdown(report);

  test("has a section per category that has findings", () => {
    for (const heading of [
      "# ",
      "## Files (1)",
      "## Endpoints (",
      "## GraphQL operations (1)",
      "## Hosts (",
      "## Addresses (",
      "## Socket addresses (1)",
      "## Parameter names (",
      "## Cloud resources (",
      "## Feature flags (",
      "## Configuration (",
      "## Source maps (1)",
      "## Secret candidates (2)",
      "## Review hints (",
    ]) {
      expect(markdown, heading).toContain(heading);
    }
    expect(markdown).toContain("not confirmed issues");
    expect(markdown).toContain("Secret values are redacted.");
    expect(markdown.endsWith("\n")).toBe(true);
  });

  test("never shows a secret value in full unless the report was made that way", () => {
    expect(markdown).not.toContain(fake.githubToken());
    expect(markdown).toContain("`ghp_…q7R8` (40 characters)");
    const revealed = renderMarkdown(run(everythingBundle(), { revealSecrets: true }));
    expect(revealed).toContain(fake.githubToken());
    expect(revealed).toContain("Secret values are shown in full.");
  });

  test("cell content cannot break the tables", () => {
    const tricky = run(
      'const featureFlags = { "a|b": true }; window.__CONFIG__ = { apiUrl: "x|y`z", environment: "line\\nbreak" };',
    );
    const text = renderMarkdown(tricky);
    expect(text).toContain("`a\\|b`");
    expect(text).toContain("`` x\\|y`z ``");
    expect(text).toContain("`line break`");
  });

  test("long sections are cut with a pointer to the JSON", () => {
    const source = Array.from({ length: 30 }, (_, i) => `fetch("/api/item-${i}");`).join("\n");
    const text = renderMarkdown(run(source), { maxRows: 10 });
    expect(text).toContain("## Endpoints (30)");
    expect(text).toContain("20 more in the JSON report.");
  });

  test("parse problems are listed", () => {
    const text = renderMarkdown(run('fetch("/api/x");\nfunction broken( {'));
    expect(text).toContain("Parse notes:");
    expect(text).toContain("with error recovery");
  });
});

describe("limits and progress", () => {
  test("input above the size limit is refused with a clear message", () => {
    const source = "x".repeat(5000);
    let error: unknown;
    try {
      analyze([{ name: "a.js", source }], { maxTotalBytes: 1024 });
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(AnalysisError);
    expect((error as AnalysisError).code).toBe("too-large");
    expect((error as AnalysisError).message).toBe(
      "The input is 4.9 kB and the limit is 1.0 kB. Analyse fewer files at a time or raise the limit.",
    );
  });

  test("the limit counts bytes, not characters", () => {
    const source = `"${"é".repeat(600)}"`;
    expect(() => analyze([{ name: "a.js", source }], { maxTotalBytes: 1000 })).toThrow(AnalysisError);
    expect(() => analyze([{ name: "a.js", source }], { maxTotalBytes: 2000 })).not.toThrow();
  });

  test("input of the wrong shape is refused", () => {
    expect(() => analyze("nope" as never)).toThrow("The input must be a list of files.");
    expect(() => analyze([{ name: "a.js" }] as never)).toThrow("Each file needs a name and its source text.");
    expect(() => analyze([null] as never)).toThrow(AnalysisError);
  });

  test("progress is reported between stages, per file", () => {
    const events: Progress[] = [];
    analyze(
      [
        { name: "a.js", source: 'fetch("/api/a");' },
        { name: "b.js", source: 'fetch("/api/b");' },
      ],
      { onProgress: (progress) => events.push(progress) },
    );
    expect(events.map((event) => `${event.stage} ${event.done}/${event.total}`)).toEqual([
      "hash 0/2",
      "hash 1/2",
      "hash 2/2",
      "parse 0/2",
      "beautify 0/2",
      "extract 0/2",
      "parse 1/2",
      "beautify 1/2",
      "extract 1/2",
      "extract 2/2",
      "report 2/2",
    ]);
  });
});
