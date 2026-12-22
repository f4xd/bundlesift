import { analyze, diffReports, SCHEMA_VERSION, type DiffReport, type Report } from "@repo/core";
import { Ajv2020, type ValidateFunction } from "ajv/dist/2020.js";
import { readFileSync } from "node:fs";
import { afterAll, describe, expect, test } from "vitest";
import { cleanUp, cli } from "../packages/cli/test/harness.ts";
import { FakeNetwork, redirect, SCOPE, script, status } from "../packages/cli/test/support.ts";
import { everythingBundle, largeMinifiedBundle } from "../packages/core/test/fixtures.ts";

/**
 * The JSON Schema files in schema/ are the published description of the
 * output. Every object in them is closed (no additional properties), so a
 * field that the code adds without the schema being updated fails here.
 */
function load(name: string): Record<string, unknown> {
  return JSON.parse(readFileSync(new URL(`../schema/${name}`, import.meta.url), "utf8")) as Record<string, unknown>;
}

const reportSchema = load("report.schema.json");
const diffSchema = load("diff.schema.json");
// Strict, so that a typo in the schema itself is an error. Union types such as ["string", "null"] are plain JSON Schema.
const ajv = new Ajv2020({ strict: true, allowUnionTypes: true, allErrors: true });
const validateReport: ValidateFunction = ajv.compile(reportSchema);
const validateDiff: ValidateFunction = ajv.compile(diffSchema);

function expectValid(validate: ValidateFunction, value: unknown): void {
  const valid = validate(value);
  expect(
    valid
      ? []
      : (validate.errors ?? []).map(
          (error) => `${error.instancePath} ${error.message ?? ""} ${JSON.stringify(error.params)}`,
        ),
  ).toEqual([]);
}

/** Through JSON, as a consumer would see it. */
const wire = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

afterAll(cleanUp);

const MAP = JSON.stringify({
  version: 3,
  file: "a.js",
  sources: ["src/a.ts"],
  sourcesContent: ["x"],
  names: [],
  mappings: "",
});

describe("reports match the published schema", () => {
  const source = everythingBundle();
  const reports: Array<[string, () => Report]> = [
    ["a bundle that reaches every category", () => analyze([{ name: "app.js", source }]).report],
    [
      "with a site, secrets revealed and a time",
      () =>
        analyze([{ name: "app.js", source }], {
          site: ["example.com", "example.org"],
          revealSecrets: true,
          generatedAt: "2026-01-02T03:04:05.000Z",
        }).report,
    ],
    [
      "a minified bundle, with beautified lines",
      () => analyze([{ name: "min.js", source: largeMinifiedBundle(40_000) }]).report,
    ],
    ["a file read by patterns only", () => analyze([{ name: "p.js", source }], { maxSyntaxBytes: 1 }).report],
    [
      "a file read with error recovery",
      () => analyze([{ name: "t.js", source: source + "\nfunction broken( {" }]).report,
    ],
    [
      "several files with duplicates",
      () =>
        analyze([
          { name: "a.js", source },
          { name: "b.js", source },
          { name: "c.js", source: "" },
        ]).report,
    ],
    [
      "source maps: inline, supplied, announced and on their own",
      () =>
        analyze([
          {
            name: "inline.js",
            source: `a();\n//# sourceMappingURL=data:application/json;base64,${Buffer.from(MAP).toString("base64")}`,
          },
          {
            name: "supplied.js",
            source: "a();\n//# sourceMappingURL=supplied.js.map",
            sourceMap: MAP,
            url: "https://www.example.com/supplied.js",
          },
          { name: "header.js", source: "b();", sourceMapHeader: "header.js.map" },
          { name: "broken.js", source: "c();\n//# sourceMappingURL=broken.js.map", sourceMap: "{" },
          { name: "orphan.js.map", source: MAP },
        ]).report,
    ],
    ["nothing at all", () => analyze([]).report],
  ];

  test.each(reports)("%s", (_title, make) => {
    expectValid(validateReport, wire(make()));
  });

  test("a report from a run that used the network", async () => {
    const network = new FakeNetwork()
      .on("https://www.example.com/app.js", () => script('fetch("/api/x");\n//# sourceMappingURL=app.js.map'))
      .on("https://www.example.com/app.js.map", () => new Response(MAP))
      .on("https://www.example.com/moved.js", redirect("https://status.example.com/x.js"))
      .on("https://www.example.com/limited.js", () => status(429, "", { "retry-after": "9999" }));
    const run = await cli(
      [
        "--scope",
        "scope.yaml",
        "-q",
        "https://www.example.com/app.js",
        "https://www.example.com/moved.js",
        "https://www.example.com/limited.js",
        "https://www.example.com/missing.js",
        "https://cdn.example.net/out.js",
        "ftp://www.example.com/x.js",
      ],
      { network, files: { "scope.yaml": SCOPE } },
    );
    const report = JSON.parse(run.stdout) as Report;
    expect(report.network?.downloaded.length).toBeGreaterThan(0);
    expect(report.network?.seenNotTouched.length).toBeGreaterThan(0);
    expect(report.network?.failed.length).toBeGreaterThan(0);
    expectValid(validateReport, report);
  });

  test("the schema and the code agree on the version and the categories", () => {
    const properties = reportSchema["properties"] as Record<
      string,
      { const?: unknown; properties?: Record<string, unknown> }
    >;
    expect(properties["schemaVersion"]?.const).toBe(SCHEMA_VERSION);
    const report = analyze([{ name: "app.js", source }]).report;
    expect(Object.keys(properties["findings"]?.properties ?? {})).toEqual(Object.keys(report.findings));
    expect(Object.keys(properties).filter((key) => key !== "generatedAt" && key !== "network")).toEqual(
      Object.keys(report),
    );
    const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
      homepage: string;
    };
    expect(String(reportSchema["$id"])).toBe(`${manifest.homepage}/blob/main/schema/report.schema.json`);
    expect(String(diffSchema["$id"])).toBe(`${manifest.homepage}/blob/main/schema/diff.schema.json`);
  });
});

describe("the schema rejects what is not a report", () => {
  const valid = (): Report => wire(analyze([{ name: "app.js", source: everythingBundle() }]).report);

  test("the starting point is valid", () => {
    expect(validateReport(valid())).toBe(true);
  });

  const broken: Array<[string, (report: Record<string, unknown>) => void]> = [
    [
      "an unknown field at the top",
      (report) => {
        report["extra"] = 1;
      },
    ],
    [
      "an unknown field in a finding",
      (report) => {
        ((report["findings"] as Record<string, Array<Record<string, unknown>>>)["endpoints"]?.[0] ?? {})["severity"] =
          "high";
      },
    ],
    [
      "a finding without a location",
      (report) => {
        delete ((report["findings"] as Record<string, Array<Record<string, unknown>>>)["secrets"]?.[0] ?? {})[
          "location"
        ];
      },
    ],
    [
      "a finding without an excerpt",
      (report) => {
        delete ((report["findings"] as Record<string, Array<Record<string, unknown>>>)["sinks"]?.[0] ?? {})["context"];
      },
    ],
    [
      "another schema version",
      (report) => {
        report["schemaVersion"] = "2.0";
      },
    ],
    [
      "a missing category",
      (report) => {
        delete (report["findings"] as Record<string, unknown>)["hosts"];
      },
    ],
    [
      "a confidence that does not exist",
      (report) => {
        ((report["findings"] as Record<string, Array<Record<string, unknown>>>)["secrets"]?.[0] ?? {})["confidence"] =
          "certain";
      },
    ],
    [
      "a line number of zero",
      (report) => {
        (
          ((report["findings"] as Record<string, Array<Record<string, unknown>>>)["urls"]?.[0] ?? {})[
            "location"
          ] as Record<string, unknown>
        )["line"] = 0;
      },
    ],
    [
      "a hash that is not a SHA-256",
      (report) => {
        ((report["files"] as Array<Record<string, unknown>>)[0] ?? {})["sha256"] = "abc";
      },
    ],
    [
      "a network block with an unknown reason",
      (report) => {
        report["network"] = {
          programmes: [],
          downloaded: [],
          seenNotTouched: [],
          failed: [{ url: "x", reason: "bypassed", status: null, detail: "", via: "input" }],
        };
      },
    ],
  ];

  test.each(broken)("%s", (_title, damage) => {
    const report = valid() as unknown as Record<string, unknown>;
    damage(report);
    expect(validateReport(report)).toBe(false);
  });
});

describe("comparisons match their schema", () => {
  const oldReport = analyze([{ name: "v1.js", source: everythingBundle() }]).report;
  const newReport = analyze([
    {
      name: "v2.js",
      source:
        everythingBundle()
          .replace("/api/v2/sessions/", "/api/v3/sessions/")
          .replace("newCheckout: !0", "newCheckout: !1") + '\nfetch("/api/added");',
    },
  ]).report;

  test("a comparison with changes, one without, and one with a time", () => {
    const changed: DiffReport = diffReports(oldReport, newReport);
    expect(changed.identical).toBe(false);
    expect(changed.changed.flags).toHaveLength(1);
    expectValid(validateDiff, wire(changed));
    expectValid(validateDiff, wire(diffReports(oldReport, oldReport)));
    expectValid(validateDiff, wire(diffReports(oldReport, newReport, { generatedAt: "2026-01-02T03:04:05.000Z" })));
  });

  test("a comparison is not a report and a report is not a comparison", () => {
    expect(validateReport(wire(diffReports(oldReport, newReport)))).toBe(false);
    expect(validateDiff(wire(oldReport))).toBe(false);
  });
});
