import { analyze } from "@repo/core";
import { describe, expect, test } from "vitest";
import { allFindings, endpointSignatures, fake, run, signature } from "./helpers.ts";

describe("code that does not parse cleanly", () => {
  const broken = [
    'const before = fetch("/api/before");',
    "function broken( {",
    'const after = fetch("/api/after", { method: "POST" });',
    'const host = "https://files.example.com/x";',
    "el.innerHTML = data.html;",
  ].join("\n");

  test("the tolerant parser takes over and the report says so", () => {
    const report = run(broken);
    const file = report.files[0];
    expect(file?.parse.mode).toBe("tolerant");
    expect(file?.parse.issues.map((issue) => issue.stage)).toEqual(["module", "script"]);
    expect(file?.parse.issues[0]?.line).toBe(3);
    expect(typeof file?.parse.issues[0]?.message).toBe("string");
    expect(report.summary.parse).toEqual({ module: 0, script: 0, tolerant: 1, patternOnly: 0 });
  });

  test("findings before and after the broken part are still made", () => {
    const report = run(broken);
    const signatures = report.findings.endpoints.map(signature);
    expect(signatures).toContain("request GET /api/before");
    expect(signatures.some((item) => item.endsWith("/api/after"))).toBe(true);
    expect(report.findings.hosts.map((host) => host.host)).toEqual(["files.example.com"]);
    // The tolerant tree and the pattern pass both see each string; it is still counted once.
    expect(report.findings.hosts[0]?.occurrences).toBe(1);
    expect(report.findings.sinks.map((sink) => sink.sink)).toEqual(["innerHTML"]);
  });

  test("sloppy-mode scripts parse as scripts", () => {
    const report = run('with (obj) { x = 010; }\nfetch("/api/sloppy");');
    expect(report.files[0]?.parse.mode).toBe("script");
    expect(report.files[0]?.parse.issues.map((issue) => issue.stage)).toEqual(["module"]);
    expect(endpointSignatures('with (obj) { x = 010; }\nfetch("/api/sloppy");')).toEqual(["request GET /api/sloppy"]);
  });

  test("markup in a script and input that is not JavaScript at all", () => {
    const jsx = run('const A = () => <div onClick={() => fetch("/api/jsx")}>hi</div>;');
    expect(jsx.files[0]?.parse.mode).toBe("tolerant");
    expect(jsx.findings.endpoints.map(signature)).toContain("request GET /api/jsx");

    const html = run(
      '<!doctype html><html><script src="https://cdn.example.org/a.js"></script><a href="/account/settings">x</a></html>',
    );
    expect(html.files[0]?.parse.mode).not.toBe("module");
    expect(html.findings.hosts.map((host) => host.host)).toEqual(["cdn.example.org"]);
    expect(html.findings.endpoints.map((endpoint) => endpoint.path)).toContain("/account/settings");
  });

  test("empty input is fine", () => {
    const report = analyze([
      { name: "empty.js", source: "" },
      { name: "blank.js", source: "  \n\n" },
    ]).report;
    expect(report.files).toHaveLength(2);
    expect(Object.values(report.summary.findings).every((count) => count === 0)).toBe(true);
  });
});

describe("pattern-only extraction", () => {
  const token = fake.githubToken();
  const source = [
    'const base = "https://api.example.com/v1";',
    'fetch("/api/list");',
    'fetch("/api/save", { method: "PUT", body: b });',
    'fetch(`/api/item/${id}?expand=all`, { method: "DELETE" });',
    'x.open("POST", "/api/upload");',
    'client.get("/api/profile");',
    'const ws = new WebSocket("wss://live.example.com/feed");',
    `const cfg = { clientSecret: "${fake.clientSecret()}", note: "${token}" };`,
    'const bucket = "https://amzn-s3-demo-bucket.s3.eu-west-1.amazonaws.com/a";',
    'const q = "query ListThings { things { id } }";',
    "el.innerHTML = html;",
    "eval(code);",
    'window.addEventListener("message", handler);',
    "location.href = target;",
    'location.href = "/static";',
    "//# sourceMappingURL=app.js.map",
  ].join("\n");
  // A limit of one byte sends every file down the pattern path.
  const report = analyze([{ name: "big.js", source }], { maxSyntaxBytes: 1 }).report;

  test("the report says the file was not parsed, and why", () => {
    expect(report.files[0]?.parse).toEqual({
      mode: "pattern-only",
      issues: [
        {
          stage: "size",
          message: expect.stringContaining("limit for syntax analysis") as string,
          line: null,
          column: null,
        },
      ],
    });
    expect(report.summary.parse.patternOnly).toBe(1);
  });

  test("every finding is marked as found by pattern", () => {
    const all = allFindings(report);
    expect(all.length).toBeGreaterThan(15);
    expect(all.every(({ finding }) => finding.detectedBy === "pattern")).toBe(true);
  });

  test("call sites are read with patterns", () => {
    expect(report.findings.endpoints.filter((endpoint) => endpoint.kind === "request").map(signature)).toEqual([
      "request DELETE /api/item/{param}",
      "request GET /api/list",
      "request GET /api/profile",
      "request PUT /api/save",
      "request POST /api/upload",
    ]);
    expect(report.findings.parameters.map((parameter) => parameter.name)).toEqual(["expand"]);
  });

  test("addresses, sockets, cloud identifiers, GraphQL and source maps are found in the text", () => {
    expect(report.findings.hosts.map((host) => host.host)).toEqual([
      "amzn-s3-demo-bucket.s3.eu-west-1.amazonaws.com",
      "api.example.com",
      "live.example.com",
    ]);
    expect(report.findings.websockets.map((socket) => socket.url)).toEqual(["wss://live.example.com/feed"]);
    expect(report.findings.cloud.map((item) => item.kind)).toEqual(["s3-bucket"]);
    expect(report.findings.graphql.map((operation) => operation.name)).toEqual(["ListThings"]);
    expect(report.findings.sourceMaps.map((map) => map.reference)).toEqual(["app.js.map"]);
  });

  test("secret candidates are found and still redacted", () => {
    expect(report.findings.secrets.map((secret) => secret.rule).sort()).toEqual(["github-token", "secret-assignment"]);
    expect(JSON.stringify(report)).not.toContain(token);
    expect(report.findings.secrets.find((secret) => secret.rule === "github-token")?.location.line).toBe(8);
  });

  test("review hints are found, at low confidence, and say how", () => {
    expect(report.findings.sinks.map((sink) => `${sink.location.line} ${sink.sink} ${sink.confidence}`)).toEqual([
      "11 innerHTML low",
      "12 eval low",
      '13 addEventListener("message") low',
      "14 location.href low",
    ]);
    expect(report.findings.sinks[0]?.note).toContain("Found by text pattern");
  });
});
