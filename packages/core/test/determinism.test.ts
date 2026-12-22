import { analyze } from "@repo/core";
import { describe, expect, test } from "vitest";
import { everythingBundle, largeMinifiedBundle } from "./fixtures.ts";

describe("determinism", () => {
  const source = everythingBundle();

  test("the same input gives byte-identical JSON", () => {
    const first = JSON.stringify(analyze([{ name: "app.js", source }], { site: "example.com" }).report, null, 2);
    const second = JSON.stringify(analyze([{ name: "app.js", source }], { site: "example.com" }).report, null, 2);
    expect(second).toBe(first);
  });

  test("the order in which files are given does not matter", () => {
    const a = { name: "a.js", source };
    const b = { name: "b.js", source: 'fetch("/api/only-in-b"); const h = "https://b.example.org/";' };
    const c = { name: "c.js", source: largeMinifiedBundle(20_000) };
    const one = JSON.stringify(analyze([a, b, c]).report);
    const two = JSON.stringify(analyze([c, a, b]).report);
    const three = JSON.stringify(analyze([b, c, a]).report);
    expect(two).toBe(one);
    expect(three).toBe(one);
  });

  test("there is no time in the report unless the caller supplies one", () => {
    const plain = analyze([{ name: "app.js", source }]).report;
    expect("generatedAt" in plain).toBe(false);
    expect(JSON.stringify(plain)).not.toMatch(/20\d\d-\d\d-\d\dT/);
    const stamped = analyze([{ name: "app.js", source }], { generatedAt: "2026-01-02T03:04:05.000Z" }).report;
    expect(stamped.generatedAt).toBe("2026-01-02T03:04:05.000Z");
    expect(Object.keys(stamped).slice(0, 4)).toEqual(["schemaVersion", "kind", "tool", "generatedAt"]);
  });

  test("findings are ordered by what they are, not by where they were found", () => {
    const forward = analyze([{ name: "x.js", source: 'fetch("/api/a"); fetch("/api/b"); fetch("/api/c");' }]).report;
    const backward = analyze([{ name: "x.js", source: 'fetch("/api/c"); fetch("/api/b"); fetch("/api/a");' }]).report;
    expect(forward.findings.endpoints.map((endpoint) => endpoint.path)).toEqual(["/api/a", "/api/b", "/api/c"]);
    expect(backward.findings.endpoints.map((endpoint) => endpoint.path)).toEqual(["/api/a", "/api/b", "/api/c"]);
  });
});

describe("hashing and duplicates", () => {
  test("files with the same content are analysed once", () => {
    const source = 'fetch("/api/dup");';
    const report = analyze([
      { name: "z-copy.js", source },
      { name: "a-original.js", source },
      { name: "m-other.js", source: 'fetch("/api/other");' },
    ]).report;
    expect(report.files.map((file) => [file.name, file.duplicates])).toEqual([
      ["a-original.js", ["z-copy.js"]],
      ["m-other.js", []],
    ]);
    expect(report.summary).toMatchObject({ inputs: 3, files: 2 });
    expect(report.findings.endpoints.find((endpoint) => endpoint.path === "/api/dup")?.occurrences).toBe(1);
  });

  test("the hash is the SHA-256 of the UTF-8 bytes", () => {
    const report = analyze([
      { name: "abc.js", source: "abc" },
      { name: "utf.js", source: "// café ✓" },
    ]).report;
    expect(report.files[0]?.sha256).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(report.files[1]?.bytes).toBe(Buffer.byteLength("// café ✓"));
  });
});
