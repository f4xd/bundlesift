import {
  analyze,
  decodeInlineSourceMap,
  findSourceMapReferences,
  parseSourceMap,
  rebuildSourceTree,
  sanitizeSourcePath,
  SourceMapError,
} from "@repo/core";
import { describe, expect, test } from "vitest";
import { run } from "./helpers.ts";

const MAP = JSON.stringify({
  version: 3,
  file: "app.js",
  sources: ["webpack:///./src/index.ts", "webpack:///./src/api.ts"],
  sourcesContent: ["export const a = 1;\n", null],
  names: ["a", "b"],
  mappings: "AAAA",
});

function inline(map: string): string {
  return `data:application/json;charset=utf-8;base64,${Buffer.from(map).toString("base64")}`;
}

describe("source map references", () => {
  test("a reference comment is reported with its location", () => {
    const report = run("console.log(1);\n//# sourceMappingURL=app.js.map\n");
    expect(report.findings.sourceMaps).toHaveLength(1);
    expect(report.findings.sourceMaps[0]).toMatchObject({
      reference: "app.js.map",
      via: "comment",
      inline: false,
      resolvedUrl: null,
      map: null,
      mapError: null,
      location: { file: "bundle.js", line: 2, column: 1 },
    });
  });

  test("the block and the legacy forms", () => {
    const report = run("a();\n/*# sourceMappingURL=style.css.map */\nb();\n//@ sourceMappingURL=old.map\n");
    expect(report.findings.sourceMaps.map((map) => map.reference)).toEqual(["style.css.map", "old.map"]);
  });

  test("the same text inside a string is not a reference", () => {
    const source = [
      'const s = "//# sourceMappingURL=fake.map";',
      'const css = "/*# sourceMappingURL=data:application/json;base64," + btoa(x) + " */";',
    ].join("\n");
    expect(run(source).findings.sourceMaps).toEqual([]);
    expect(findSourceMapReferences(source)).toEqual([]);
  });

  test("a reference is resolved against the address of the file", () => {
    const url = "https://static.example.com/assets/app.js";
    const report = analyze([{ name: url, url, source: "a();\n//# sourceMappingURL=maps/app.js.map" }]).report;
    expect(report.findings.sourceMaps[0]?.resolvedUrl).toBe("https://static.example.com/assets/maps/app.js.map");
  });

  test("an inline map is decoded and summarised", () => {
    const report = run(`a();\n//# sourceMappingURL=${inline(MAP)}`);
    const finding = report.findings.sourceMaps[0];
    expect(finding?.inline).toBe(true);
    expect(finding?.reference).toMatch(/^data:application\/json;charset=utf-8;base64,… \(\d+ characters\)$/);
    expect(finding?.map).toEqual({
      version: 3,
      file: "app.js",
      sourceRoot: null,
      sources: 2,
      sourcesWithContent: 1,
      names: 2,
      sourceNames: ["webpack:///./src/index.ts", "webpack:///./src/api.ts"],
      sourceNamesTruncated: false,
    });
    expect(decodeInlineSourceMap(inline(MAP))).toBe(MAP);
  });

  test("a map supplied by the caller is summarised", () => {
    const report = analyze([
      { name: "app.js", source: "a();\n//# sourceMappingURL=app.js.map", sourceMap: MAP },
    ]).report;
    expect(report.findings.sourceMaps[0]?.map?.sources).toBe(2);
  });

  test("a .map file given next to its script is attached to it and not analysed as code", () => {
    const report = analyze([
      { name: "dist/app.js.map", source: MAP },
      { name: "dist/app.js", source: "a();\n//# sourceMappingURL=app.js.map" },
    ]).report;
    expect(report.files.map((file) => file.name)).toEqual(["dist/app.js"]);
    expect(report.summary).toMatchObject({ inputs: 2, files: 1 });
    expect(report.findings.sourceMaps).toHaveLength(1);
    expect(report.findings.sourceMaps[0]).toMatchObject({ via: "comment", location: { file: "dist/app.js" } });
    expect(report.findings.sourceMaps[0]?.map?.sourcesWithContent).toBe(1);
  });

  test("a map given on its own is summarised under its own name", () => {
    const report = analyze([{ name: "orphan.js.map", source: MAP }]).report;
    expect(report.files).toEqual([]);
    expect(report.findings.sourceMaps[0]).toMatchObject({
      reference: "orphan.js.map",
      via: "supplied",
      location: { file: "orphan.js.map", line: 1, column: 1 },
    });
    expect(report.findings.sourceMaps[0]?.map?.file).toBe("app.js");
  });

  test("a reference announced outside the file", () => {
    const report = analyze([{ name: "app.js", source: "a();", sourceMapHeader: "app.js.map", sourceMap: MAP }]).report;
    expect(report.findings.sourceMaps).toHaveLength(1);
    expect(report.findings.sourceMaps[0]).toMatchObject({ via: "header", reference: "app.js.map" });
    expect(report.findings.sourceMaps[0]?.map?.sources).toBe(2);
  });

  test("a map that cannot be read says why", () => {
    const broken = analyze([
      { name: "a.js", source: "a();\n//# sourceMappingURL=a.js.map", sourceMap: "not json" },
    ]).report;
    expect(broken.findings.sourceMaps[0]).toMatchObject({ map: null, mapError: "The source map is not valid JSON." });
    const empty = analyze([
      { name: "a.js", source: "a();\n//# sourceMappingURL=a.js.map", sourceMap: '{"version":3}' },
    ]).report;
    expect(empty.findings.sourceMaps[0]?.mapError).toContain("no sources list");
  });
});

describe("parsing maps", () => {
  test("the anti-script prefix and sectioned maps", () => {
    expect(parseSourceMap(`)]}'\n${MAP}`).sources).toHaveLength(2);
    const sectioned = JSON.stringify({
      version: 3,
      sections: [
        {
          offset: { line: 0, column: 0 },
          map: { version: 3, sourceRoot: "one", sources: ["a.js"], sourcesContent: ["A"], names: ["x"] },
        },
        { offset: { line: 9, column: 0 }, map: { version: 3, sources: ["b.js", null], names: [] } },
      ],
    });
    const parsed = parseSourceMap(sectioned);
    expect(parsed.sources).toEqual(["one/a.js", "b.js", ""]);
    expect(parsed.sourcesContent).toEqual(["A", null, null]);
    expect(parsed.names).toBe(1);
  });

  test("things that are not maps", () => {
    expect(() => parseSourceMap("[]")).toThrow(SourceMapError);
    expect(() => parseSourceMap("{")).toThrow("not valid JSON");
    expect(() => parseSourceMap('{"sources":"x"}')).toThrow("no sources list");
  });
});

describe("safe paths for rebuilt sources", () => {
  const cases: Array<[string, string]> = [
    ["webpack:///./src/App.tsx", "src/App.tsx"],
    ["webpack://my-app/./src/index.js", "my-app/src/index.js"],
    ["../../src/main.ts", "src/main.ts"],
    ["../../../../../../etc/passwd", "etc/passwd"],
    ["/etc/passwd", "etc/passwd"],
    ["file:///home/user/project/src/a.ts", "home/user/project/src/a.ts"],
    ["C:\\Users\\dev\\app\\src\\b.ts", "Users/dev/app/src/b.ts"],
    ["..\\..\\windows\\system32\\drivers\\etc\\hosts", "windows/system32/drivers/etc/hosts"],
    ["src/a/../../../../b.ts", "b.ts"],
    ["./src/App.vue?vue&type=script&lang=ts", "src/App.vue_vue&type=script&lang=ts"],
    [".git/config", "_.git/config"],
    ["src/.env.production", "src/_.env.production"],
    ["HEAD", "_HEAD"],
    ["repo/head", "repo/_head"],
    ["con.txt", "_con.txt"],
    ["lib/AUX", "lib/_AUX"],
    ["src/evil\0name.js", "src/evil_name.js"],
    ["a/b/ trailing. /c.js", "a/b/_trailing_/c.js"],
    ["", "unnamed"],
    ["///", "unnamed"],
    ["..", "unnamed"],
    ["./.", "unnamed"],
    ['webpack:///external "React"', "external _React_"],
    ["src/页面/首页.vue", "src/页面/首页.vue"],
    ["a\nb/c\td.js", "a_b/c_d.js"],
    ["....//....//etc/passwd", "_/_/etc/passwd"],
    ["%2e%2e/%2e%2e/etc/passwd", "_2e_2e/_2e_2e/etc/passwd"],
    ["\\\\server\\share\\x.js", "server/share/x.js"],
  ];

  test.each(cases)("%j becomes %j", (name, expected) => {
    expect(sanitizeSourcePath(name)).toBe(expected);
  });

  test("the source root is applied and cannot climb out either", () => {
    expect(sanitizeSourcePath("a.ts", "/src/")).toBe("src/a.ts");
    expect(sanitizeSourcePath("x.ts", "../../..")).toBe("x.ts");
    expect(sanitizeSourcePath("webpack:///./y.ts", "ignored/root")).toBe("y.ts");
  });

  test("long names are cut", () => {
    const path = sanitizeSourcePath(`src/${"n".repeat(300)}.js`);
    expect(path.split("/").every((segment) => segment.length <= 100)).toBe(true);
    const deep = sanitizeSourcePath(Array.from({ length: 80 }, (_, i) => `d${i}`).join("/"));
    expect(deep.split("/").length).toBeLessThanOrEqual(32);
  });

  test("whatever the name, the result stays inside the output directory", () => {
    const pieces = [
      "..",
      ".",
      "",
      "/",
      "\\",
      "a",
      ".git",
      "C:",
      "con",
      "x y",
      "\0",
      "%2e%2e",
      "..\\",
      "~",
      "$HOME",
      "`id`",
      "é",
      "HEAD",
    ];
    let seed = 7;
    const next = (): number => {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      return seed;
    };
    for (let i = 0; i < 3000; i++) {
      const count = 1 + (next() % 7);
      const name = Array.from({ length: count }, () => pieces[next() % pieces.length]).join(
        next() % 2 === 0 ? "/" : "\\",
      );
      const path = sanitizeSourcePath(name, next() % 5 === 0 ? "../.." : null);
      expect(path.startsWith("/")).toBe(false);
      expect(path).not.toMatch(/[\\:\0]/);
      for (const segment of path.split("/")) {
        expect(segment.length).toBeGreaterThan(0);
        expect(segment).not.toBe("..");
        expect(segment.startsWith(".")).toBe(false);
        expect(segment.toUpperCase()).not.toBe("HEAD");
      }
    }
  });
});

describe("rebuilding the source tree", () => {
  test("embedded sources become files; the rest is listed as skipped", () => {
    const map = parseSourceMap(
      JSON.stringify({
        version: 3,
        sources: [
          "webpack:///./src/a.js",
          "webpack:///./src/A.js",
          "webpack:///./src/a.js",
          "webpack:///./src/lib",
          "webpack:///./src/lib/util.js",
          "../../../outside.js",
          "webpack:///node_modules/x/index.js",
        ],
        sourcesContent: ["one", "two", "three", "four", "five", "six", null],
      }),
    );
    const result = rebuildSourceTree(map);
    expect(result.files.map((file) => [file.path, file.content])).toEqual([
      ["src/a.js", "one"],
      ["src/A~2.js", "two"],
      ["src/a~3.js", "three"],
      ["src/lib", "four"],
      ["_conflicts/4/src/lib/util.js", "five"],
      ["outside.js", "six"],
    ]);
    expect(result.files[0]?.source).toBe("webpack:///./src/a.js");
    expect(result.skipped).toEqual([{ source: "webpack:///node_modules/x/index.js", reason: "no embedded content" }]);
  });

  test("a file cannot take the place of a directory that is already in use", () => {
    const map = parseSourceMap(
      JSON.stringify({ version: 3, sources: ["src/dir/x.js", "src/dir"], sourcesContent: ["x", "d"] }),
    );
    expect(rebuildSourceTree(map).files.map((file) => file.path)).toEqual(["src/dir/x.js", "src/dir~2"]);
  });

  test("limits on the number and size of files", () => {
    const map = parseSourceMap(
      JSON.stringify({ version: 3, sources: ["a.js", "b.js", "c.js"], sourcesContent: ["aaaa", "bbbb", "cccc"] }),
    );
    const byCount = rebuildSourceTree(map, { maxFiles: 2 });
    expect(byCount.files).toHaveLength(2);
    expect(byCount.skipped).toEqual([{ source: "c.js", reason: "more than 2 files" }]);
    const bySize = rebuildSourceTree(map, { maxTotalCharacters: 9 });
    expect(bySize.files).toHaveLength(2);
    expect(bySize.skipped[0]?.reason).toBe("size limit reached");
  });

  test("a source without a name still gets a file", () => {
    const map = parseSourceMap(JSON.stringify({ version: 3, sources: [null, ""], sourcesContent: ["x", "y"] }));
    expect(rebuildSourceTree(map).files.map((file) => file.path)).toEqual(["source-0", "source-1"]);
  });
});
