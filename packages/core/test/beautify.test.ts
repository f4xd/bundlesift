import { analyze } from "@repo/core";
import { parse, tokenizer } from "acorn";
import { describe, expect, test } from "vitest";

function tokensOf(source: string): string[] {
  const out: string[] = [];
  parse(source, {
    ecmaVersion: "latest",
    sourceType: "module",
    onToken: (token) => out.push(source.slice(token.start, token.end)),
  });
  return out;
}

const UNIT =
  'var a=function(e,t){if(e){return fetch("/api/one/"+t)}else{for(var n=0;n<3;n++){t+=n}}return{x:1,y:[1,2,3],z:`a${t}b;{`}},b=1;a(b),a(2);x=/[;{}]/.test(s)?1:2;';
const MINIFIED =
  UNIT +
  Array.from({ length: 40 }, (_, i) => `function f${i}(e){return e?{k:e,v:[e,e]}:null}`).join("") +
  'fetch("/api/last");';

describe("beautifying minified code", () => {
  const result = analyze([{ name: "min.js", source: MINIFIED }], { includeBeautified: true });
  const pretty = result.beautified[0]?.source ?? "";

  test("minified input is detected, beautified and returned on request", () => {
    expect(result.report.files[0]).toMatchObject({ minified: true, beautified: true, lines: 1 });
    expect(result.beautified).toHaveLength(1);
    expect(result.beautified[0]?.name).toBe("min.js");
    expect(pretty.split("\n").length).toBeGreaterThan(40);
    expect(Math.max(...pretty.split("\n").map((line) => line.length))).toBeLessThan(200);
  });

  test("the beautified text has exactly the same tokens", () => {
    expect(tokensOf(pretty)).toEqual(tokensOf(MINIFIED));
  });

  test("templates and regular expressions are copied untouched", () => {
    expect(pretty).toContain("`a${t}b;{`");
    expect(pretty).toContain("/[;{}]/.test(s)");
  });

  test("findings keep the position in the input and add the line in the beautified copy", () => {
    const endpoints = result.report.findings.endpoints;
    const first = endpoints.find((endpoint) => endpoint.path === "/api/one/{param}");
    const last = endpoints.find((endpoint) => endpoint.path === "/api/last");
    expect(first?.location.line).toBe(1);
    expect(first?.location.column).toBe(MINIFIED.indexOf("fetch(") + 1);
    const lines = pretty.split("\n");
    expect(lines[(first?.location.beautifiedLine ?? 0) - 1]).toContain('fetch("/api/one/"');
    expect(lines[(last?.location.beautifiedLine ?? 0) - 1]).toContain('fetch("/api/last")');
    // The excerpt of a one-line file is a window, not the whole line.
    expect(first?.context.length).toBeLessThanOrEqual(162);
    expect(first?.context).toContain('fetch("/api/one/"+t)');
  });

  test("the beautified copies are not returned unless asked for", () => {
    expect(analyze([{ name: "min.js", source: MINIFIED }]).beautified).toEqual([]);
  });
});

describe("what is left alone", () => {
  test("readable code is not beautified and carries no beautified line", () => {
    const source = 'function load() {\n  return fetch("/api/readable");\n}\n';
    const result = analyze([{ name: "plain.js", source }], { includeBeautified: true });
    expect(result.report.files[0]).toMatchObject({ minified: false, beautified: false });
    expect(result.beautified).toEqual([]);
    expect(result.report.findings.endpoints[0]?.location).toEqual({ file: "plain.js", line: 2, column: 10 });
  });

  test("line breaks that end statements are kept as line breaks", () => {
    const filler = "x".repeat(600);
    const source = `var s="${filler}"\nvar t="${filler}"\nvar u=s+t\nfetch("/api/asi")`;
    const result = analyze([{ name: "asi.js", source }], { includeBeautified: true });
    expect(result.report.files[0]?.beautified).toBe(true);
    const pretty = result.beautified[0]?.source ?? "";
    expect(tokensOf(pretty)).toEqual(tokensOf(source));
    expect(result.report.findings.endpoints[0]?.location).toMatchObject({ line: 4, column: 1, beautifiedLine: 4 });
  });

  test("comments survive, and a line comment still ends at the end of its line", () => {
    const filler = "y".repeat(700);
    const source = `/*! banner */var a=1;// note\nvar b="${filler}";/* block */fetch("/api/commented");`;
    const result = analyze([{ name: "c.js", source }], { includeBeautified: true });
    const pretty = result.beautified[0]?.source ?? "";
    expect(pretty).toContain("/*! banner */");
    expect(pretty).toContain("// note\n");
    expect(pretty).toContain("/* block */");
    expect(tokensOf(pretty)).toEqual(tokensOf(source));
  });

  test("the tokenizer agrees that nothing was joined", () => {
    // A direct check with the standalone tokenizer on a small tricky sample.
    const source = "a=b+ +c;d=e- -f;g=h/i/j;k=l++ +m;" + "z();".repeat(200);
    const result = analyze([{ name: "t.js", source }], { includeBeautified: true });
    const pretty = result.beautified[0]?.source ?? "";
    const count = (text: string): number => [...tokenizer(text, { ecmaVersion: "latest" })].length;
    expect(count(pretty)).toBe(count(source));
  });
});
