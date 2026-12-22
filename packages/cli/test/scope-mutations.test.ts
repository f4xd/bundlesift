import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { parseScope, ScopeError, type Scope } from "../src/scope/scope.ts";

/**
 * The reader against text nobody wrote on purpose: the shared files with a
 * few random changes each. Whatever the text, the answer is a scope or a
 * list of problems, and a scope that loads keeps the promises of the
 * reference. The changes come from a generator with a fixed seed, so every
 * run sees the same texts.
 */
const cases = JSON.parse(readFileSync(new URL("./fixtures/scope-cases.json", import.meta.url), "utf8")) as {
  scope: string;
  invalid_files: Array<{ scope: string }>;
  valid_files: Array<{ scope: string }>;
};

const EVERY_PART = [
  "version: 1",
  "programmes:",
  "  - name: first",
  '    include: ["example.com", "*.example.com", "192.0.2.0/28", "2001:db8::/32", "::ffff:198.51.100.7"]',
  '    exclude: ["status.example.com", "192.0.2.5"]',
  "    request:",
  '      user_agent: "name/1.0 (+contact)"',
  '      headers: { "X-Research": "handle", "Accept-Language": "en" }',
  "      rate_limit: { requests_per_second: 0.5, concurrency: 2 }",
  "  - name: second",
  '    include: ["example.org"]',
].join("\n");

const PIECES = [
  ...[":", " ", "\n", "  ", "- ", "[", "]", "{", "}", ",", '"', "'", "#", "*", "~", "|", ">", "?", "\t", "\r\n", "\0"],
  ...["&a ", "*a", "!!str ", "!!set ", "!x ", "<<", "---\n", "%YAML 1.1\n---\n", "\u{feff}", "\u{e9}"],
  ...["version", "programmes", "name", "include", "exclude", "request", "user_agent", "headers", "rate_limit"],
  ...["requests_per_second", "concurrency", "1", "0", "-1", "2.5", "true", "null", ".inf", "Host", "X-A", "__proto__"],
  ...["example.com", "*.example.com", "192.0.2.0/28", "::ffff:192.0.2.1", "2001:db8::/32"],
];

const REFUSED_HEADERS = ["host", "content-length", "transfer-encoding", "connection", "x-forwarded-for", "via"];
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

/** A small generator of numbers from 0 up to 1, the same on every run. */
function generator(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let mixed = state;
    mixed = Math.imul(mixed ^ (mixed >>> 15), mixed | 1);
    mixed ^= mixed + Math.imul(mixed ^ (mixed >>> 7), mixed | 61);
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4294967296;
  };
}

function checkLoaded(scope: Scope, text: string): void {
  expect(scope.programmes.length, text).toBeGreaterThan(0);
  const names = scope.programmes.map((programme) => programme.name);
  expect(new Set(names).size, text).toBe(names.length);
  for (const programme of scope.programmes) {
    expect(programme.name.trim().length, text).toBeGreaterThan(0);
    expect(programme.include.length, text).toBeGreaterThan(0);
    const { concurrency, requestsPerSecond, headers } = programme.request;
    expect(Number.isInteger(concurrency) && concurrency > 0, text).toBe(true);
    expect(Number.isFinite(requestsPerSecond) && requestsPerSecond > 0, text).toBe(true);
    for (const [name, value] of Object.entries(headers)) {
      expect(typeof value, text).toBe("string");
      expect(name, text).toMatch(HEADER_NAME);
      expect(REFUSED_HEADERS, text).not.toContain(name.toLowerCase());
    }
  }
  // Matching never throws, and something that is not a host is never in scope.
  for (const host of ["example.com", "a.example.com", "192.0.2.1", "::ffff:192.0.2.1", "[2001:db8::1]:443"]) {
    scope.match(host);
  }
  for (const host of ["", " ", "a b", "http://example.com/", "example.com/x", "user@example.com"]) {
    expect(scope.match(host), text).toBeNull();
  }
}

test("any text is answered with a scope or with a list of problems, and what loads keeps the rules", () => {
  const next = generator(20261222);
  const pick = <T>(items: readonly T[]): T => items[Math.floor(next() * items.length)] as T;
  const valid = [cases.scope, EVERY_PART, ...cases.valid_files.map((entry) => entry.scope)];
  // Mostly files that load, so that a change has a fair chance of leaving one that still does.
  const seeds = [...valid, ...valid, ...valid, ...cases.invalid_files.map((entry) => entry.scope)];
  let loaded = 0;
  let refused = 0;
  for (let round = 0; round < 4000; round++) {
    let text = pick(seeds);
    const changes = 1 + Math.floor(next() * 2);
    for (let change = 0; change < changes; change++) {
      const at = Math.floor(next() * (text.length + 1));
      const cut = 1 + Math.floor(next() * 6);
      const kind = next();
      if (kind < 0.4) {
        text = text.slice(0, at) + pick(PIECES) + text.slice(at);
      } else if (kind < 0.7) {
        text = text.slice(0, at) + text.slice(at + cut);
      } else if (kind < 0.9) {
        text = text.slice(0, at) + pick(PIECES) + text.slice(at + cut);
      } else {
        const from = Math.floor(next() * text.length);
        text = text.slice(0, at) + text.slice(from, from + 1 + Math.floor(next() * 30)) + text.slice(at);
      }
    }
    let scope: Scope;
    try {
      scope = parseScope(text);
    } catch (error) {
      // Anything but a ScopeError is a fault of the reader, and fails the test here.
      if (!(error instanceof ScopeError)) throw error;
      expect(error.problems.length, text).toBeGreaterThan(0);
      expect(
        error.problems.every((problem) => problem.trim().length > 0),
        text,
      ).toBe(true);
      refused++;
      continue;
    }
    loaded++;
    checkLoaded(scope, text);
  }
  // Both outcomes were seen often enough for the test to mean something.
  expect(loaded).toBeGreaterThan(50);
  expect(refused).toBeGreaterThan(2000);
});
