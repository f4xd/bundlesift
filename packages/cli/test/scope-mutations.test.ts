import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import { expect, test } from "vitest";
import { isAlias, isNode, parse, parseDocument, visit } from "yaml";
import { parseScope, ScopeError, type Scope } from "../src/scope/scope.ts";

/**
 * The reader against text nobody wrote on purpose: the shared files with a
 * few random changes each. Whatever the text, the answer is a scope or a
 * list of problems. When a text loads, the rules of the reference are checked
 * on it a second time, by a plain reading that shares no code with the
 * reader: the file is read twice with the types of YAML, once as YAML 1.1
 * and once as YAML 1.2, and the two readings must agree with each other,
 * with the rules and with the scope. The changes come from a generator with
 * a fixed seed, so every run sees the same texts.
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

/** Pieces of YAML and of scope files, put in at random places. */
const PIECES = [
  ...[":", " ", "\n", "  ", "- ", "[", "]", "{", "}", ",", '"', "'", "#", "*", "~", "|", ">", "?", "\t", "\r\n", "\0"],
  ...["&a ", "*a", "&a [*a]", "!!str ", "!!set ", "!x ", "<<", "---\n", "%YAML 1.1\n---\n", "\u{feff}", "\u{e9}"],
  ...["version", "programmes", "name", "include", "exclude", "request", "user_agent", "headers", "rate_limit"],
  ...["requests_per_second", "concurrency", "1", "0", "-1", "2.5", "true", "null", ".inf", "Host", "X-A", "__proto__"],
  ...["example.com", "*.example.com", "192.0.2.0/28", "::ffff:192.0.2.1", "2001:db8::/32"],
];

/** Whole values, right and wrong, put in the place of a quoted value. */
const VALUES = [
  ...["example.net", "*.example.net", "EXAMPLE.net.", "198.51.100.0/24", "203.0.113.9", "2001:db8:1::/48"],
  ...["localhost", "a_b.example.net", "::1", "::/0", "handle", "tool/2.0 (+contact)", "a\\tb", "Example programme"],
  ...["::ffff:203.0.113.9", "::ffff:203.0.113.0/120", "198.51.100.1/24", "198.51.100.0/33", "2001:db8::1/32"],
  ...["example.net:8443", "https://example.net", " example.net", "example.net ", "exa mple.net", "user@example.net"],
  ...["example.net/app", "a.*.example.net", "*", "*example.net", "[2001:db8::1]", "example.net\\0", "", "0x7f.1"],
  ...["-bad-.example.net", "192.0.2.0/255.255.255.0", "*.192.0.2.1", "caf\\xE9", "a\\nb", " a", "a ", "x\\x07"],
  ...["X-Real-IP", "Connection", "Transfer-Encoding", "Via", "Keep-Alive", "TE", "x-research", "x forwarded", "7"],
];

/** Whole values put in the place of a number or of a word without quotes. */
const SCALARS = [
  ...["1", "2", "4", "0", "-1", "0.5", "2.5", "4.0", "1.0", "010", "1e1", "+2", "0x4", "1_0", "1:30", ".inf"],
  ...["true", "yes", "no", "on", "null", "~", "2026-01-01", '"2"', '"a"', "[1]", "{}", "a", "word", "example.org", ""],
];

const KEYS = ["version", "programmes", "name", "include", "exclude", "request", "user_agent", "headers", "rate_limit"];
const MORE_KEYS = [
  "requests_per_second",
  "concurrency",
  "excludes",
  "programme",
  "timeout",
  "Host",
  "X-Forwarded-For",
  "<<",
];

const REFUSED_HEADERS = [
  ...["x-forwarded-for", "x-forwarded-host", "x-real-ip", "x-originating-ip", "x-client-ip", "x-remote-ip"],
  ...["x-remote-addr", "forwarded", "true-client-ip", "cf-connecting-ip", "via"],
  ...["host", "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade", "te", "trailer"],
  ...["expect", "proxy-authorization", "proxy-connection"],
];
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
/** Rule 16: printable ASCII with tabs inside, nothing blank at either end, not empty. */
const ONE_LINE = /^[!-~](?:[ -~\t]*[!-~])?$/;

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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** An IP address as one number, by way of the URL parser of the platform. Null for a text that is none. */
function addressNumber(text: string, family: number): bigint | null {
  try {
    if (family === 4) {
      return new URL(`http://${text}`).hostname.split(".").reduce((sum, part) => (sum << 8n) | BigInt(part), 0n);
    }
    const [head = "", tail] = new URL(`http://[${text}]`).hostname.slice(1, -1).split("::");
    const groups = (part: string): string[] => (part === "" ? [] : part.split(":"));
    const all =
      tail === undefined
        ? groups(head)
        : [...groups(head), ...Array<string>(8 - groups(head).length - groups(tail).length).fill("0"), ...groups(tail)];
    return all.reduce((sum, group) => (sum << 16n) | BigInt(`0x${group}`), 0n);
  } catch {
    return null;
  }
}

/** Rules 2, 9, 10 and 18 for one include or exclude entry, read literally. */
function entryProblems(entry: unknown): string[] {
  if (typeof entry !== "string") return ["an entry is not a string"];
  if (entry === "" || /\s/.test(entry) || /\p{Cc}/u.test(entry)) return ["an entry is empty or has white space"];
  if (entry.includes("://")) return ["an entry has a scheme"];
  if (entry.includes("@")) return ["an entry has credentials"];
  if (entry.includes("[") || entry.includes("]")) return ["an entry has brackets"];
  const slash = entry.indexOf("/");
  const address = slash >= 0 ? entry.slice(0, slash) : entry;
  const family = isIP(address);
  // The mapped form of an IPv4 address: 80 bits of zero, 16 bits of one, then the address.
  if (family === 6 && (addressNumber(address, 6) ?? 0n) >> 32n === 0xffffn) return ["an entry is IPv4-mapped"];
  if (slash >= 0) {
    const prefix = entry.slice(slash + 1);
    const bits = family === 4 ? 32 : 128;
    if (family === 0 || !/^\d+$/.test(prefix) || Number(prefix) > bits) return ["an entry has a path"];
    const number = addressNumber(address, family);
    const hostBits = BigInt(bits - Number(prefix));
    if (number === null || (number & ((1n << hostBits) - 1n)) !== 0n) return ["a range has host bits set"];
    return [];
  }
  if (family !== 0) return [];
  if (entry.includes(":")) return ["an entry has a port"];
  const name = entry.startsWith("*.") ? entry.slice(2) : entry;
  if (name.includes("*")) return ["a wildcard is in the wrong place"];
  if (isIP(name) !== 0) return ["a wildcard stands in front of an address"];
  return [];
}

/** Rule 22: what Python strips from the ends of a string, and what it calls printable. */
function trimmedName(name: string): string {
  const edge =
    "[\\t-\\r\\x1c-\\x20\\x85\\xa0\\u{1680}\\u{2000}-\\u{200a}\\u{2028}\\u{2029}\\u{202f}\\u{205f}\\u{3000}]";
  return name.replace(new RegExp(`^${edge}+|${edge}+$`, "gu"), "");
}

/** The rules of the reference for a whole file, read literally off its data. */
function literalProblems(data: unknown): string[] {
  const found: string[] = [];
  const onlyKeys = (value: Record<string, unknown>, allowed: string[]): void => {
    if (Object.keys(value).some((key) => !allowed.includes(key))) found.push("an unknown key");
  };
  const oneLine = (value: unknown, what: string): void => {
    if (typeof value !== "string" || !ONE_LINE.test(value)) found.push(`${what} is not one line of printable ASCII`);
  };
  if (!isRecord(data)) return ["the file is not a mapping"];
  onlyKeys(data, ["version", "programmes"]);
  if (data["version"] !== 1) found.push("the version is not 1");
  const programmes = data["programmes"];
  if (!Array.isArray(programmes) || programmes.length === 0) return [...found, "there are no programmes"];
  const names = new Set<unknown>();
  for (const programme of programmes as unknown[]) {
    if (!isRecord(programme)) {
      found.push("a programme is not a mapping");
      continue;
    }
    onlyKeys(programme, ["name", "include", "exclude", "request"]);
    const { name, include, exclude, request } = programme;
    if (typeof name !== "string") {
      found.push("a programme has no name");
    } else {
      const trimmed = trimmedName(name);
      const length = [...trimmed].length;
      if (length < 1 || length > 100) found.push("a name is not 1 to 100 characters long");
      if (/(?! )[\p{C}\p{Z}]/u.test(trimmed)) found.push("a name has a character that does not print");
      if (names.has(trimmed)) found.push("a programme name is used twice");
      names.add(trimmed);
    }
    if (!Array.isArray(include) || include.length === 0) found.push("include is not a list with entries");
    if ("exclude" in programme && !Array.isArray(exclude)) found.push("exclude is not a list");
    for (const list of [include, exclude]) {
      if (Array.isArray(list)) for (const entry of list as unknown[]) found.push(...entryProblems(entry));
    }
    if (!("request" in programme)) continue;
    if (!isRecord(request)) {
      found.push("request is not a mapping");
      continue;
    }
    onlyKeys(request, ["user_agent", "headers", "rate_limit"]);
    if ("user_agent" in request) oneLine(request["user_agent"], "the user agent");
    const headers = request["headers"];
    if ("headers" in request && !isRecord(headers)) found.push("headers is not a mapping");
    if (isRecord(headers)) {
      const lower = Object.keys(headers).map((header) => header.toLowerCase());
      if (new Set(lower).size !== lower.length) found.push("two header names differ only in case");
      for (const [header, value] of Object.entries(headers)) {
        if (!TOKEN.test(header)) found.push("a header name is not a token");
        if (REFUSED_HEADERS.includes(header.toLowerCase())) found.push("a refused header");
        oneLine(value, "a header value");
      }
    }
    const limit = request["rate_limit"];
    if ("rate_limit" in request && !isRecord(limit)) found.push("rate_limit is not a mapping");
    if (isRecord(limit)) {
      onlyKeys(limit, ["requests_per_second", "concurrency"]);
      const rate = limit["requests_per_second"];
      const concurrency = limit["concurrency"];
      if ("requests_per_second" in limit && !(typeof rate === "number" && Number.isFinite(rate) && rate > 0)) {
        found.push("the rate is not a positive number");
      }
      if (
        "concurrency" in limit &&
        !(typeof concurrency === "number" && Number.isInteger(concurrency) && concurrency > 0)
      ) {
        found.push("the concurrency is not a positive whole number");
      }
    }
  }
  return found;
}

/**
 * Words that the YAML library takes for numbers or dates in its YAML 1.1
 * mode although YAML 1.1 itself, and other readers of it, take them for
 * strings: "e1", "0:30", "2026-1-1", a lone dot. The reader goes by YAML.
 */
const ONLY_THIS_LIBRARY = [
  /^[-+]?(?:[0-9][0-9_]*)?(?:\.[0-9_]*)?[eE][-+]?[0-9]+$/,
  /^[-+]?\.[0-9_]*$/,
  /^[-+]?0[0-9_]*(?::[0-5]?[0-9])+$/,
  /^[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}$/,
  /^[-+]?0[0-9_]+$/,
];

function checkLoaded(scope: Scope, text: string): void {
  // Rule 21: nothing of YAML that the format does not use.
  let extras = 0;
  visit(parseDocument(text), (_index, node) => {
    if (isAlias(node) || (isNode(node) && (node.anchor !== undefined || node.tag !== undefined))) extras++;
  });
  expect(extras, text).toBe(0);

  // Rules 19 and 20: read with the types of YAML 1.2 and of YAML 1.1, the file is the same file.
  const data: unknown = parse(text, { version: "1.2" });
  const older: unknown = parse(text, { version: "1.1", merge: false });
  expect(literalProblems(data), text).toEqual([]);
  const same = (now: unknown, then: unknown): boolean => {
    if (typeof now === "string" && typeof then !== "string") return ONLY_THIS_LIBRARY.some((form) => form.test(now));
    if (Array.isArray(now))
      return Array.isArray(then) && now.length === then.length && now.every((item, i) => same(item, then[i]));
    if (isRecord(now)) {
      return isRecord(then) && Object.keys(now).every((key) => same(now[key], then[key] ?? then[String(key)]));
    }
    return now === then;
  };
  expect(same(data, older), text).toBe(true);

  // What was loaded is what the file says.
  const written = (isRecord(data) ? data["programmes"] : []) as Array<Record<string, unknown>>;
  expect(
    scope.programmes.map((programme) => programme.name),
    text,
  ).toEqual(written.map((programme) => trimmedName(String(programme["name"]))));
  scope.programmes.forEach((programme, index) => {
    const source = written[index] ?? {};
    const include = (source["include"] ?? []) as unknown[];
    const exclude = (source["exclude"] ?? []) as unknown[];
    expect(programme.include.length, text).toBe(include.length);
    expect(programme.exclude.length, text).toBe(exclude.length);
    const request = isRecord(source["request"]) ? source["request"] : {};
    const limit = isRecord(request["rate_limit"]) ? request["rate_limit"] : {};
    expect(programme.request.userAgent, text).toBe(request["user_agent"] ?? null);
    expect({ ...programme.request.headers }, text).toEqual(request["headers"] ?? {});
    expect(programme.request.requestsPerSecond, text).toBe(limit["requests_per_second"] ?? 2);
    expect(programme.request.concurrency, text).toBe(limit["concurrency"] ?? 4);

    // Exclude always wins: a host that a programme excludes by name is never owned by that programme.
    for (const entry of exclude) {
      if (typeof entry === "string" && !entry.includes("*") && !entry.includes("/")) {
        expect(scope.match(entry)?.name, `${entry} in ${text}`).not.toBe(programme.name);
      }
    }
  });

  // Something that is not a host is never in scope.
  for (const host of ["", " ", "a b", "http://example.com/", "example.com/x", "user@example.com", "example.com\0"]) {
    expect(scope.match(host), text).toBeNull();
  }
}

test("any text is answered with a scope or with a list of problems, and what loads keeps the rules", () => {
  const next = generator(20261222);
  const pick = <T>(items: readonly T[]): T => items[Math.floor(next() * items.length)] as T;
  const valid = [cases.scope, EVERY_PART, ...cases.valid_files.map((entry) => entry.scope)];
  // Mostly files that load, so that a change has a fair chance of leaving one that still does.
  const seeds = [...valid, ...valid, ...valid, ...cases.invalid_files.map((entry) => entry.scope)];

  /** One change: a whole value or key swapped for another, or a few characters put in, taken out or repeated. */
  const change = (text: string): string => {
    const kind = next();
    if (kind < 0.3) {
      // Another value in the place of a quoted one.
      const quotes = [...text.matchAll(/"[^"\n]*"/g)];
      if (quotes.length === 0) return text;
      const target = pick(quotes);
      return `${text.slice(0, target.index)}"${pick(VALUES)}"${text.slice(target.index + target[0].length)}`;
    }
    if (kind < 0.45) {
      // Another value in the place of a number or a word without quotes, after a colon or in a list.
      const scalars = [...text.matchAll(/(?<=: |\[|, )[A-Za-z0-9.~:_+-]+(?=[ ,}\]\n]|$)/gm)];
      if (scalars.length === 0) return text;
      const target = pick(scalars);
      return text.slice(0, target.index) + pick(SCALARS) + text.slice(target.index + target[0].length);
    }
    if (kind < 0.55) {
      // Another key in the place of a key.
      const keys = [...text.matchAll(/[a-z_]+(?=:)/g)];
      if (keys.length === 0) return text;
      const target = pick(keys);
      return text.slice(0, target.index) + pick([...KEYS, ...MORE_KEYS]) + text.slice(target.index + target[0].length);
    }
    const at = Math.floor(next() * (text.length + 1));
    const cut = 1 + Math.floor(next() * 6);
    if (kind < 0.75) return text.slice(0, at) + pick(PIECES) + text.slice(at);
    if (kind < 0.87) return text.slice(0, at) + text.slice(at + cut);
    if (kind < 0.95) return text.slice(0, at) + pick(PIECES) + text.slice(at + cut);
    const from = Math.floor(next() * text.length);
    return text.slice(0, at) + text.slice(from, from + 1 + Math.floor(next() * 30)) + text.slice(at);
  };

  let loaded = 0;
  let refused = 0;
  for (let round = 0; round < 6000; round++) {
    let text = pick(seeds);
    const changes = 1 + Math.floor(next() * 2);
    for (let made = 0; made < changes; made++) text = change(text);
    let scope: Scope;
    try {
      scope = parseScope(text);
    } catch (error) {
      // Anything but a ScopeError is a fault of the reader, and fails the test here.
      if (!(error instanceof ScopeError))
        throw new Error(`not a list of problems for ${JSON.stringify(text)}`, { cause: error });
      expect(error.problems.length, text).toBeGreaterThan(0);
      for (const problem of error.problems) {
        expect(problem.trim().length, text).toBeGreaterThan(0);
        // No character from the file reaches a terminal as a control character.
        expect(problem, text).not.toMatch(/\p{Cc}/u);
      }
      refused++;
      continue;
    }
    loaded++;
    checkLoaded(scope, text);
  }
  // Both outcomes were seen often enough for the test to mean something.
  expect(loaded).toBeGreaterThan(300);
  expect(refused).toBeGreaterThan(3000);
});
