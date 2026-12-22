import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import { expect, test } from "vitest";
import { isAlias, isNode, isScalar, parse, parseDocument, visit } from "yaml";
import { parseScope, ScopeError, type Scope } from "../src/scope/scope.ts";

/**
 * The reader against text nobody wrote on purpose: the shared files with a
 * few random changes each. Whatever the text, the answer is a scope or a
 * list of problems. When a text loads, the rules of the reference are checked
 * on it a second time, by a plain reading that shares no code with the
 * reader: every value is looked at as it is written, and the file is read
 * twice with the types of YAML, once as YAML 1.1 and once as YAML 1.2. The
 * two readings must agree with each other, with the rules and with the scope.
 * The changes come from a generator with a fixed seed, so every run sees the
 * same texts.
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
  '    include: ["example.com", "*.example.com", "192.0.2.0/28", "2001:db8::/32", "2001:db8::7", "xn--bcher-kva.example"]',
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
  ...["\x01", "\x7f", "\x85", "\u{2028}", "\u{2029}", "\u{a0}", "| ", "> ", "|-\n", "000", "999", ".", "\r", "\r"],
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
  ...["X-Forwarded-Proto", "X-Host", "X-Hostname", "X-ClientIP", "X-Zip", "a.0x1f", "a.0xg", "example.0X"],
  ...["\\x1ca", "a\\x1f", "\\x85a\\xa0"],
  ...["xn--bcher-kva.example", "xn--a.example", "b\u{fc}cher.example", "\u{ff10}.example.net", "0x7f", "0x7f.example"],
  ...["example.123", "a-.example.net", "3221225985", "192.0.2.01", "yes", "No", "1000", "0.001", "a\\x85b", "a\\Lb"],
];

/** Whole values put in the place of a number or of a word without quotes. */
const SCALARS = [
  ...["1", "2", "4", "0", "-1", "0.5", "2.5", "4.0", "1.0", "010", "1e1", "+2", "0x4", "1_0", "1:30", ".inf"],
  ...["true", "yes", "no", "on", "null", "~", "2026-01-01", '"2"', '"a"', "[1]", "{}", "a", "word", "example.org", ""],
  ...["1000", "1001", "999.999", "1000.000", "1000.001", "0.001", "0.0001", "0.000", "99999999999999999999", "9999"],
  ...["Yes", "NO", "True", "Null", "y", "N", "a b", "a.b-c_d", "e1", "_a", "192.0.2.1", "xn--bcher-kva.example"],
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

/** Rule 13: the headers that the HTTP client owns, or that change how the connection behaves. */
const CLIENT_HEADERS = [
  ...["host", "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade", "te", "trailer"],
  ...["expect", "proxy-authorization", "proxy-connection"],
];
/** Rule 7: the single names by which proxies say where a request came from or where it should go. */
const PROXY_HEADERS = [
  ...["via", "forwarded", "x-host", "x-original-host", "x-http-host-override", "x-original-url", "x-rewrite-url"],
  ...["x-http-method-override", "x-http-method", "x-method-override"],
];

/** Rules 7 and 13 for one header name, read literally. */
function isRefusedHeader(header: string): boolean {
  const lower = header.toLowerCase();
  if (CLIENT_HEADERS.includes(lower) || PROXY_HEADERS.includes(lower)) return true;
  return lower.includes("forwarded") || ["-ip", "-addr", "clientip"].some((end) => lower.endsWith(end));
}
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

const LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS = "0123456789";
const madeOf = (text: string, allowed: string): boolean => [...text].every((character) => allowed.includes(character));

/** Rule 19: a word that may stand without quotes. */
function isPlainWord(word: string): boolean {
  if (["y", "n", "yes", "no", "on", "off", "true", "false", "null"].includes(word.toLowerCase())) return false;
  return word.length > 0 && madeOf(word.slice(0, 1), LETTERS) && madeOf(word, `${LETTERS}${DIGITS}.-_`);
}

/** Rule 20: up to four digits without a leading zero, and for a rate up to three more after a point; above 0, at most 1000. */
function isNumber(text: string, fraction: boolean): boolean {
  const parts = text.split(".");
  const [whole = "", after = ""] = parts;
  if (parts.length > (fraction ? 2 : 1)) return false;
  if (whole.length < 1 || whole.length > 4 || !madeOf(whole, DIGITS)) return false;
  if (whole.length > 1 && whole.startsWith("0")) return false;
  if (parts.length === 2 && (after.length < 1 || after.length > 3 || !madeOf(after, DIGITS))) return false;
  return Number(text) > 0 && Number(text) <= 1000;
}

/** Rule 23: a host name, with or without its trailing dot. */
function hostNameProblems(text: string): string[] {
  const name = text.endsWith(".") ? text.slice(0, -1) : text;
  if (name.length < 1 || name.length > 253) return ["a host name is not 1 to 253 characters long"];
  const labels = name.split(".");
  for (const label of labels) {
    if (label.length < 1 || label.length > 63) return ["a label is not 1 to 63 characters long"];
    if (!madeOf(label, `${LETTERS}${DIGITS}-_`)) return ["a label has a character that a host name cannot have"];
    if (label.startsWith("-") || label.endsWith("-")) return ["a label begins or ends with a hyphen"];
  }
  const last = (labels.at(-1) ?? "").toLowerCase();
  if (madeOf(last, DIGITS)) return ["the last label of a host name is all digits"];
  if (last.startsWith("0x") && madeOf(last.slice(2), `${DIGITS}abcdef`)) {
    return ["the last label of a host name is a hexadecimal number"];
  }
  return [];
}

/** Rules 2, 9, 10, 18 and 23 for one include or exclude entry, read literally. */
function entryProblems(entry: unknown): string[] {
  if (typeof entry !== "string") return ["an entry is not a string"];
  if (entry === "" || /\s/.test(entry) || /\p{Cc}/u.test(entry)) return ["an entry is empty or has white space"];
  if ([...entry].some((character) => character < "!" || character > "~")) return ["an entry is not ASCII"];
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
  return hostNameProblems(name);
}

/** Rule 22: the white space that is taken off the ends of a name. It is this list and nothing else. */
function trimmedName(name: string): string {
  const edge = "[\\t-\\r\\x20\\x85\\xa0\\u{1680}\\u{2000}-\\u{200a}\\u{2028}\\u{2029}\\u{202f}\\u{205f}\\u{3000}]";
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
        if (isRefusedHeader(header)) found.push("a refused header");
        oneLine(value, "a header value");
      }
    }
    const limit = request["rate_limit"];
    if ("rate_limit" in request && !isRecord(limit)) found.push("rate_limit is not a mapping");
    if (isRecord(limit)) {
      onlyKeys(limit, ["requests_per_second", "concurrency"]);
      const rate = limit["requests_per_second"];
      const concurrency = limit["concurrency"];
      if ("requests_per_second" in limit && !(typeof rate === "number" && rate > 0 && rate <= 1000)) {
        found.push("the rate is not a number above 0 and up to 1000");
      }
      if (
        "concurrency" in limit &&
        !(typeof concurrency === "number" && Number.isInteger(concurrency) && concurrency >= 1 && concurrency <= 1000)
      ) {
        found.push("the concurrency is not a whole number from 1 to 1000");
      }
    }
  }
  return found;
}

/**
 * The one kind of plain word that the YAML library takes for a number in its
 * YAML 1.1 mode although YAML 1.1 itself, and other readers of it, take it
 * for a string: "e1", "E-5". The rule goes by YAML.
 */
const ONLY_THIS_LIBRARY = /^[eE]-?[0-9]+$/;

function checkLoaded(scope: Scope, given: string): void {
  // In YAML a carriage return ends a line by itself too. The library that does the second reading knows it
  // only in front of a line feed, so the text is given to it with line feeds.
  const text = given.replace(/\r(?!\n)/g, "\n");
  // Rule 25: no control character but tab and line ends, and no line or paragraph separator.
  for (const character of text) {
    const code = character.codePointAt(0) ?? 0;
    const control = (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) || (code >= 0x7f && code <= 0x9f);
    expect(control || code === 0x2028 || code === 0x2029, text).toBe(false);
  }

  // Rule 21: nothing of YAML that the format does not use.
  // Rules 19 and 20: what stands without quotes is a plain word or a number in plain digits, nothing is
  // written as a block, and what stands in quotes stands on one line.
  let extras = 0;
  const notPlain: string[] = [];
  const document = parseDocument(text);
  visit(document, (_index, node) => {
    if (isAlias(node) || (isNode(node) && (node.anchor !== undefined || node.tag !== undefined))) extras++;
    if (!isScalar(node)) return;
    const [start = 0, end = 0] = node.range ?? [];
    const source = typeof node.source === "string" ? node.source : "";
    if (node.type === "PLAIN") {
      if (!isPlainWord(source) && !isNumber(source, true)) notPlain.push(source);
    } else if (node.type !== "QUOTE_DOUBLE" && node.type !== "QUOTE_SINGLE") {
      notPlain.push(`a block: ${source}`);
    } else if (/[\r\n]/.test(text.slice(start, end))) {
      notPlain.push(`over several lines: ${source}`);
    }
  });
  expect(extras, text).toBe(0);
  expect(notPlain, text).toEqual([]);

  // Rule 26: a tab stands in quotes or in a comment and nowhere else, and a comment starts at the beginning
  // of a line or after a space. The text is walked character by character, with the places of the quoted
  // strings taken from the second reading.
  const inQuotes = new Set<number>();
  visit(document, (_index, node) => {
    if (!isScalar(node) || (node.type !== "QUOTE_DOUBLE" && node.type !== "QUOTE_SINGLE")) return;
    const [start = 0, end = 0] = node.range ?? [];
    for (let at = start; at < end; at++) inQuotes.add(at);
  });
  // A byte order mark at the very start is no part of the first line.
  const first = text.startsWith("\u{feff}") ? 1 : 0;
  let comment = false;
  for (let at = first; at < text.length; at++) {
    const character = text[at];
    if (character === "\n" || character === "\r") {
      comment = false;
    } else if (!comment && !inQuotes.has(at)) {
      if (character === "#") {
        expect(at === first || [" ", "\n", "\r"].includes(text[at - 1] ?? ""), text).toBe(true);
        comment = true;
      }
      expect(character, text).not.toBe("\t");
    }
  }
  // Rule 20, on the numbers as they are written.
  visit(document, {
    Pair(_index, pair) {
      const key = isScalar(pair.key) ? pair.key.source : undefined;
      const value = isScalar(pair.value) && pair.value.type === "PLAIN" ? pair.value.source : undefined;
      if (key === "version") expect(value, text).toBe("1");
      if (key === "requests_per_second") expect(value !== undefined && isNumber(value, true), text).toBe(true);
      if (key === "concurrency") expect(value !== undefined && isNumber(value, false), text).toBe(true);
    },
  });

  // Read with the types of YAML 1.2 and of YAML 1.1, the file is the same file.
  const data: unknown = parse(text, { version: "1.2" });
  const older: unknown = parse(text, { version: "1.1", merge: false });
  expect(literalProblems(data), text).toEqual([]);
  const same = (now: unknown, then: unknown): boolean => {
    if (typeof now === "string" && typeof then !== "string") return ONLY_THIS_LIBRARY.test(now);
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
    // Rules 1, 2 and 24: where nothing is excluded, a name that is included is in scope as it is written,
    // in capitals and with a trailing dot too, and so is a name below a wildcard.
    if (exclude.length > 0) return;
    for (const entry of include) {
      if (typeof entry !== "string" || entry.includes("/") || isIP(entry) !== 0) continue;
      const name = entry.startsWith("*.") ? `below.${entry.slice(2)}` : entry;
      const dotted = name.endsWith(".") ? name : `${name}.`;
      // A name of 253 characters has no room for a label in front of it.
      if (dotted.length > 254) continue;
      for (const host of [name, name.toUpperCase(), dotted, `${name}:8443`, `${dotted}:0`, `${name}:00080`]) {
        expect(scope.match(host), `${host} in ${text}`).not.toBeNull();
      }
      // Rule 1: with nothing after the colon, or with something there that is no port, it is in no scope.
      for (const host of [`${name}:`, `${name}:000080`, `${name}:65536`, `${name}:80.`, `${name}::80`]) {
        expect(scope.match(host), `${host} in ${text}`).toBeNull();
      }
    }
  });

  // Something that is not a host is never in scope, and neither is a host that is not written plainly (rule 24).
  for (const host of [
    ...["", " ", "a b", "http://example.com/", "example.com/x", "user@example.com", "example.com\0"],
    ...[" example.com", "example.com ", "example.com\n", "\texample.org", "b\u{fc}cher.example", "ex\u{e4}mple.com"],
    ...["3221225985", "0xc0.0.2.1", "192.0.2.01", "192.0.513", "0300.0.2.1", "127.1", "010.0.0.1", "1.2.3"],
    ...["example.com:", "192.0.2.1:", "[2001:db8::1]:", "example.com:000080", "a.0x1f", "example.0X", "0x7f"],
  ]) {
    expect(scope.match(host), `${JSON.stringify(host)} in ${text}`).toBeNull();
  }
}

test("any text is answered with a scope or with a list of problems, and what loads keeps the rules", () => {
  const next = generator(20261222);
  const pick = <T>(items: readonly T[]): T => items[Math.floor(next() * items.length)] as T;
  const valid = [cases.scope, EVERY_PART, ...cases.valid_files.map((entry) => entry.scope)];
  // Mostly files that load, so that a change has a fair chance of leaving one that still does.
  const seeds = [...Array.from({ length: 6 }, () => valid).flat(), ...cases.invalid_files.map((entry) => entry.scope)];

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

  // The files that are valid as they stand pass the second reading too.
  for (const text of valid) checkLoaded(parseScope(text), text);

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
