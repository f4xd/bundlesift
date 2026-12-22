import { isAlias, isMap, isNode, isScalar, LineCounter, parseDocument, visit, type Document } from "yaml";
import { visibleLine } from "../terminal.ts";
import { cidrContains, parseCidr, parseIp, type Cidr, type IpAddress } from "./ip.ts";

/**
 * The scope file, version 1. The format is described in docs/scope-file.md and
 * is shared with the recon tool; both must read a file the same way.
 */

export type Pattern =
  | { kind: "host"; host: string }
  | { kind: "wildcard"; suffix: string }
  | { kind: "ip"; address: IpAddress }
  | { kind: "cidr"; cidr: Cidr };

export interface RequestSettings {
  /** Null means the default of the tool, and so does a blank value. */
  userAgent: string | null;
  headers: Record<string, string>;
  requestsPerSecond: number;
  concurrency: number;
}

export interface Programme {
  name: string;
  include: Pattern[];
  exclude: Pattern[];
  request: RequestSettings;
}

export const DEFAULT_REQUESTS_PER_SECOND = 2;
export const DEFAULT_CONCURRENCY = 4;

/** Headers that spoof where a request comes from or who sends it. Refused when the file is loaded (rule 7). */
const SPOOFING_HEADERS = new Set([
  "x-forwarded-for",
  "x-forwarded-host",
  "x-real-ip",
  "x-originating-ip",
  "x-client-ip",
  "x-remote-ip",
  "x-remote-addr",
  "forwarded",
  "true-client-ip",
  "cf-connecting-ip",
  "via",
]);

/** Headers the HTTP client sets itself. Refused when the file is loaded (rule 13). */
const CLIENT_HEADERS = new Set(["host", "content-length", "transfer-encoding", "connection"]);

const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const HOST_LABEL = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;

/** How many problems are listed. The rest are counted and not shown. */
const MAX_PROBLEMS = 100;
/** How much of one value from the file is quoted in a message, and how long one message may be. */
const MAX_QUOTED = 200;
const MAX_PROBLEM_LENGTH = 1000;

/** A value from the file, in quotes, for a message. A long one is cut. */
function quoted(text: string): string {
  if (text.length <= MAX_QUOTED) return visibleLine(JSON.stringify(text));
  const start = visibleLine(JSON.stringify(text.slice(0, MAX_QUOTED)));
  return `${start} (the first ${MAX_QUOTED} of ${text.length} characters)`;
}

/** What a value is, for a message, when it is not what was asked for. */
function described(value: unknown): string {
  if (typeof value === "string") return quoted(value);
  if (typeof value === "number" || typeof value === "boolean" || value === null) return String(value);
  if (Array.isArray(value)) return "a list";
  return isMapping(value) ? "a mapping" : "a value of another kind";
}

/**
 * Why a scope file was refused. Problems quote what the file says, and the
 * file may say anything, so no problem carries a character that a terminal
 * would act on, none is longer than a screen can take, and a file with
 * thousands of them gets the first hundred and a count of the rest.
 */
export class ScopeError extends Error {
  readonly problems: string[];

  constructor(problems: readonly string[], notListed: number = 0) {
    const shown = problems.slice(0, MAX_PROBLEMS).map((problem) => {
      const line = visibleLine(problem);
      return line.length > MAX_PROBLEM_LENGTH ? `${line.slice(0, MAX_PROBLEM_LENGTH)} (cut)` : line;
    });
    const more = notListed + Math.max(0, problems.length - MAX_PROBLEMS);
    if (more > 0) shown.push(`There are ${more} more problems, which are not listed.`);
    super(shown.length === 1 ? (shown[0] ?? "") : shown.map((problem) => `- ${problem}`).join("\n"));
    this.name = "ScopeError";
    this.problems = shown;
  }
}

/** The problems found so far. All are counted; only the first ones are kept. */
class Problems {
  readonly kept: string[] = [];
  private count = 0;

  push(problem: string): void {
    this.count++;
    if (this.kept.length < MAX_PROBLEMS) this.kept.push(problem);
  }

  /** The problems of a value that is used in this place too, as an anchor allows. */
  repeat(where: string, found: Problems): void {
    for (const problem of found.kept) {
      if (this.kept.length >= MAX_PROBLEMS) break;
      this.kept.push(where + problem);
    }
    this.count += found.count;
  }

  get any(): boolean {
    return this.count > 0;
  }

  error(): ScopeError {
    return new ScopeError(this.kept, this.count - this.kept.length);
  }
}

export type CanonicalHost = { kind: "name"; name: string } | { kind: "ip"; address: IpAddress };

/**
 * Puts a host in the form used for matching: lower-case ASCII (IDNA), no
 * port, no trailing dot. Accepts "host" and "host:port". The URL parser of
 * the platform does the work, so the host that is checked is read exactly as
 * the host that would be requested.
 */
export function canonicalHost(text: string): CanonicalHost | null {
  // Nothing is trimmed here. The URL parser would drop white space and control characters at the end of
  // its input without a word, and then a text that is not a host would be read as one.
  if (text.length === 0 || /[\s/?#@\\%]|\p{Cc}/u.test(text)) return null;
  let hostname: string;
  try {
    hostname = new URL(`http://${text}`).hostname;
  } catch {
    // A bare IPv6 address has colons that look like a port.
    try {
      hostname = new URL(`http://[${text}]`).hostname;
    } catch {
      return null;
    }
  }
  return canonicalHostname(hostname);
}

/** The same for a hostname that already came out of the URL parser. */
export function canonicalHostname(hostname: string): CanonicalHost | null {
  let name = hostname.toLowerCase();
  if (name.startsWith("[")) {
    const address = parseIp(name);
    return address === null ? null : { kind: "ip", address };
  }
  if (name.endsWith(".")) name = name.slice(0, -1);
  if (name.length === 0 || name.length > 253) return null;
  const address = parseIp(name);
  if (address !== null) return { kind: "ip", address };
  if (!name.split(".").every((label) => HOST_LABEL.test(label))) return null;
  return { kind: "name", name };
}

function patternMatches(pattern: Pattern, host: CanonicalHost): boolean {
  if (host.kind === "name") {
    if (pattern.kind === "host") return pattern.host === host.name;
    // "*.example.com" covers any depth below example.com and never example.com itself.
    if (pattern.kind === "wildcard") return host.name.endsWith(`.${pattern.suffix}`);
    // A name never matches an address entry: names are not resolved to decide scope.
    return false;
  }
  if (pattern.kind === "ip") {
    return pattern.address.version === host.address.version && pattern.address.value === host.address.value;
  }
  if (pattern.kind === "cidr") return cidrContains(pattern.cidr, host.address);
  return false;
}

export class Scope {
  readonly programmes: readonly Programme[];

  constructor(programmes: readonly Programme[]) {
    this.programmes = programmes;
  }

  /** The programme that owns a host, or null when the host is out of scope. */
  match(host: string): Programme | null {
    const canonical = canonicalHost(host);
    return canonical === null ? null : this.matchCanonical(canonical);
  }

  /** The programme that owns the host of an address. Only http and https addresses can be in scope. */
  matchUrl(url: URL): Programme | null {
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    const canonical = canonicalHostname(url.hostname);
    return canonical === null ? null : this.matchCanonical(canonical);
  }

  private matchCanonical(host: CanonicalHost): Programme | null {
    for (const programme of this.programmes) {
      if (!programme.include.some((pattern) => patternMatches(pattern, host))) continue;
      // Exclude always wins over include, within the programme.
      if (programme.exclude.some((pattern) => patternMatches(pattern, host))) continue;
      return programme;
    }
    return null;
  }
}

/** A YAML mapping, and nothing else that happens to be an object: not a list, a date or a set. */
function isMapping(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null) return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function unknownKeys(
  value: Record<string, unknown>,
  allowed: readonly string[],
  where: string,
  problems: Problems,
): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) {
      problems.push(`${where}: unknown key ${quoted(key)}. Allowed: ${allowed.join(", ")}.`);
    }
  }
}

const NOT_AN_ADDRESS = "Entries are bare hosts, wildcards, IP addresses or ranges.";

/**
 * Reads one include or exclude entry: a bare host, a wildcard, an IP address
 * or a CIDR range (rule 9). Nothing is trimmed or repaired; an entry that is
 * anything else is an error, and the answer is then what is wrong with it.
 */
function readPattern(entry: unknown): Pattern | string {
  if (typeof entry !== "string") return "each entry must be a string.";
  const fail = (reason: string): string => `${quoted(entry)} ${reason}`;
  if (entry.length === 0) return fail("is empty.");
  if (/\s/.test(entry)) return fail(`contains white space. ${NOT_AN_ADDRESS}`);
  if (/\p{Cc}/u.test(entry)) return fail(`has a control character in it. ${NOT_AN_ADDRESS}`);
  if (entry.includes("://")) return fail(`has a scheme. ${NOT_AN_ADDRESS}`);
  if (entry.includes("@")) return fail(`carries credentials. ${NOT_AN_ADDRESS}`);
  if (entry.includes("[") || entry.includes("]")) {
    return fail("is written with brackets. Write an IPv6 address without them.");
  }

  const slash = entry.indexOf("/");
  if (slash >= 0) {
    const result = parseCidr(entry);
    if (result.ok) return { kind: "cidr", cidr: result.cidr };
    // An IP address followed by a slash is a range that is wrong (rule 10). A name followed by one has a path.
    return parseIp(entry.slice(0, slash)) !== null
      ? fail(`is not a valid range: ${result.reason}.`)
      : fail(`has a path. ${NOT_AN_ADDRESS}`);
  }

  let name = entry;
  let wildcard = false;
  if (name.startsWith("*.")) {
    wildcard = true;
    name = name.slice(2);
  }
  if (name.includes("*")) {
    return fail(
      'uses "*" in a place that is not allowed. The wildcard must be the whole leftmost label, as in "*.example.com".',
    );
  }

  const address = parseIp(name);
  if (address !== null) {
    if (wildcard) return fail("puts a wildcard in front of an IP address.");
    return { kind: "ip", address };
  }
  if (name.includes(":")) return fail(`has a port, or is not a valid IPv6 address. ${NOT_AN_ADDRESS}`);

  const canonical = canonicalHost(name);
  if (canonical === null) return fail("is not a valid host name.");
  if (canonical.kind === "ip") {
    return fail("is an IP address in an unusual notation. Write IPv4 addresses as four decimal numbers.");
  }
  return wildcard ? { kind: "wildcard", suffix: canonical.name } : { kind: "host", host: canonical.name };
}

/**
 * What was read from a list or a request block, kept by the value itself. An
 * anchor lets a file use one value in many places; it is then read once, so
 * that a small file cannot ask for the work of a very large one.
 */
interface Seen {
  lists: WeakMap<object, { patterns: Pattern[]; found: Problems }>;
  requests: WeakMap<object, { settings: RequestSettings; found: Problems }>;
}

/** include and exclude are lists of strings. A key with no value is an error, not an empty list (rule 11). */
function readPatterns(value: unknown, where: string, required: boolean, problems: Problems, seen: Seen): Pattern[] {
  if (value === undefined && !required) return [];
  if (!Array.isArray(value)) {
    problems.push(
      value === undefined
        ? `${where}: missing. It must be a list of strings.`
        : value === null
          ? `${where}: has no value. It must be a list of strings.`
          : `${where}: must be a list of strings.`,
    );
    return [];
  }
  if (required && value.length === 0) {
    problems.push(`${where}: must list at least one entry.`);
    return [];
  }
  let read = seen.lists.get(value);
  if (read === undefined) {
    const patterns: Pattern[] = [];
    const found = new Problems();
    value.forEach((entry: unknown, index) => {
      const result = readPattern(entry);
      if (typeof result === "string") found.push(`[${index}]: ${result}`);
      else patterns.push(result);
    });
    read = { patterns, found };
    seen.lists.set(value, read);
  }
  problems.repeat(where, read.found);
  return read.patterns;
}

function defaultRequest(): RequestSettings {
  return {
    userAgent: null,
    // No prototype: any valid header name is then an ordinary key, "__proto__" and "constructor" included.
    headers: Object.create(null) as Record<string, string>,
    requestsPerSecond: DEFAULT_REQUESTS_PER_SECOND,
    concurrency: DEFAULT_CONCURRENCY,
  };
}

/** Reads the request block of a programme. Problems are written from the block inwards, without its place. */
function readRequestBlock(value: Record<string, unknown>, found: Problems): RequestSettings {
  const settings = defaultRequest();
  unknownKeys(value, ["user_agent", "headers", "rate_limit"], "", found);

  const userAgent = value["user_agent"];
  if (userAgent !== undefined) {
    if (typeof userAgent !== "string") found.push(".user_agent: must be a string.");
    else settings.userAgent = userAgent;
  }

  const headers = value["headers"];
  if (headers !== undefined) {
    if (!isMapping(headers)) {
      found.push(".headers: must be a mapping of header names to values.");
    } else {
      for (const [name, headerValue] of Object.entries(headers)) {
        // Header names are compared without regard to case.
        const lower = name.toLowerCase();
        if (SPOOFING_HEADERS.has(lower)) {
          found.push(`.headers: ${quoted(name)} is refused because it spoofs the origin or identity of a request.`);
        } else if (CLIENT_HEADERS.has(lower)) {
          found.push(`.headers: ${quoted(name)} is refused because the HTTP client sets it itself.`);
        } else if (!HEADER_NAME.test(name)) {
          found.push(`.headers: ${quoted(name)} is not a valid header name.`);
        } else if (typeof headerValue !== "string") {
          found.push(`.headers: the value of ${quoted(name)} must be a string. Put it in quotes.`);
        } else {
          settings.headers[name] = headerValue;
        }
      }
    }
  }

  const rateLimit = value["rate_limit"];
  if (rateLimit !== undefined) {
    if (!isMapping(rateLimit)) {
      found.push(".rate_limit: must be a mapping.");
    } else {
      unknownKeys(rateLimit, ["requests_per_second", "concurrency"], ".rate_limit", found);
      // A rate may be fractional; the number of requests in flight may not (rule 14).
      const rate = rateLimit["requests_per_second"];
      if (rate !== undefined) {
        if (typeof rate !== "number" || !Number.isFinite(rate) || rate <= 0) {
          found.push(".rate_limit.requests_per_second: must be a positive number.");
        } else {
          settings.requestsPerSecond = rate;
        }
      }
      const concurrency = rateLimit["concurrency"];
      if (concurrency !== undefined) {
        if (typeof concurrency !== "number" || !Number.isInteger(concurrency) || concurrency <= 0) {
          found.push(".rate_limit.concurrency: must be a positive whole number.");
        } else {
          settings.concurrency = concurrency;
        }
      }
    }
  }
  return settings;
}

function readRequest(value: unknown, where: string, problems: Problems, seen: Seen): RequestSettings {
  if (value === undefined) return defaultRequest();
  if (!isMapping(value)) {
    problems.push(`${where}: must be a mapping.`);
    return defaultRequest();
  }
  let read = seen.requests.get(value);
  if (read === undefined) {
    const found = new Problems();
    read = { settings: readRequestBlock(value, found), found };
    seen.requests.set(value, read);
  }
  problems.repeat(where, read.found);
  return read.settings;
}

/**
 * What is checked on the YAML document itself, before it is turned into data.
 *
 * Every key of every mapping must be a string, and no mapping may have a key
 * twice (rule 12). A number or a truth value used as a key would otherwise be
 * turned into text without a word, and two keys that are different in YAML
 * (1 and "1") would become one. The YAML reader can look for double keys by
 * itself, but it compares each key with all the keys before it, which takes
 * minutes for a mapping of a hundred thousand keys.
 *
 * Anchors are counted as well, see MAX_ALIAS_USES.
 */
function readStructure(document: Document, lines: LineCounter): { problems: Problems; anchors: number } {
  const problems = new Problems();
  let anchors = 0;
  const place = (node: unknown): string => {
    const start = isNode(node) ? node.range?.[0] : undefined;
    return start === undefined ? "" : ` at line ${lines.linePos(start).line}`;
  };
  visit(document, (_index, node) => {
    if (isAlias(node) || (isNode(node) && node.anchor !== undefined)) anchors++;
    if (!isMap(node)) return;
    const names = new Set<string>();
    for (const pair of node.items) {
      const key: unknown = pair.key;
      if (isScalar(key) && typeof key.value === "string") {
        if (names.has(key.value)) {
          problems.push(`A key appears more than once in the same mapping: ${quoted(key.value)}${place(key)}.`);
        }
        names.add(key.value);
        continue;
      }
      const written = isScalar(key) ? (key.source ?? "") : "";
      problems.push(
        written.length > 0
          ? `Keys must be strings, and ${written.slice(0, MAX_QUOTED)}${place(key)} is not one. Put it in quotes if it is meant as a name.`
          : `Keys must be strings, and the key${place(key)} is not one.`,
      );
    }
  });
  return { problems, anchors };
}

/** The first line of a message of the YAML reader. The lines after it only show the place in the file again. */
function firstLine(message: string): string {
  return (message.split("\n")[0] ?? message).replace(/:$/, "");
}

/**
 * How often a file may set and use anchors, and how often they may be
 * repeated in all, counting a repeat inside a repeat as many times as it
 * comes out. The YAML reader stops at 100 repeats by itself, which a long
 * file with one shared block can reach. Ten thousand is above any file a
 * person writes. It still stops a file that grows without end, and it keeps
 * the YAML reader, which looks up every use of an anchor from the start of
 * the file, within about a second.
 */
const MAX_ALIAS_USES = 10_000;

/** The longest file that is read, in characters. A scope file is some thousands of lines at most. */
const MAX_SCOPE_LENGTH = 4 * 1024 * 1024;

const ALIAS_HINT = ' Put entries that start with "*" in quotes.';

/**
 * What the YAML reader found, with its place. The reader can add the place
 * and a piece of the file to every message by itself, but it copies the whole
 * line each time, which takes minutes when thousands of mistakes stand on one
 * long line. Here the place is added to the messages that are shown.
 */
function atPlace(found: { message: string; pos: [number, number] }, lines: LineCounter): string {
  const { line, col } = lines.linePos(found.pos[0]);
  return `${firstLine(found.message)} at line ${line}, column ${col}`;
}

function describeYamlError(
  error: { code: string; message: string; pos: [number, number] },
  lines: LineCounter,
): string {
  if (error.code === "MULTIPLE_DOCS") {
    return "The file holds more than one YAML document. A scope file is a single document.";
  }
  if (error.message.includes("call stack")) return TOO_DEEP;
  const hint = error.code === "BAD_ALIAS" ? ALIAS_HINT : "";
  return `The file is not valid YAML: ${atPlace(error, lines)}.${hint}`;
}

/** How many %YAML lines stand in front of the document. YAML allows one. */
function yamlLines(text: string): number {
  let count = 0;
  const lines = (text.charCodeAt(0) === 0xfeff ? text.slice(1) : text).split(/\r\n|\r|\n/);
  for (const line of lines) {
    if (/^---(?:\s|$)/.test(line)) break;
    if (/^%YAML(?:\s|$)/.test(line)) count++;
  }
  return count;
}

/**
 * Parses and validates a scope file. The problems are collected and reported
 * together. The reader refuses what the shared reference refuses and repairs
 * nothing: unknown keys, duplicate keys, keys with no value and values of the
 * wrong type are errors at every level, so that a typo cannot silently change
 * what is in scope, and so that a file means the same to both tools.
 *
 * Whatever the text, the answer is a scope or a ScopeError, at a cost that
 * grows with the size of the file and not faster.
 */
export function parseScope(text: string): Scope {
  try {
    return readScope(text);
  } catch (error) {
    // Thousands of levels of nesting run the YAML reader, or this one, out of stack. That is a fault of the file.
    if (error instanceof RangeError) throw new ScopeError([TOO_DEEP]);
    throw error;
  }
}

const TOO_DEEP = "The file is nested too deeply to be read.";

function readScope(text: string): Scope {
  if (text.length > MAX_SCOPE_LENGTH) {
    throw new ScopeError([
      `The file is ${text.length} characters long. This tool reads scope files of up to ${MAX_SCOPE_LENGTH} characters.`,
    ]);
  }
  const lines = new LineCounter();
  // Double keys are looked for in readStructure, which says why the YAML reader is not asked to.
  const document = parseDocument(text, { uniqueKeys: false, strict: true, prettyErrors: false, lineCounter: lines });
  if (document.errors.length > 0) {
    const shown = document.errors.slice(0, MAX_PROBLEMS).map((error) => describeYamlError(error, lines));
    // The YAML reader says some things once for every level it had to give up on.
    throw new ScopeError([...new Set(shown)], Math.max(0, document.errors.length - MAX_PROBLEMS));
  }
  // One reading for every file: YAML 1.2. A "%YAML 1.1" line would make "yes" a truth value and "1:30" ninety.
  const asked = document.directives?.yaml;
  if (asked?.explicit === true && asked.version !== "1.2") {
    throw new ScopeError([
      `The file asks to be read as YAML ${asked.version}. This tool reads YAML 1.2; take the %YAML line out.`,
    ]);
  }
  if (yamlLines(text) > 1) {
    throw new ScopeError(["The file has more than one %YAML line. YAML allows one, and this tool reads YAML 1.2."]);
  }
  // What the YAML reader only warns about (a tag or a directive it does not know) is not guessed at either.
  if (document.warnings.length > 0) {
    throw new ScopeError(
      document.warnings
        .slice(0, MAX_PROBLEMS)
        .map((warning) => `The file has something this tool does not read: ${atPlace(warning, lines)}.`),
      Math.max(0, document.warnings.length - MAX_PROBLEMS),
    );
  }
  const structure = readStructure(document, lines);
  if (structure.problems.any) throw structure.problems.error();
  const tooManyAnchors = [
    `The file sets and uses anchors more than ${MAX_ALIAS_USES} times in all. Write the repeated values out.`,
  ];
  if (structure.anchors > MAX_ALIAS_USES) throw new ScopeError(tooManyAnchors);
  let data: unknown;
  try {
    data = document.toJS({ maxAliasCount: MAX_ALIAS_USES });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (message.startsWith("Excessive alias count")) throw new ScopeError(tooManyAnchors);
    // An unquoted "*.example.com" is read by YAML as a reference to an anchor that does not exist.
    const hint = message.startsWith("Unresolved alias") ? ALIAS_HINT : "";
    throw new ScopeError([`The file is not valid YAML: ${firstLine(message)}.${hint}`]);
  }
  const problems = new Problems();
  if (!isMapping(data))
    throw new ScopeError(["The scope file must be a mapping with the keys version and programmes."]);
  unknownKeys(data, ["version", "programmes"], "top level", problems);

  if (data["version"] === undefined) {
    problems.push("version: missing. This tool reads version 1.");
  } else if (data["version"] !== 1) {
    problems.push(`version: ${described(data["version"])} is not supported. This tool reads version 1.`);
  }

  const programmes: Programme[] = [];
  const firstUse = new Map<string, number>();
  const seen: Seen = { lists: new WeakMap(), requests: new WeakMap() };
  const list = data["programmes"];
  if (!Array.isArray(list) || list.length === 0) {
    problems.push("programmes: must list at least one programme.");
  } else {
    list.forEach((entry: unknown, index) => {
      const where = `programmes[${index}]`;
      if (!isMapping(entry)) {
        problems.push(`${where}: must be a mapping.`);
        return;
      }
      unknownKeys(entry, ["name", "include", "exclude", "request"], where, problems);
      const name = entry["name"];
      if (typeof name !== "string" || name.trim().length === 0) {
        problems.push(`${where}.name: must be a non-empty string.`);
      } else {
        // Output is labelled with the programme name, so two programmes cannot share one (rule 12).
        const first = firstUse.get(name);
        if (first === undefined) firstUse.set(name, index);
        else problems.push(`${where}.name: ${quoted(name)} is already the name of programmes[${first}].`);
      }
      const include = readPatterns(entry["include"], `${where}.include`, true, problems, seen);
      const exclude = readPatterns(entry["exclude"], `${where}.exclude`, false, problems, seen);
      const request = readRequest(entry["request"], `${where}.request`, problems, seen);
      programmes.push({ name: typeof name === "string" ? name : "", include, exclude, request });
    });
  }

  if (problems.any) throw problems.error();
  return new Scope(programmes);
}
