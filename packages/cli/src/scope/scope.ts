import { isNode, isScalar, LineCounter, parseDocument, visit, type Document } from "yaml";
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

/**
 * Text for a message, with every character that would not show, or that a
 * terminal would act on, written as an escape. Problems quote what the file
 * says, and the file may say anything.
 */
function visible(text: string): string {
  return text.replace(
    /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu,
    (character) => `\\u{${(character.codePointAt(0) ?? 0).toString(16)}}`,
  );
}

/** A value from the file, in quotes, for a message. */
function quoted(text: string): string {
  return visible(JSON.stringify(text));
}

/** What a value is, for a message, when it is not what was asked for. */
function described(value: unknown): string {
  if (typeof value === "string") return quoted(value);
  if (typeof value === "number" || typeof value === "boolean" || value === null) return String(value);
  return Array.isArray(value) ? "a list" : "a mapping";
}

export class ScopeError extends Error {
  readonly problems: string[];

  constructor(problems: string[]) {
    const shown = problems.map(visible);
    super(shown.length === 1 ? (shown[0] ?? "") : shown.map((problem) => `- ${problem}`).join("\n"));
    this.name = "ScopeError";
    this.problems = shown;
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
  problems: string[],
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
 * anything else is an error.
 */
function readPattern(entry: unknown, where: string, problems: string[]): Pattern | null {
  if (typeof entry !== "string") {
    problems.push(`${where}: each entry must be a string.`);
    return null;
  }
  const fail = (reason: string): null => {
    problems.push(`${where}: ${quoted(entry)} ${reason}`);
    return null;
  };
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

/** include and exclude are lists of strings. A key with no value is an error, not an empty list (rule 11). */
function readPatterns(value: unknown, where: string, required: boolean, problems: string[]): Pattern[] {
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
  const out: Pattern[] = [];
  value.forEach((entry: unknown, index) => {
    const pattern = readPattern(entry, `${where}[${index}]`, problems);
    if (pattern !== null) out.push(pattern);
  });
  return out;
}

function readRequest(value: unknown, where: string, problems: string[]): RequestSettings {
  const settings: RequestSettings = {
    userAgent: null,
    // No prototype: any valid header name is then an ordinary key, "__proto__" and "constructor" included.
    headers: Object.create(null) as Record<string, string>,
    requestsPerSecond: DEFAULT_REQUESTS_PER_SECOND,
    concurrency: DEFAULT_CONCURRENCY,
  };
  if (value === undefined) return settings;
  if (!isMapping(value)) {
    problems.push(`${where}: must be a mapping.`);
    return settings;
  }
  unknownKeys(value, ["user_agent", "headers", "rate_limit"], where, problems);

  const userAgent = value["user_agent"];
  if (userAgent !== undefined) {
    if (typeof userAgent !== "string") problems.push(`${where}.user_agent: must be a string.`);
    else settings.userAgent = userAgent;
  }

  const headers = value["headers"];
  if (headers !== undefined) {
    if (!isMapping(headers)) {
      problems.push(`${where}.headers: must be a mapping of header names to values.`);
    } else {
      for (const [name, headerValue] of Object.entries(headers)) {
        // Header names are compared without regard to case.
        const lower = name.toLowerCase();
        if (SPOOFING_HEADERS.has(lower)) {
          problems.push(
            `${where}.headers: ${quoted(name)} is refused because it spoofs the origin or identity of a request.`,
          );
        } else if (CLIENT_HEADERS.has(lower)) {
          problems.push(`${where}.headers: ${quoted(name)} is refused because the HTTP client sets it itself.`);
        } else if (!HEADER_NAME.test(name)) {
          problems.push(`${where}.headers: ${quoted(name)} is not a valid header name.`);
        } else if (typeof headerValue !== "string") {
          problems.push(`${where}.headers: the value of ${quoted(name)} must be a string. Put it in quotes.`);
        } else {
          settings.headers[name] = headerValue;
        }
      }
    }
  }

  const rateLimit = value["rate_limit"];
  if (rateLimit !== undefined) {
    if (!isMapping(rateLimit)) {
      problems.push(`${where}.rate_limit: must be a mapping.`);
    } else {
      unknownKeys(rateLimit, ["requests_per_second", "concurrency"], `${where}.rate_limit`, problems);
      // A rate may be fractional; the number of requests in flight may not (rule 14).
      const rate = rateLimit["requests_per_second"];
      if (rate !== undefined) {
        if (typeof rate !== "number" || !Number.isFinite(rate) || rate <= 0) {
          problems.push(`${where}.rate_limit.requests_per_second: must be a positive number.`);
        } else {
          settings.requestsPerSecond = rate;
        }
      }
      const concurrency = rateLimit["concurrency"];
      if (concurrency !== undefined) {
        if (typeof concurrency !== "number" || !Number.isInteger(concurrency) || concurrency <= 0) {
          problems.push(`${where}.rate_limit.concurrency: must be a positive whole number.`);
        } else {
          settings.concurrency = concurrency;
        }
      }
    }
  }
  return settings;
}

/**
 * Every key of every mapping must be a string. A number or a truth value used
 * as a key would otherwise be turned into text without a word, and two keys
 * that are different in YAML (1 and "1") would become one.
 */
function keyProblems(document: Document, lines: LineCounter): string[] {
  const problems: string[] = [];
  visit(document, {
    Pair(_index, pair) {
      const key: unknown = pair.key;
      if (isScalar(key) && typeof key.value === "string") return;
      const start = isNode(key) ? key.range?.[0] : undefined;
      const place = start === undefined ? "" : ` at line ${lines.linePos(start).line}`;
      const written = isScalar(key) ? (key.source ?? "") : "";
      problems.push(
        written.length > 0
          ? `Keys must be strings, and ${written}${place} is not one. Put it in quotes if it is meant as a name.`
          : `Keys must be strings, and the key${place} is not one.`,
      );
    },
  });
  return problems;
}

/** The first line of a message of the YAML reader. The lines after it only show the place in the file again. */
function firstLine(message: string): string {
  return (message.split("\n")[0] ?? message).replace(/:$/, "");
}

/**
 * How often anchors may be repeated in all, counting a repeat inside a repeat
 * as many times as it comes out. The YAML reader stops at 100 by itself, which
 * a long file with one shared block can reach; this is far above any file a
 * person writes and still stops one that grows without end.
 */
const MAX_ALIAS_USES = 100_000;

const ALIAS_HINT = ' Put entries that start with "*" in quotes.';

function describeYamlError(code: string, message: string): string {
  if (code === "DUPLICATE_KEY") return `A key appears more than once in the same mapping: ${firstLine(message)}.`;
  if (code === "MULTIPLE_DOCS") return "The file holds more than one YAML document. A scope file is a single document.";
  const hint = code === "BAD_ALIAS" ? ALIAS_HINT : "";
  return `The file is not valid YAML: ${firstLine(message)}.${hint}`;
}

/**
 * Parses and validates a scope file. Every problem is collected and reported
 * together. The reader refuses what the shared reference refuses and repairs
 * nothing: unknown keys, duplicate keys, keys with no value and values of the
 * wrong type are errors at every level, so that a typo cannot silently change
 * what is in scope, and so that a file means the same to both tools.
 */
export function parseScope(text: string): Scope {
  const lines = new LineCounter();
  const document = parseDocument(text, { uniqueKeys: true, strict: true, prettyErrors: true, lineCounter: lines });
  if (document.errors.length > 0) {
    throw new ScopeError(document.errors.map((error) => describeYamlError(error.code, error.message)));
  }
  // One reading for every file: YAML 1.2. A "%YAML 1.1" line would make "yes" a truth value and "1:30" ninety.
  const asked = document.directives?.yaml;
  if (asked?.explicit === true && asked.version !== "1.2") {
    throw new ScopeError([
      `The file asks to be read as YAML ${asked.version}. This tool reads YAML 1.2; take the %YAML line out.`,
    ]);
  }
  // What the YAML reader only warns about (a tag or a directive it does not know) is not guessed at either.
  if (document.warnings.length > 0) {
    throw new ScopeError(
      document.warnings.map(
        (warning) => `The file has something this tool does not read: ${firstLine(warning.message)}.`,
      ),
    );
  }
  const keys = keyProblems(document, lines);
  if (keys.length > 0) throw new ScopeError(keys);
  let data: unknown;
  try {
    data = document.toJS({ maxAliasCount: MAX_ALIAS_USES });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (message.startsWith("Excessive alias count")) {
      throw new ScopeError([
        `The file repeats its anchors more than ${MAX_ALIAS_USES} times in all. Write the repeated values out.`,
      ]);
    }
    // An unquoted "*.example.com" is read by YAML as a reference to an anchor that does not exist.
    const hint = message.startsWith("Unresolved alias") ? ALIAS_HINT : "";
    throw new ScopeError([`The file is not valid YAML: ${firstLine(message)}.${hint}`]);
  }
  const problems: string[] = [];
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
      const include = readPatterns(entry["include"], `${where}.include`, true, problems);
      const exclude = readPatterns(entry["exclude"], `${where}.exclude`, false, problems);
      const request = readRequest(entry["request"], `${where}.request`, problems);
      programmes.push({ name: typeof name === "string" ? name : "", include, exclude, request });
    });
  }

  if (problems.length > 0) throw new ScopeError(problems);
  return new Scope(programmes);
}
