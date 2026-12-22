import {
  CST,
  isAlias,
  isMap,
  isNode,
  isScalar,
  isSeq,
  Lexer,
  LineCounter,
  parseDocument,
  visit,
  type Document,
} from "yaml";
import { visibleLine } from "../terminal.ts";
import { cidrContains, formatIPv4, isMappedIPv6, parseCidr, parseIp, type Cidr, type IpAddress } from "./ip.ts";

/**
 * The scope file, version 1. The format is described in docs/scope-file.md and
 * is shared with the recon tool; both must read a file the same way, so this
 * reader accepts what the rules there accept and refuses the rest.
 */

export type Pattern =
  | { kind: "host"; host: string }
  | { kind: "wildcard"; suffix: string }
  | { kind: "ip"; address: IpAddress }
  | { kind: "cidr"; cidr: Cidr };

export interface RequestSettings {
  /** Null means the default of the tool. */
  userAgent: string | null;
  headers: Record<string, string>;
  requestsPerSecond: number;
  concurrency: number;
}

export interface Programme {
  /** The name as the file has it, without white space around it. */
  name: string;
  include: Pattern[];
  exclude: Pattern[];
  request: RequestSettings;
}

export const DEFAULT_REQUESTS_PER_SECOND = 2;
export const DEFAULT_CONCURRENCY = 4;

/** The longest scope file, in bytes of UTF-8 (rule 22). */
export const MAX_SCOPE_BYTES = 1024 * 1024;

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

/** Headers that the HTTP client owns, or that change how the connection behaves. Refused as well (rule 13). */
const CLIENT_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "upgrade",
  "te",
  "trailer",
  "expect",
  "proxy-authorization",
  "proxy-connection",
]);

const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const HOST_LABEL = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;

/** How many problems are listed. The rest are counted and not shown. */
const MAX_PROBLEMS = 100;
/** How much of one value from the file is quoted in a message, and how long one message may be. */
const MAX_QUOTED = 200;
const MAX_PROBLEM_LENGTH = 1000;

/** A value from the file, in quotes, for a message. A long one is cut, after what does not show is written out. */
function quoted(text: string): string {
  const shown = visibleLine(JSON.stringify(text));
  if (shown.length <= MAX_QUOTED) return shown;
  return `${shown.slice(0, MAX_QUOTED)}..." (cut; ${text.length} characters in all)`;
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
  private readonly kept: string[] = [];
  private count = 0;

  push(problem: string): void {
    this.count++;
    if (this.kept.length < MAX_PROBLEMS) this.kept.push(problem);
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

/**
 * What an unquoted word is to YAML when it is not a string: a truth value,
 * nothing, a number or a date, in YAML 1.1 or in YAML 1.2 (rule 19). The
 * file is read with no such types at all, so that every reader of either
 * version gets the same file; a word that one of them would read as
 * something else must be in quotes.
 *
 * The patterns are those of the two specifications as their readers apply
 * them. An address such as 192.0.2.1 is a string to all of them.
 */
const YAML_READS: ReadonlyArray<readonly [reading: string, pattern: RegExp]> = [
  ["a truth value", /^(?:y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF)$/],
  ["an empty value", /^(?:~|null|Null|NULL)$/],
  // Whole numbers. YAML 1.2: digits, 0o17, 0x1f. YAML 1.1: digits with underscores, 017, 0b101, 0x1f, 1:30.
  ["a number", /^[-+]?[0-9]+$/],
  ["a number", /^0o[0-7]+$/],
  ["a number", /^[-+]?(?:0|[1-9][0-9_]*)$/],
  ["a number", /^[-+]?0[0-7_]+$/],
  ["a number", /^[-+]?0b[01_]+$/],
  ["a number", /^[-+]?0x[0-9a-fA-F_]+$/],
  ["a number", /^[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+$/],
  // Numbers with a fraction or an exponent, first as YAML 1.2 has them, then as YAML 1.1 does.
  ["a number", /^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$/],
  ["a number", /^[-+]?[0-9][0-9_]*\.[0-9_]*(?:[eE][-+][0-9]+)?$/],
  ["a number", /^\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?$/],
  ["a number", /^[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*$/],
  ["a number", /^[-+]?\.(?:inf|Inf|INF)$/],
  ["a number", /^\.(?:nan|NaN|NAN)$/],
  ["a date", /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/],
  [
    "a date",
    /^[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?$/,
  ],
];

function yamlReading(word: string): string | null {
  for (const [reading, pattern] of YAML_READS) if (pattern.test(word)) return reading;
  return null;
}

/** How a value is written, for a message about one that is not what was asked for. */
function written(node: unknown): string {
  if (hasNoValue(node)) return "no value";
  if (isSeq(node)) return "a list";
  if (isMap(node)) return "a mapping";
  if (!isScalar(node) || typeof node.source !== "string") return "a value of another kind";
  return node.type === "PLAIN" ? visibleLine(node.source.slice(0, MAX_QUOTED)) : quoted(node.source);
}

/** True where a key stands with nothing after it. */
function hasNoValue(node: unknown): boolean {
  return node === null || node === undefined || (isScalar(node) && node.type === "PLAIN" && node.source === "");
}

/**
 * Reads a value where the format expects a string: a name, an entry, a
 * header value, the user agent. The answer is the string, or what is wrong
 * with the value, to follow its place in a message.
 */
function readText(node: unknown): { text: string } | { wrong: string } {
  if (hasNoValue(node)) return { wrong: "has no value." };
  if (!isScalar(node) || typeof node.source !== "string") return { wrong: "must be a string." };
  if (node.type === "PLAIN") {
    const reading = yamlReading(node.source);
    if (reading !== null) {
      return {
        wrong: `must be a string, and ${quoted(node.source)} without quotes is ${reading} to YAML. Put it in quotes.`,
      };
    }
  }
  return { text: node.source };
}

const ONE_LINE = "It is one line of printable ASCII characters, with tabs allowed inside.";

/** Rule 16, for a header value and for the user agent. Null when the value is fine. */
function lineProblem(text: string): string | null {
  if (text.length === 0) return `is empty. ${ONE_LINE}`;
  const other = /[^\x20-\x7E\t]/u.exec(text)?.[0];
  if (other !== undefined) {
    const code = other.codePointAt(0) ?? 0;
    if (code === 0x0a || code === 0x0d) return `has a line break in it. ${ONE_LINE}`;
    if (code < 0x20 || code === 0x7f) return `has a control character in it (${quoted(other)}). ${ONE_LINE}`;
    return `has ${quoted(other)} in it, which is not an ASCII character. ${ONE_LINE}`;
  }
  if (/^[ \t]|[ \t]$/.test(text)) return `begins or ends with a space or a tab. ${ONE_LINE}`;
  return null;
}

/** What counts as white space around a programme name (rule 22). None of it is above U+FFFF. */
function isEdgeSpace(code: number): boolean {
  return (
    (code >= 0x09 && code <= 0x0d) ||
    (code >= 0x1c && code <= 0x20) ||
    code === 0x85 ||
    code === 0xa0 ||
    code === 0x1680 ||
    (code >= 0x2000 && code <= 0x200a) ||
    code === 0x2028 ||
    code === 0x2029 ||
    code === 0x202f ||
    code === 0x205f ||
    code === 0x3000
  );
}

function withoutEdgeSpace(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && isEdgeSpace(text.charCodeAt(start))) start++;
  while (end > start && isEdgeSpace(text.charCodeAt(end - 1))) end--;
  return text.slice(start, end);
}

const A_NAME = "A name has 1 to 100 printable characters.";

/** Rule 22, for a name without the white space around it. Null when the name is fine. */
function nameProblem(name: string): string | null {
  const length = [...name].length;
  if (length === 0) return `is empty. ${A_NAME}`;
  if (length > 100) return `is ${length} characters long. ${A_NAME}`;
  // Printable: any character but controls, format characters, unassigned ones, and separators other than the space.
  const other = /(?! )[\p{C}\p{Z}]/u.exec(name)?.[0];
  if (other !== undefined) return `has a character in it that does not print (${quoted(other)}). ${A_NAME}`;
  return null;
}

const RATE = /^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/;
const WHOLE = /^[1-9][0-9]*$/;

/** Rule 20: a positive number in plain digits, without quotes. Null for anything else. */
function readNumber(node: unknown, form: RegExp): number | null {
  if (!isScalar(node) || node.type !== "PLAIN" || typeof node.source !== "string" || !form.test(node.source)) {
    return null;
  }
  const value = Number(node.source);
  return value > 0 ? Math.min(value, Number.MAX_VALUE) : null;
}

const NOT_AN_ADDRESS = "Entries are bare hosts, wildcards, IP addresses or ranges.";

/**
 * Reads one include or exclude entry: a bare host, a wildcard, an IP address
 * or a CIDR range, in its plain form (rules 9, 10 and 18). Nothing is
 * trimmed or repaired; an entry that is anything else is an error, and the
 * answer is then what is wrong with it.
 */
function readPattern(entry: string): Pattern | string {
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
    if (result.ok) {
      const { version, base, prefix } = result.cidr;
      if (version === 6 && isMappedIPv6(base)) {
        return fail(
          `is a range of IPv4-mapped addresses. Write the IPv4 range, ${formatIPv4(base & 0xffffffffn)}/${prefix - 96}.`,
        );
      }
      return { kind: "cidr", cidr: result.cidr };
    }
    // A name followed by a slash has a path. An IP address followed by one is a range that is wrong (rule 10).
    if (parseIp(entry.slice(0, slash)) === null) return fail(`has a path. ${NOT_AN_ADDRESS}`);
    if (parseIp(entry.slice(slash + 1)) !== null) {
      return fail("has a netmask after the slash. Write the length of the prefix, as in 192.0.2.0/28.");
    }
    return fail(`is not a valid range: ${result.reason}.`);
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
    // An address with colons that comes out as IPv4 was written in its IPv4-mapped form (rule 18).
    if (address.version === 4 && name.includes(":")) {
      return fail(`is an IPv4-mapped IPv6 address. Write the IPv4 address, ${formatIPv4(address.value)}.`);
    }
    return { kind: "ip", address };
  }
  if (name.includes(":")) return fail(`has a port, or is not a valid IPv6 address. ${NOT_AN_ADDRESS}`);

  const canonical = canonicalHost(name);
  if (canonical === null) return fail("is not a valid host name.");
  if (canonical.kind === "ip") {
    // "0x7f.1" and "3221225985" are addresses to the URL parser and to a resolver. As a name such an entry
    // could match nothing, and an exclude written that way would exclude nothing.
    return fail("is an IP address in an unusual notation. Write IPv4 addresses as four decimal numbers.");
  }
  return wildcard ? { kind: "wildcard", suffix: canonical.name } : { kind: "host", host: canonical.name };
}

/** Where a node stands in the file, for a message. */
function placeOf(node: unknown, lines: LineCounter): string {
  const start = isNode(node) ? node.range?.[0] : undefined;
  return start === undefined ? "" : ` at line ${lines.linePos(start).line}`;
}

interface Entry {
  key: unknown;
  value: unknown;
}

/**
 * The keys of a mapping with their values, or null when the node is no
 * mapping. A key that is not a plain or quoted word, a key that appears twice
 * (rule 12) and, where the keys are fixed, a key that is not among them
 * (rule 8) are problems.
 */
function readMap(
  node: unknown,
  where: string,
  allowed: readonly string[] | null,
  problems: Problems,
  lines: LineCounter,
): Map<string, Entry> | null {
  if (!isMap(node)) return null;
  const entries = new Map<string, Entry>();
  for (const pair of node.items) {
    const key: unknown = pair.key;
    if (!isScalar(key) || typeof key.source !== "string") {
      problems.push(`${where}: the key${placeOf(key, lines)} is not a word. Keys are names, not lists or mappings.`);
      continue;
    }
    const name = key.source;
    if (entries.has(name)) {
      problems.push(`A key appears more than once in the same mapping: ${quoted(name)}${placeOf(key, lines)}.`);
      continue;
    }
    entries.set(name, { key, value: pair.value });
    if (allowed !== null && !allowed.includes(name)) {
      problems.push(`${where}: unknown key ${quoted(name)}. Allowed: ${allowed.join(", ")}.`);
    }
  }
  return entries;
}

/** include and exclude are lists of strings. A key with no value is an error, not an empty list (rule 11). */
function readPatterns(entry: Entry | undefined, where: string, required: boolean, problems: Problems): Pattern[] {
  if (entry === undefined) {
    if (required) problems.push(`${where}: missing. It must be a list of strings.`);
    return [];
  }
  if (hasNoValue(entry.value)) {
    problems.push(`${where}: has no value. It must be a list of strings.`);
    return [];
  }
  if (!isSeq(entry.value)) {
    problems.push(`${where}: must be a list of strings.`);
    return [];
  }
  if (required && entry.value.items.length === 0) {
    problems.push(`${where}: must list at least one entry.`);
    return [];
  }
  const patterns: Pattern[] = [];
  entry.value.items.forEach((item: unknown, index) => {
    const read = readText(item);
    const result = "text" in read ? readPattern(read.text) : read.wrong;
    if (typeof result === "string") problems.push(`${where}[${index}]: ${result}`);
    else patterns.push(result);
  });
  return patterns;
}

function readHeaders(entry: Entry, where: string, problems: Problems, lines: LineCounter): Record<string, string> {
  // No prototype: any valid header name is then an ordinary key, "__proto__" and "constructor" included.
  const headers = Object.create(null) as Record<string, string>;
  const named = readMap(entry.value, where, null, problems, lines);
  if (named === null) {
    problems.push(
      hasNoValue(entry.value)
        ? `${where}: has no value. Leave the key out, or give it a mapping of header names to values.`
        : `${where}: must be a mapping of header names to values.`,
    );
    return headers;
  }
  // Header names are compared without regard to case (rules 7, 13 and 17).
  const spellings = new Map<string, string>();
  for (const [name, { key, value }] of named) {
    const lower = name.toLowerCase();
    const reading = isScalar(key) && key.type === "PLAIN" ? yamlReading(name) : null;
    const earlier = spellings.get(lower);
    if (reading !== null) {
      problems.push(`${where}: ${quoted(name)} without quotes is ${reading} to YAML. Put the header name in quotes.`);
    } else if (SPOOFING_HEADERS.has(lower)) {
      problems.push(`${where}: ${quoted(name)} is refused because it spoofs the origin or identity of a request.`);
    } else if (CLIENT_HEADERS.has(lower)) {
      problems.push(
        `${where}: ${quoted(name)} is refused because the HTTP client owns it, or it changes how the connection behaves.`,
      );
    } else if (!HEADER_NAME.test(name)) {
      problems.push(`${where}: ${quoted(name)} is not a valid header name.`);
    } else if (earlier !== undefined) {
      problems.push(
        `${where}: ${quoted(name)} and ${quoted(earlier)} are the same header. Names differ in more than case.`,
      );
    } else {
      spellings.set(lower, name);
      const read = readText(value);
      const wrong = "text" in read ? lineProblem(read.text) : read.wrong;
      if (wrong !== null) problems.push(`${where}: the value of ${quoted(name)} ${wrong}`);
      else if ("text" in read) headers[name] = read.text;
    }
  }
  return headers;
}

function readRequest(entry: Entry | undefined, where: string, problems: Problems, lines: LineCounter): RequestSettings {
  const settings: RequestSettings = {
    userAgent: null,
    headers: Object.create(null) as Record<string, string>,
    requestsPerSecond: DEFAULT_REQUESTS_PER_SECOND,
    concurrency: DEFAULT_CONCURRENCY,
  };
  if (entry === undefined) return settings;
  const block = readMap(entry.value, where, ["user_agent", "headers", "rate_limit"], problems, lines);
  if (block === null) {
    // A key with nothing after it is not an empty block (rule 21).
    problems.push(
      hasNoValue(entry.value)
        ? `${where}: has no value. Leave the key out, or give it a mapping.`
        : `${where}: must be a mapping.`,
    );
    return settings;
  }

  const userAgent = block.get("user_agent");
  if (userAgent !== undefined) {
    const read = readText(userAgent.value);
    const wrong = "text" in read ? lineProblem(read.text) : read.wrong;
    if (wrong !== null) problems.push(`${where}.user_agent: ${wrong}`);
    else if ("text" in read) settings.userAgent = read.text;
  }

  const headers = block.get("headers");
  if (headers !== undefined) settings.headers = readHeaders(headers, `${where}.headers`, problems, lines);

  const rateLimit = block.get("rate_limit");
  if (rateLimit !== undefined) {
    const limits = readMap(
      rateLimit.value,
      `${where}.rate_limit`,
      ["requests_per_second", "concurrency"],
      problems,
      lines,
    );
    if (limits === null) {
      problems.push(
        hasNoValue(rateLimit.value)
          ? `${where}.rate_limit: has no value. Leave the key out, or give it a mapping.`
          : `${where}.rate_limit: must be a mapping.`,
      );
    } else {
      // A rate may have a fraction; the number of requests in flight may not (rules 14 and 20).
      const rate = limits.get("requests_per_second");
      if (rate !== undefined) {
        const value = readNumber(rate.value, RATE);
        if (value === null) {
          problems.push(
            `${where}.rate_limit.requests_per_second: must be a positive number in plain digits without quotes, such as 2 or 0.5.`,
          );
        } else {
          settings.requestsPerSecond = value;
        }
      }
      const concurrency = limits.get("concurrency");
      if (concurrency !== undefined) {
        const value = readNumber(concurrency.value, WHOLE);
        if (value === null) {
          problems.push(
            `${where}.rate_limit.concurrency: must be a positive whole number in plain digits without quotes, such as 4.`,
          );
        } else {
          settings.concurrency = value;
        }
      }
    }
  }
  return settings;
}

/**
 * Rule 21: anchors, aliases, tags and merge keys are YAML that this format
 * does not use. Each use is a problem, with its line.
 */
function yamlExtras(document: Document, lines: LineCounter): Problems {
  const problems = new Problems();
  const short = (text: string): string => visibleLine(text.length > 60 ? `${text.slice(0, 60)}...` : text);
  visit(document, (_index, node) => {
    if (isAlias(node)) {
      problems.push(
        `An alias (*${short(node.source)})${placeOf(node, lines)}. Aliases are not read. If this is an entry that starts with "*", put it in quotes.`,
      );
      return;
    }
    if (!isNode(node)) return;
    if (node.anchor !== undefined) {
      problems.push(
        `An anchor (&${short(node.anchor)})${placeOf(node, lines)}. Anchors are not read; write a value out where it is used.`,
      );
    }
    if (node.tag !== undefined) {
      problems.push(`A tag (${short(node.tag)})${placeOf(node, lines)}. Tags are not read; take it out.`);
    }
    if (isMap(node)) {
      for (const pair of node.items) {
        const key: unknown = pair.key;
        if (isScalar(key) && key.type === "PLAIN" && key.source === "<<") {
          problems.push(`A merge key (<<)${placeOf(key, lines)}. Merge keys are not read; write the keys out.`);
        }
      }
    }
  });
  return problems;
}

/**
 * The %YAML lines in front of the document, as the YAML reader itself sees
 * them. YAML allows one, and this tool reads version 1 of YAML, any 1.x.
 */
function directiveProblem(text: string): string | null {
  let seen = 0;
  for (const token of new Lexer().lex(text)) {
    const type = CST.tokenType(token);
    if (type === "byte-order-mark" || type === "space" || type === "newline" || type === "comment") continue;
    if (type !== "directive-line") break;
    const version = /^%YAML[ \t]+([0-9]+)\.[0-9]+[ \t]*(?:#.*)?$/.exec(token);
    // A %YAML line that is not of this form is a mistake that the YAML reader has reported already.
    if (version === null) continue;
    seen++;
    if (seen > 1) return "The file has more than one %YAML line. YAML allows one.";
    if (version[1] !== "1")
      return "The file asks for a version of YAML that this tool does not read. It reads 1.1 and 1.2.";
  }
  return null;
}

/** The first line of a message of the YAML reader. */
function firstLine(message: string): string {
  return (message.split("\n")[0] ?? message).replace(/:$/, "");
}

const TOO_DEEP = "The file is nested too deeply to be read.";

/**
 * What the YAML reader found, with its place. The reader can add the place
 * and a piece of the file to every message by itself, but it copies the whole
 * line each time, which takes minutes when thousands of mistakes stand on one
 * long line. Here the place is added to the messages that are shown.
 */
function describeYamlError(
  error: { code: string; message: string; pos: [number, number] },
  lines: LineCounter,
): string {
  if (error.code === "MULTIPLE_DOCS") {
    return "The file holds more than one YAML document. A scope file is a single document.";
  }
  if (error.message.includes("call stack")) return TOO_DEEP;
  const { line, col } = lines.linePos(error.pos[0]);
  const hint = error.code === "BAD_ALIAS" ? ' Put entries that start with "*" in quotes.' : "";
  return `The file is not valid YAML: ${firstLine(error.message)} at line ${line}, column ${col}.${hint}`;
}

/**
 * Parses and validates a scope file. The problems are collected and reported
 * together. The reader refuses what the shared reference refuses and repairs
 * nothing, so that a typo cannot silently change what is in scope and a file
 * means the same to both tools.
 *
 * The file is read without the types that YAML gives to unquoted words:
 * every value arrives as it is written, with the way it is written. A number
 * is then a number only in the form the reference allows, and a string is
 * a string only when no version of YAML would read it as something else.
 *
 * Whatever the text, the answer is a scope or a ScopeError.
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

/** The same for the bytes of a file: at most 1 MiB of UTF-8 (rule 22). */
export function parseScopeBytes(bytes: Uint8Array): Scope {
  if (bytes.byteLength > MAX_SCOPE_BYTES) throw new ScopeError([tooLong(bytes.byteLength)]);
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new ScopeError([NOT_UTF8]);
  }
  return parseScope(text);
}

const NOT_UTF8 = "The file is not UTF-8 text.";

export function tooLong(bytes: number): string {
  return `The file is ${bytes} bytes long. A scope file has at most ${MAX_SCOPE_BYTES} bytes (1 MiB).`;
}

function readScope(text: string): Scope {
  // A character takes one to three bytes here, or four for a pair of two, so the cheap test comes first.
  if (text.length > MAX_SCOPE_BYTES) throw new ScopeError([tooLong(Buffer.byteLength(text, "utf8"))]);
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes > MAX_SCOPE_BYTES) throw new ScopeError([tooLong(bytes)]);
  // Half of a surrogate pair on its own cannot be written as UTF-8.
  if (/\p{Cs}/u.test(text)) throw new ScopeError([NOT_UTF8]);

  const lines = new LineCounter();
  const document = parseDocument(text, {
    // No types for unquoted words, no merge keys, and nothing that the reader here does better itself:
    // double keys are found in readMap, and the place of a mistake is added in describeYamlError.
    schema: "failsafe",
    merge: false,
    uniqueKeys: false,
    strict: true,
    prettyErrors: false,
    lineCounter: lines,
  });
  if (document.errors.length > 0) {
    const shown = document.errors.slice(0, MAX_PROBLEMS).map((error) => describeYamlError(error, lines));
    // The YAML reader says some things once for every level it had to give up on.
    throw new ScopeError([...new Set(shown)], Math.max(0, document.errors.length - MAX_PROBLEMS));
  }
  const directive = directiveProblem(text);
  if (directive !== null) throw new ScopeError([directive]);
  const extras = yamlExtras(document, lines);
  if (extras.any) throw extras.error();

  const problems = new Problems();
  const top = readMap(document.contents, "top level", ["version", "programmes"], problems, lines);
  if (top === null) throw new ScopeError(["The scope file must be a mapping with the keys version and programmes."]);

  // Rule 20: the version is the plain number 1.
  const version = top.get("version");
  if (version === undefined) {
    problems.push("version: missing. This tool reads version 1.");
  } else if (!(isScalar(version.value) && version.value.type === "PLAIN" && version.value.source === "1")) {
    problems.push(
      `version: ${written(version.value)} is not supported. This tool reads version 1, written as the plain number 1.`,
    );
  }

  const programmes: Programme[] = [];
  const firstUse = new Map<string, number>();
  const list = top.get("programmes");
  if (list === undefined || !isSeq(list.value) || list.value.items.length === 0) {
    problems.push("programmes: must list at least one programme.");
  } else {
    list.value.items.forEach((item: unknown, index) => {
      const where = `programmes[${index}]`;
      const entry = readMap(item, where, ["name", "include", "exclude", "request"], problems, lines);
      if (entry === null) {
        problems.push(`${where}: must be a mapping.`);
        return;
      }
      // Rule 22: the name without the white space around it, which is also how two names are compared.
      let name = "";
      const named = entry.get("name");
      if (named === undefined) {
        problems.push(`${where}.name: missing. ${A_NAME}`);
      } else {
        const read = readText(named.value);
        if ("wrong" in read) {
          problems.push(`${where}.name: ${read.wrong}`);
        } else {
          const trimmed = withoutEdgeSpace(read.text);
          const wrong = nameProblem(trimmed);
          const first = firstUse.get(trimmed);
          if (wrong !== null) {
            problems.push(`${where}.name: ${wrong}`);
          } else if (first !== undefined) {
            problems.push(`${where}.name: ${quoted(trimmed)} is already the name of programmes[${first}].`);
          } else {
            firstUse.set(trimmed, index);
            name = trimmed;
          }
        }
      }
      const include = readPatterns(entry.get("include"), `${where}.include`, true, problems);
      const exclude = readPatterns(entry.get("exclude"), `${where}.exclude`, false, problems);
      const request = readRequest(entry.get("request"), `${where}.request`, problems, lines);
      programmes.push({ name, include, exclude, request });
    });
  }

  if (problems.any) throw problems.error();
  return new Scope(programmes);
}
