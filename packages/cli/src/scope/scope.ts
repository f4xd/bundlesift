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
import {
  cidrContains,
  formatIPv4,
  isMappedIPv6,
  parseCidr,
  parseIp,
  parseIPv4,
  parseIPv6,
  type Cidr,
  type IpAddress,
} from "./ip.ts";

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

/**
 * Rule 7: a header is refused when the file is loaded if proxies use its name
 * to say where a request came from or where it should go, since sending it
 * would spoof origin or identity. These are the single names. Whole families
 * of names are refused with them, see isSpoofingHeader.
 */
const SPOOFING_HEADERS = new Set([
  "via",
  "x-host",
  "x-original-host",
  "x-http-host-override",
  "x-original-url",
  "x-rewrite-url",
  "x-http-method-override",
  "x-http-method",
  "x-method-override",
]);

/**
 * True for a header name, in small letters, that rule 7 refuses: one of the
 * single names, any name with "forwarded" in it ("Forwarded" itself too), and
 * any name that ends in "-ip", "-addr" or "clientip".
 */
function isSpoofingHeader(lower: string): boolean {
  return SPOOFING_HEADERS.has(lower) || lower.includes("forwarded") || /(?:-ip|-addr|clientip)$/.test(lower);
}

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

const A_HOST_NAME =
  "A host name is at most 253 characters long, in labels of 1 to 63 letters, digits, hyphens and underscores that do not begin or end with a hyphen.";

/**
 * A host name as rule 23 has it: ASCII, at most 253 characters without its
 * trailing dot, in labels of 1 to 63 letters, digits, hyphens and
 * underscores that neither begin nor end with a hyphen, the last one not a
 * number: not all digits, and not "0x" with hexadecimal digits or with
 * nothing after it. URL parsers and some resolvers read a name that ends in
 * such a label as an IP address. The answer is the name in small letters
 * without the trailing dot, or what is wrong with it. A label that starts
 * with "xn--" is a label like any other: it is not decoded and not checked.
 */
function readHostName(text: string): { name: string } | { wrong: string } {
  // Before small letters are made: a few letters outside ASCII turn into ASCII ones when that is done.
  if (/[^!-~]/.test(text)) return { wrong: `is not a host name. ${A_HOST_NAME}` };
  const name = (text.endsWith(".") ? text.slice(0, -1) : text).toLowerCase();
  const labels = name.split(".");
  if (name.length === 0 || name.length > 253 || !labels.every((label) => HOST_LABEL.test(label))) {
    return { wrong: `is not a host name. ${A_HOST_NAME}` };
  }
  const last = labels.at(-1) ?? "";
  if (/^[0-9]+$/.test(last)) {
    return {
      wrong:
        "ends in a label of digits, as an IP address does, and is not one. An IPv4 address is four decimal numbers without leading zeros.",
    };
  }
  if (/^0x[0-9a-f]*$/.test(last)) {
    return {
      wrong:
        'ends in a label that is a hexadecimal number ("0x" and hexadecimal digits, or none), which some software reads as part of an IP address. An IPv4 address is four decimal numbers without leading zeros.',
    };
  }
  return { name };
}

/**
 * What may follow a host (rule 1): nothing, or a port, which is a colon and
 * one to five digits that make a number up to 65535. A colon with nothing
 * after it is no port, and neither are six digits.
 */
function isPort(text: string): boolean {
  return text === "" || (/^:[0-9]{1,5}$/.test(text) && Number(text.slice(1)) <= 65535);
}

/** An IPv6 address, which stands for an IPv4 address when it is an IPv4-mapped one (rule 15). */
function readIPv6(text: string): CanonicalHost | null {
  if (text.includes("[") || text.includes("]")) return null;
  const value = parseIPv6(text);
  if (value === null) return null;
  return {
    kind: "ip",
    address: isMappedIPv6(value) ? { version: 4, value: value & 0xffffffffn } : { version: 6, value },
  };
}

/**
 * A host name, or an IPv4 address in four decimal parts without leading
 * zeros. Any other notation of an address is neither. A host is compared
 * without a trailing dot (rule 1), a name and an address alike.
 */
function readHostOrIPv4(text: string): CanonicalHost | null {
  const address = parseIPv4(text.endsWith(".") ? text.slice(0, -1) : text);
  if (address !== null) return { kind: "ip", address: { version: 4, value: address } };
  const read = readHostName(text);
  return "name" in read ? { kind: "name", name: read.name } : null;
}

/**
 * Reads a host as it is written (rule 24): "host", "host:port", "[v6]",
 * "[v6]:port" or a bare IPv6 address. The port is taken off first, then one
 * trailing dot, and small letters are made of capitals (rule 1); nothing
 * else is changed. White space is not trimmed and a non-ASCII name is not
 * converted: for such a host the answer is null, and it is in no scope. So
 * it is for a host with something after its colon that is no port, or with
 * nothing after it. An IPv4 address in any notation but four plain decimal
 * parts is not an address here, and no name either, since it ends in a
 * number (rule 23).
 */
export function canonicalHost(text: string): CanonicalHost | null {
  if (text.startsWith("[")) {
    const end = text.indexOf("]");
    return end > 0 && isPort(text.slice(end + 1)) ? readIPv6(text.slice(1, end)) : null;
  }
  const colons = text.split(":").length - 1;
  if (colons >= 2) return readIPv6(text);
  if (colons === 0) return readHostOrIPv4(text);
  const colon = text.indexOf(":");
  return isPort(text.slice(colon)) ? readHostOrIPv4(text.slice(0, colon)) : null;
}

/** The same for a host name that came out of the URL parser, which writes it without a port. */
export function canonicalHostname(hostname: string): CanonicalHost | null {
  if (hostname.startsWith("[")) return hostname.endsWith("]") ? readIPv6(hostname.slice(1, -1)) : null;
  return readHostOrIPv4(hostname);
}

/**
 * The host of an http or https address, read off the address as it is
 * written. Null when the address is not plainly "http://" or "https://", a
 * host with or without a port, and then a path, a query, a fragment or
 * nothing: an address with a user name, with a backslash where a slash
 * belongs, or with anything else that a URL parser would put right, has no
 * host as written.
 */
export function hostOfAddress(address: string): CanonicalHost | null {
  const authority = /^https?:\/\/([^/?#\\@]*)(?:[/?#]|$)/i.exec(address)?.[1];
  return authority === undefined ? null : canonicalHost(authority);
}

export function sameHost(one: CanonicalHost, other: CanonicalHost): boolean {
  if (one.kind === "name") return other.kind === "name" && one.name === other.name;
  return (
    other.kind === "ip" && one.address.version === other.address.version && one.address.value === other.address.value
  );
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

  /** The programme that owns a host, or null when the host is out of scope. The host is read as it is written. */
  match(host: string): Programme | null {
    const read = canonicalHost(host);
    return read === null ? null : this.matchHost(read);
  }

  /** The programme that owns the host of an http or https address, read off the address as it is written. */
  matchAddress(address: string): Programme | null {
    const read = hostOfAddress(address);
    return read === null ? null : this.matchHost(read);
  }

  matchHost(host: CanonicalHost): Programme | null {
    for (const programme of this.programmes) {
      if (!programme.include.some((pattern) => patternMatches(pattern, host))) continue;
      // Exclude always wins over include, within the programme.
      if (programme.exclude.some((pattern) => patternMatches(pattern, host))) continue;
      return programme;
    }
    return null;
  }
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

/** A word that may stand without quotes: a letter, then letters, digits, dots, hyphens and underscores. */
const PLAIN_WORD = /^[A-Za-z][A-Za-z0-9._-]*$/;
/** Words of that form which YAML may read as something else, in any capitalisation. */
const RESERVED_WORDS = new Set(["y", "n", "yes", "no", "on", "off", "true", "false", "null"]);

/**
 * Rule 19: a string is written on one line, in single or double quotes or as
 * a plain word. Null when the scalar is written in one of these ways, or
 * else what is wrong, to follow the place of the value in a message.
 */
function writingProblem(node: { type?: string; source?: string; range?: unknown }, lines: LineCounter): string | null {
  if (node.type === "BLOCK_LITERAL" || node.type === "BLOCK_FOLDED") {
    return 'is written as a block, after "|" or ">". Write it on one line, in quotes.';
  }
  const source = node.source ?? "";
  if (node.type === "PLAIN") {
    if (RESERVED_WORDS.has(source.toLowerCase())) {
      return `must be in quotes: ${quoted(source)} is a word that YAML may read as something other than a string.`;
    }
    if (!PLAIN_WORD.test(source)) {
      return `must be in quotes: ${quoted(source)} is not a plain word. Without quotes a string starts with a letter and goes on with letters, digits, dots, hyphens and underscores.`;
    }
    return null;
  }
  const range = Array.isArray(node.range) ? (node.range as number[]) : null;
  const [start, end] = [range?.[0], range?.[1]];
  if (
    start !== undefined &&
    end !== undefined &&
    lines.linePos(start).line !== lines.linePos(Math.max(start, end - 1)).line
  ) {
    return "runs over more than one line. Write it on one line.";
  }
  return null;
}

/**
 * Reads a value where the format expects a string: a name, an entry, a
 * header value, the user agent. The answer is the string, or what is wrong
 * with the value, to follow its place in a message.
 */
function readText(node: unknown, lines: LineCounter): { text: string } | { wrong: string } {
  if (hasNoValue(node)) return { wrong: "has no value." };
  if (!isScalar(node) || typeof node.source !== "string") return { wrong: "must be a string." };
  const wrong = writingProblem(node, lines);
  return wrong === null ? { text: node.source } : { wrong };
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

/**
 * What counts as white space around a programme name: the list of rule 22,
 * and nothing else. The separators U+001C to U+001F and the byte order mark
 * are not on it, though some software takes them for white space. At the
 * edge of a name they stay, and the name is then refused because they do not
 * print. None of the list is above U+FFFF.
 */
function isEdgeSpace(code: number): boolean {
  return (
    (code >= 0x09 && code <= 0x0d) ||
    code === 0x20 ||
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

/** Rule 20: up to four digits, and for a rate up to three more after a point. No sign, no leading zero. */
const RATE = /^(?:0|[1-9][0-9]{0,3})(?:\.[0-9]{1,3})?$/;
const WHOLE = /^[1-9][0-9]{0,3}$/;
const MOST = 1000;

/** A number above zero and up to a thousand, in plain digits without quotes. Null for anything else. */
function readNumber(node: unknown, form: RegExp): number | null {
  if (!isScalar(node) || node.type !== "PLAIN" || typeof node.source !== "string" || !form.test(node.source)) {
    return null;
  }
  const value = Number(node.source);
  return value > 0 && value <= MOST ? value : null;
}

const NOT_AN_ADDRESS = "Entries are bare hosts, wildcards, IP addresses or ranges.";

/**
 * Reads one include or exclude entry: a bare host, a wildcard, an IP address
 * or a CIDR range, in ASCII and in its plain form (rules 9, 10, 18 and 23).
 * Nothing is trimmed, converted or repaired; an entry that is anything else
 * is an error, and the answer is then what is wrong with it.
 */
function readPattern(entry: string): Pattern | string {
  const fail = (reason: string): string => `${quoted(entry)} ${reason}`;
  if (entry.length === 0) return fail("is empty.");
  if (/\s/.test(entry)) return fail(`contains white space. ${NOT_AN_ADDRESS}`);
  if (/\p{Cc}/u.test(entry)) return fail(`has a control character in it. ${NOT_AN_ADDRESS}`);
  if (/[^!-~]/.test(entry)) return fail('is not ASCII. For a name with other letters, write its "xn--" form.');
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

  const host = readHostName(name);
  if ("wrong" in host) return fail(host.wrong);
  return wildcard ? { kind: "wildcard", suffix: host.name } : { kind: "host", host: host.name };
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
function readPatterns(
  entry: Entry | undefined,
  where: string,
  required: boolean,
  problems: Problems,
  lines: LineCounter,
): Pattern[] {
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
    const read = readText(item, lines);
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
    const writing = isScalar(key) ? writingProblem(key, lines) : null;
    const earlier = spellings.get(lower);
    if (writing !== null) {
      problems.push(`${where}: the header name ${quoted(name)} ${writing}`);
    } else if (isSpoofingHeader(lower)) {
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
      const read = readText(value, lines);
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
    const read = readText(userAgent.value, lines);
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
            `${where}.rate_limit.requests_per_second: must be a number above 0 and up to 1000, in plain digits without quotes, with at most three digits after the point, such as 2 or 0.5.`,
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
            `${where}.rate_limit.concurrency: must be a whole number from 1 to 1000, in plain digits without quotes, such as 4.`,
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

/**
 * Rule 26: a tab may stand inside a quoted string or inside a comment, and
 * nowhere else, because readers of YAML differ on where else a tab is white
 * space. The answer is the line of the first tab that stands elsewhere, or
 * null. The text is taken in the pieces that the YAML reader itself cuts it
 * into, so a quoted string and a comment are here what they are to it.
 */
function strayTabLine(text: string): number | null {
  let line = 1;
  // Between the pieces the reader puts marks of its own, which are control characters that no scope file
  // holds (rule 25). The one in front of a word without quotes, or of the text of a block, says that what
  // follows is neither a comment nor a quoted string, whatever character it begins with.
  let unquoted = false;
  for (const piece of new Lexer().lex(text)) {
    if (piece === CST.DOCUMENT || piece === CST.FLOW_END || piece === CST.SCALAR) {
      unquoted = piece === CST.SCALAR;
      continue;
    }
    const tab = piece.indexOf("\t");
    if (tab >= 0) {
      const type = unquoted ? "scalar" : CST.tokenType(piece);
      if (type !== "comment" && type !== "double-quoted-scalar" && type !== "single-quoted-scalar") {
        return line + piece.slice(0, tab).split("\n").length - 1;
      }
    }
    unquoted = false;
    line += piece.split("\n").length - 1;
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
  // Rule 25: no control character but the tab and the two that end a line, and no line or paragraph
  // separator, anywhere in the file. Readers of YAML differ on whether such a character ends a line.
  const stray = /(?![\t\n\r])[\p{Cc}\p{Zl}\p{Zp}]/u.exec(text);
  if (stray !== null) {
    const code = (stray[0].codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0");
    const line = text.slice(0, stray.index).split(/\r\n|\r|\n/).length;
    throw new ScopeError([
      `The file has the character U+${code} in it, at line ${line}. Besides tabs and line ends, a scope file holds no control character and no line or paragraph separator, in comments either.`,
    ]);
  }

  // A carriage return ends a line in YAML, with or without a line feed after it. The YAML reader used here
  // knows it only with one: to it, a note that ends in a lone carriage return runs on over the next line, and
  // a key on that line is not read. So the file is handed over with a line feed in the place of each.
  const source = text.replace(/\r(?!\n)/g, "\n");
  const lines = new LineCounter();
  const document = parseDocument(source, {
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
  const tabLine = strayTabLine(source);
  if (tabLine !== null) {
    throw new ScopeError([
      `The file has a tab at line ${tabLine} that is not inside a quoted string or a comment. A tab may stand there and nowhere else.`,
    ]);
  }
  const directive = directiveProblem(source);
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
        const read = readText(named.value, lines);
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
      const include = readPatterns(entry.get("include"), `${where}.include`, true, problems, lines);
      const exclude = readPatterns(entry.get("exclude"), `${where}.exclude`, false, problems, lines);
      const request = readRequest(entry.get("request"), `${where}.request`, problems, lines);
      programmes.push({ name, include, exclude, request });
    });
  }

  if (problems.any) throw problems.error();
  return new Scope(programmes);
}
