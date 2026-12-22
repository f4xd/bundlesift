import { parseDocument } from "yaml";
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
  /** Null means the default of the tool. */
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

/** Headers that spoof where a request comes from or who sends it. Refused when the file is loaded. */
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

const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const HOST_LABEL = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;

export class ScopeError extends Error {
  readonly problems: string[];

  constructor(problems: string[]) {
    super(problems.length === 1 ? (problems[0] ?? "") : problems.map((problem) => `- ${problem}`).join("\n"));
    this.name = "ScopeError";
    this.problems = problems;
  }
}

export type CanonicalHost = { kind: "name"; name: string } | { kind: "ip"; address: IpAddress };

/**
 * Puts a host in the form used for matching: lower-case ASCII (IDNA), no
 * port, no trailing dot. Accepts "host" and "host:port". The URL parser of
 * the platform does the work, so the host that is checked is read exactly as
 * the host that would be requested.
 */
export function canonicalHost(raw: string): CanonicalHost | null {
  const text = raw.trim();
  if (text.length === 0 || /[\s/?#@\\%]/.test(text)) return null;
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

function isMapping(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function unknownKeys(
  value: Record<string, unknown>,
  allowed: readonly string[],
  where: string,
  problems: string[],
): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) {
      problems.push(`${where}: unknown key "${key}". Allowed: ${allowed.join(", ")}.`);
    }
  }
}

function readPattern(entry: unknown, where: string, problems: string[]): Pattern | null {
  if (typeof entry !== "string" || entry.trim().length === 0) {
    problems.push(`${where}: each pattern must be a non-empty string.`);
    return null;
  }
  const text = entry.trim();
  const fail = (reason: string): null => {
    problems.push(`${where}: "${text}" ${reason}`);
    return null;
  };
  if (text.includes("://"))
    return fail("is an address. Patterns are host names, IP addresses or ranges, without a scheme or path.");
  if (/\s/.test(text)) return fail("contains white space.");

  if (text.includes("/")) {
    const result = parseCidr(text);
    if (!result.ok) return fail(`is not a valid range: ${result.reason}.`);
    return { kind: "cidr", cidr: result.cidr };
  }

  let name = text;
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
  if (name.includes(":")) return fail("carries a port or is not a valid IPv6 address. Patterns have no port.");

  const canonical = canonicalHost(name);
  if (canonical === null) return fail("is not a valid host name.");
  if (canonical.kind === "ip") {
    return fail("is an IP address in an unusual notation. Write IPv4 addresses as four decimal numbers.");
  }
  return wildcard ? { kind: "wildcard", suffix: canonical.name } : { kind: "host", host: canonical.name };
}

function readPatterns(value: unknown, where: string, required: boolean, problems: string[]): Pattern[] {
  if (value === undefined && !required) return [];
  if (!Array.isArray(value)) {
    problems.push(`${where}: must be a list of patterns.`);
    return [];
  }
  if (required && value.length === 0) {
    problems.push(`${where}: must list at least one pattern.`);
    return [];
  }
  const out: Pattern[] = [];
  value.forEach((entry: unknown, index) => {
    const pattern = readPattern(entry, `${where}[${index}]`, problems);
    if (pattern !== null) out.push(pattern);
  });
  return out;
}

function readPositive(value: unknown, where: string, fallback: number, problems: string[]): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    problems.push(`${where}: must be a positive number.`);
    return fallback;
  }
  return value;
}

function readRequest(value: unknown, where: string, problems: string[]): RequestSettings {
  const settings: RequestSettings = {
    userAgent: null,
    headers: {},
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
    if (typeof userAgent !== "string" || userAgent.trim().length === 0 || /[\r\n\0]/.test(userAgent)) {
      problems.push(`${where}.user_agent: must be a non-empty single-line string.`);
    } else {
      settings.userAgent = userAgent;
    }
  }

  const headers = value["headers"];
  if (headers !== undefined) {
    if (!isMapping(headers)) {
      problems.push(`${where}.headers: must be a mapping of header names to values.`);
    } else {
      for (const [name, headerValue] of Object.entries(headers)) {
        const lower = name.toLowerCase();
        if (SPOOFING_HEADERS.has(lower)) {
          problems.push(
            `${where}.headers: "${name}" is refused because it spoofs the origin or identity of a request.`,
          );
        } else if (lower === "host") {
          problems.push(
            `${where}.headers: "${name}" is refused because it would send a request to a host the scope check never saw.`,
          );
        } else if (!HEADER_NAME.test(name)) {
          problems.push(`${where}.headers: "${name}" is not a valid header name.`);
        } else if (
          (typeof headerValue !== "string" && typeof headerValue !== "number") ||
          /[\r\n\0]/.test(String(headerValue))
        ) {
          problems.push(`${where}.headers: the value of "${name}" must be a single-line string.`);
        } else {
          settings.headers[name] = String(headerValue);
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
      settings.requestsPerSecond = readPositive(
        rateLimit["requests_per_second"],
        `${where}.rate_limit.requests_per_second`,
        DEFAULT_REQUESTS_PER_SECOND,
        problems,
      );
      const concurrency = readPositive(
        rateLimit["concurrency"],
        `${where}.rate_limit.concurrency`,
        DEFAULT_CONCURRENCY,
        problems,
      );
      // A fraction cannot be in flight; round down, never below one.
      settings.concurrency = Math.max(1, Math.floor(concurrency));
    }
  }
  return settings;
}

/**
 * Parses and validates a scope file. Every problem is collected and reported
 * together. Unknown keys are errors at every level, so that a typo cannot
 * silently change what is in scope.
 */
export function parseScope(text: string): Scope {
  const document = parseDocument(text, { uniqueKeys: true, strict: true, prettyErrors: true });
  if (document.errors.length > 0) {
    throw new ScopeError(
      document.errors.map((error) => {
        const hint = error.code === "BAD_ALIAS" ? ' Put patterns that start with "*" in quotes.' : "";
        return `The file is not valid YAML: ${error.message.split("\n")[0] ?? error.message}${hint}`;
      }),
    );
  }
  let data: unknown;
  try {
    data = document.toJS();
  } catch (error) {
    // An unquoted "*.example.com" is read by YAML as a reference to an anchor that does not exist.
    const message = error instanceof Error ? error.message : String(error);
    const hint = /alias/i.test(message) ? ' Put patterns that start with "*" in quotes.' : "";
    throw new ScopeError([`The file is not valid YAML: ${message}${hint}`]);
  }
  const problems: string[] = [];
  if (!isMapping(data))
    throw new ScopeError(["The scope file must be a mapping with the keys version and programmes."]);
  unknownKeys(data, ["version", "programmes"], "top level", problems);

  if (data["version"] === undefined) {
    problems.push("version: missing. This tool reads version 1.");
  } else if (data["version"] !== 1) {
    problems.push(`version: ${JSON.stringify(data["version"])} is not supported. This tool reads version 1.`);
  }

  const programmes: Programme[] = [];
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
      if (typeof name !== "string" || name.trim().length === 0)
        problems.push(`${where}.name: must be a non-empty string.`);
      const include = readPatterns(entry["include"], `${where}.include`, true, problems);
      const exclude = readPatterns(entry["exclude"], `${where}.exclude`, false, problems);
      const request = readRequest(entry["request"], `${where}.request`, problems);
      programmes.push({ name: typeof name === "string" ? name : "", include, exclude, request });
    });
  }

  if (problems.length > 0) throw new ScopeError(problems);
  return new Scope(programmes);
}
