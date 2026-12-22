import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { parseCidr, parseIp } from "../src/scope/ip.ts";
import {
  canonicalHost,
  canonicalHostname,
  hostOfAddress,
  MAX_SCOPE_BYTES,
  parseScope,
  parseScopeBytes,
  ScopeError,
} from "../src/scope/scope.ts";

interface ConformanceCases {
  scope: string;
  match: Array<{ host: string; in_scope: boolean; programme?: string }>;
  invalid_files: Array<{ why: string; scope: string }>;
  valid_files: Array<{ why: string; scope: string }>;
  redirects: Array<{ from: string; to: string; follow: boolean }>;
}

// The shared conformance cases. This file is a byte-for-byte copy of the one the recon tool keeps.
const cases = JSON.parse(
  readFileSync(new URL("./fixtures/scope-cases.json", import.meta.url), "utf8"),
) as ConformanceCases;

/** The problems a scope file is refused for. Empty when it loads. */
function problems(text: string): string[] {
  try {
    parseScope(text);
  } catch (error) {
    if (error instanceof ScopeError) return error.problems;
    throw error;
  }
  return [];
}

/**
 * A text in double quotes for a YAML file. A file may hold no control
 * character and no line separator (rule 25), so those are written as the
 * escapes that YAML has for them, and arrive in the value all the same.
 */
const yq = (text: string): string =>
  JSON.stringify(text).replace(/[\x7f-\x9f\u{2028}\u{2029}]/gu, (character) => {
    const code = character.codePointAt(0) ?? 0;
    return code <= 0xff ? `\\x${code.toString(16).padStart(2, "0")}` : `\\u${code.toString(16).padStart(4, "0")}`;
  });

/** A one-programme file around the given lines. */
const base = (extra: string): string => `version: 1\nprogrammes:\n  - name: a\n${extra}`;

/** The same, with a request block around the given line. */
const withRequest = (line: string): string => base(`    include: ["example.com"]\n    request:\n      ${line}`);

/** A one-programme file with the given name, written as it stands. */
const named = (name: string): string => `version: 1\nprogrammes:\n  - name: ${name}\n    include: ["example.com"]`;

/** The problems of a file with one include entry, given as YAML. */
const entryYaml = (yaml: string): string[] => problems(base(`    include: [${yaml}]`));

/** The same for an entry given as text, which is put in quotes. */
const entry = (text: string): string[] => entryYaml(yq(text));

describe("shared conformance cases", () => {
  const scope = parseScope(cases.scope);

  test("the reference file loads with its request settings", () => {
    expect(scope.programmes.map((programme) => programme.name)).toEqual(["alpha", "beta"]);
    expect(scope.programmes[0]?.request).toEqual({
      userAgent: "conformance/1.0",
      headers: { "X-Research": "tester" },
      requestsPerSecond: 1,
      concurrency: 2,
    });
    expect(scope.programmes[1]?.request).toEqual({
      userAgent: null,
      headers: {},
      requestsPerSecond: 2,
      concurrency: 4,
    });
  });

  test.each(cases.match)("host $host", ({ host, in_scope, programme }) => {
    const owner = scope.match(host);
    expect(owner !== null).toBe(in_scope);
    if (in_scope) expect(owner?.name).toBe(programme);
  });

  test.each(cases.invalid_files)("invalid file: $why", ({ scope: text }) => {
    expect(() => parseScope(text)).toThrow(ScopeError);
    expect(problems(text).length).toBeGreaterThan(0);
    // The bytes of the file are refused like its text.
    expect(() => parseScopeBytes(new TextEncoder().encode(text))).toThrow(ScopeError);
  });

  test.each(cases.valid_files)("valid file: $why", ({ scope: text }) => {
    expect(problems(text)).toEqual([]);
    expect(parseScope(text).programmes.length).toBeGreaterThan(0);
    expect(parseScopeBytes(new TextEncoder().encode(text)).programmes.length).toBeGreaterThan(0);
  });

  test.each(cases.redirects)("redirect $from to $to", ({ from, to, follow }) => {
    expect(scope.matchAddress(from)).not.toBeNull();
    expect(scope.matchAddress(to) !== null).toBe(follow);
  });

  test("every case in the file was run, from all four lists", () => {
    expect(Object.keys(cases).sort()).toEqual([
      "description",
      "invalid_files",
      "match",
      "redirects",
      "scope",
      "valid_files",
    ]);
    expect(cases.match).toHaveLength(65);
    expect(cases.invalid_files).toHaveLength(154);
    expect(cases.valid_files).toHaveLength(29);
    expect(cases.redirects).toHaveLength(3);
  });

  test("each invalid file is refused for the reason its case names", () => {
    // A file refused for some other reason would pass the list above without proving the rule.
    const owned = "is refused because the HTTP client owns it";
    const rate = "requests_per_second: must be a number above 0 and up to 1000";
    const whole = "concurrency: must be a whole number from 1 to 1000";
    const quotes = "name: must be in quotes: ";
    const word = "is not a plain word";
    const reserved = "is a word that YAML may read as something other than a string";
    const block = 'name: is written as a block, after "|" or ">"';
    const hexadecimal = "ends in a label that is a hexadecimal number";
    const noPrint = "programmes[0].name: has a character in it that does not print (";
    const tab = (line: number): string =>
      `The file has a tab at line ${line} that is not inside a quoted string or a comment.`;
    const glued = (line: number): string =>
      `The file is not valid YAML: Comments must be separated from other tokens by white space characters at line ${line},`;
    const spoofs = (name: string): [string, string] => [
      `spoofing header ${name}`,
      `"${name}" is refused because it spoofs the origin or identity of a request.`,
    ];
    const expected: Record<string, string> = {
      "missing version": "version: missing",
      "unsupported version": "version: 2 is not supported",
      "empty programmes": "programmes: must list at least one programme",
      "programme without name": "programmes[0].name: missing",
      "empty include": "programmes[0].include: must list at least one entry",
      "unknown top-level key": 'top level: unknown key "programme"',
      "unknown programme key (typo of exclude)": 'programmes[0]: unknown key "excludes"',
      "wildcard in the middle": 'uses "*" in a place that is not allowed',
      "bare wildcard": 'uses "*" in a place that is not allowed',
      "partial-label wildcard": 'uses "*" in a place that is not allowed',
      "spoofing header": '"X-Forwarded-For" is refused because it spoofs',
      "spoofing header, different case": '"x-real-ip" is refused because it spoofs',
      "zero rate": rate,
      "invalid CIDR": "is not a valid range: the prefix length is above 32",
      "entry with a scheme": '"https://example.com" has a scheme',
      "entry with a port": '"example.com:8443" has a port',
      "entry with a path": '"example.com/app" has a path',
      "entry with credentials": '"user@example.com" carries credentials',
      "entry with whitespace": '"example .com" contains white space',
      "CIDR with host bits set": "the address has bits set beyond the prefix length",
      "exclude with no value": "programmes[0].exclude: has no value",
      "include is not a list": "programmes[0].include: must be a list of strings",
      "duplicate key": 'A key appears more than once in the same mapping: "include"',
      "duplicate programme name": 'programmes[1].name: "a" is already the name of programmes[0]',
      "header value that is not a string": `the value of "X-Research" must be in quotes: "7" ${word}`,
      "header name that is not a token": '"X Research" is not a valid header name',
      "Host header": `"Host" ${owned}`,
      "Content-Length header": `"content-length" ${owned}`,
      "fractional concurrency": whole,
      "negative rate": rate,
      "header value with a line break": 'the value of "X-Research" has a line break in it',
      "header value with a control character": 'the value of "X-Research" has a control character in it',
      "header value with a non-ASCII character": 'the value of "X-Research" has "é" in it, which is not an ASCII',
      "empty header value": 'the value of "X-Research" is empty',
      "header value with a trailing space": 'the value of "X-Research" begins or ends with a space or a tab',
      "user agent with a line break": "user_agent: has a line break in it",
      "empty user agent": "user_agent: is empty",
      "user agent with a non-ASCII character": 'user_agent: has "é" in it, which is not an ASCII character',
      "Keep-Alive header": `"Keep-Alive" ${owned}`,
      "Upgrade header": `"upgrade" ${owned}`,
      "TE header": `"TE" ${owned}`,
      "Trailer header": `"Trailer" ${owned}`,
      "Expect header": `"Expect" ${owned}`,
      "Proxy-Authorization header": `"Proxy-Authorization" ${owned}`,
      "Proxy-Connection header": `"proxy-connection" ${owned}`,
      "header names that differ only in case": '"x-a" and "X-A" are the same header',
      "IPv4-mapped IPv6 entry": '"::ffff:192.0.2.1" is an IPv4-mapped IPv6 address',
      "IPv4-mapped IPv6 range": '"::ffff:192.0.2.0/124" is a range of IPv4-mapped addresses',
      "address in square brackets": '"[2001:db8::1]" is written with brackets',
      "netmask after the slash": "has a netmask after the slash",
      "wildcard in front of an IP address": "puts a wildcard in front of an IP address",
      "unquoted name that YAML 1.1 reads as a boolean": `${quotes}"yes" ${reserved}`,
      "unquoted entry that YAML 1.1 reads as a boolean": `include[0]: must be in quotes: "no" ${reserved}`,
      "unquoted entry that YAML reads as a number": `include[0]: must be in quotes: "123" ${word}`,
      "unquoted name that YAML reads as null": `${quotes}"null" ${reserved}`,
      "unquoted header value that YAML reads as a date": `the value of "X-Research" must be in quotes: "2026-01-01" ${word}`,
      "concurrency with a leading zero": whole,
      "rate with an exponent": rate,
      "rate in sexagesimal notation": rate,
      "infinite rate": rate,
      "concurrency written as 3.0": whole,
      "quoted concurrency": whole,
      "quoted rate": rate,
      "rate with a sign": rate,
      "hexadecimal concurrency": whole,
      "version written as 1.0": "version: 1.0 is not supported",
      "quoted version": 'version: "1" is not supported',
      "anchor and alias": "An anchor (&hosts) at line 4",
      "merge key": "A merge key (<<) at line 6",
      "explicit tag": "A tag (tag:yaml.org,2002:str) at line 3",
      "two YAML documents": "The file holds more than one YAML document",
      "request with no value": "programmes[0].request: has no value",
      "headers with no value": "programmes[0].request.headers: has no value",
      "rate_limit with no value": "programmes[0].request.rate_limit: has no value",
      "name that is only whitespace": "programmes[0].name: is empty",
      "names equal after trimming": 'programmes[1].name: "a" is already the name of programmes[0]',
      "name with a control character": "programmes[0].name: has a character in it that does not print",
      "unquoted name of two words": `${quotes}"a b" ${word}`,
      "unquoted name with punctuation": `${quotes}"a#b" ${word}`,
      "unquoted name with a comma": `${quotes}"a,b" ${word}`,
      "unquoted name that is a dot": `${quotes}"." ${word}`,
      "unquoted name with a non-ASCII letter": `${quotes}"é" ${word}`,
      "unquoted name that is an equals sign": `${quotes}"=" ${word}`,
      "unquoted name that is a merge sign": `${quotes}"<<" ${word}`,
      "unquoted name that starts with a digit": `${quotes}"0:30" ${word}`,
      "unquoted name that looks like a loose date": `${quotes}"2026-1-1" ${word}`,
      "unquoted name that looks like a signed octal number": `${quotes}"+0o7" ${word}`,
      "unquoted name with digits and an underscore": `${quotes}"09_" ${word}`,
      "reserved word in another capitalisation": `${quotes}"yES" ${reserved}`,
      "reserved word ON": `${quotes}"ON" ${reserved}`,
      "reserved word y": `${quotes}"y" ${reserved}`,
      "reserved word N": `${quotes}"N" ${reserved}`,
      "name as a literal block scalar": block,
      "name as a folded block scalar": block,
      "unquoted IPv4 entry": `include[0]: must be in quotes: "192.0.2.1" ${word}`,
      "non-ASCII entry": 'include[0]: "bücher.example" is not ASCII',
      "entry with a full-width digit": "is not ASCII",
      "rate with hundreds of digits": rate,
      "rate above 1000": rate,
      "rate just above 1000": rate,
      "rate with four decimals": rate,
      "rate of zero with decimals": rate,
      "concurrency with hundreds of digits": whole,
      "concurrency above 1000": whole,
      "concurrency of twenty digits": whole,
      "raw next-line character in a comment": "The file has the character U+0085 in it, at line 1.",
      "raw line separator in a comment": "The file has the character U+2028 in it, at line 1.",
      "raw control character in a comment": "The file has the character U+0001 in it, at line 1.",
      "raw next-line character after an entry": "The file has the character U+0085 in it, at line 5.",
      "last label is a hexadecimal number": `include[0]: "a.0x1f" ${hexadecimal}`,
      "last label is a hexadecimal number in capitals": `include[0]: "example.0X1F" ${hexadecimal}`,
      "last label is 0x alone": `include[0]: "a.0x" ${hexadecimal}`,
      "wildcard above a hexadecimal last label": `include[0]: "*.a.0x7f" ${hexadecimal}`,
      "excluded name with a hexadecimal last label": `exclude[0]: "a.0x1f" ${hexadecimal}`,
      "IPv4 address followed by a dot": 'include[0]: "192.0.2.1." ends in a label of digits',
      "excluded IPv4 address followed by a dot": 'exclude[0]: "192.0.2.1." ends in a label of digits',
      "tab after an unquoted value": tab(3),
      "tab between key and value": tab(3),
      "tab between a value and its comment": tab(3),
      "tab after the version key": tab(1),
      "line that holds only a tab": tab(5),
      "tab before a comment on its own line": tab(5),
      "tab inside a flow list": tab(4),
      "tab after a comma in a flow list": tab(4),
      "tab after a quoted value": tab(3),
      "comment directly after a closing bracket": glued(4),
      "comment directly after a double-quoted value": glued(3),
      "comment directly after a single-quoted value": glued(3),
      "comment directly after a closing brace": glued(5),
      "comment directly after a comma": glued(4),
      "name with U+001C at its edge, which is not white space and does not print": noPrint,
      "name with U+001F at its edge, which is not white space and does not print": noPrint,
      "name with a byte order mark at its edge, which is not white space and does not print": noPrint,
      "name with a zero width space at its edge, which is not white space and does not print": noPrint,
      "names that differ only by a next-line character (U+0085) at the edge are duplicates":
        'programmes[1].name: "abc" is already the name of programmes[0]',
      ...Object.fromEntries(
        [
          ...["Fastly-Client-IP", "X-Cluster-Client-IP", "X-Forwarded", "Forwarded-For", "X-Forwarded-Proto"],
          ...["X-Forwarded-Port", "X-Forwarded-Server", "x-my-FORWARDED-thing", "X-Azure-ClientIP", "X-ProxyUser-Ip"],
          ...["X-Custom-Addr", "X-Host", "X-Original-Host", "X-HTTP-Host-Override", "X-Original-URL", "X-Rewrite-URL"],
          ...["X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"],
        ].map(spoofs),
      ),
    };
    // These two files use more than one thing that YAML has and the format does not; each use is named.
    const several: Record<string, number> = { "anchor and alias": 2, "merge key": 3 };
    expect(Object.keys(expected).sort()).toEqual(cases.invalid_files.map((file) => file.why).sort());
    for (const { why, scope: text } of cases.invalid_files) {
      const found = problems(text);
      expect(found, why).toHaveLength(several[why] ?? 1);
      expect(
        found.some((problem) => problem.includes(expected[why] ?? "?")),
        `${why}: ${found.join(" | ")}`,
      ).toBe(true);
    }
    expect(problems(cases.invalid_files.find((file) => file.why === "anchor and alias")?.scope ?? "")[1]).toContain(
      "An alias (*hosts) at line 6",
    );
  });
});

describe("matching, rules 1 to 4, 15 and 24", () => {
  const scope = parseScope(
    [
      "version: 1",
      "programmes:",
      "  - name: main",
      '    include: ["example.com", "*.example.com", "192.0.2.0/28", "2001:db8::/48", "xn--bcher-kva.example"]',
      '    exclude: ["192.0.2.5", "*.dev.example.com", "2001:db8:0:0:1::/80"]',
      "  - name: second",
      '    include: ["status.example.com", "192.0.2.5"]',
    ].join("\n"),
  );

  test("rule 1: hosts are compared without regard to case, without port and without a trailing dot", () => {
    for (const host of [
      "example.com",
      "EXAMPLE.com",
      "Www.Example.COM.",
      "example.com:8443",
      "example.com.:8443",
      "example.com:0",
      "example.com:080",
      "example.com:00443",
      "example.com:65535",
      "a.b.c.example.com",
      "xn--bcher-kva.example",
      "XN--BCHER-KVA.example:8443",
    ]) {
      expect(scope.match(host)?.name, host).toBe("main");
    }
    expect(scope.match("example.com..")).toBeNull();
    expect(scope.match(".example.com")).toBeNull();
    // An address has no port or trailing dot either when it is compared.
    for (const host of ["192.0.2.1", "192.0.2.1.", "192.0.2.1:8080", "192.0.2.1.:8080", "192.0.2.1:65535"]) {
      expect(scope.match(host)?.name, host).toBe("main");
    }
    for (const host of ["[2001:db8::1]:443", "[2001:db8::1]:0", "[2001:DB8::1]:65535"]) {
      expect(scope.match(host)?.name, host).toBe("main");
    }
    // What follows the colon is a port only when it is one to five digits that make a number up to 65535.
    // With anything else there, or with nothing, the host is in no scope.
    for (const host of [
      "example.com:",
      "www.example.com:",
      "example.com.:",
      "192.0.2.1:",
      "192.0.2.1.:",
      "[2001:db8::1]:",
      "example.com:000080",
      "example.com:000443",
      "192.0.2.1:000080",
      "[2001:db8::1]:000443",
      "example.com:65536",
      "example.com:99999",
      "[2001:db8::1]:65536",
      "example.com:80a",
      "example.com:-1",
      "example.com:+80",
      "example.com: 80",
      "example.com:80 ",
      "example.com::80",
      "example.com:80:",
    ]) {
      expect(scope.match(host), host).toBeNull();
    }
    // The port is taken off first, and then the dot: a dot after the port is no trailing dot of the host.
    expect(scope.match("www.example.com.:443")?.name).toBe("main");
    for (const host of ["www.example.com:443.", "192.0.2.1:443.", "www.example.com.:443.", "[2001:db8::1]:443."]) {
      expect(scope.match(host), host).toBeNull();
    }
  });

  test("a name that only contains an in-scope name is out of scope", () => {
    for (const host of [
      "example.com.evil.test",
      "evilexample.com",
      "example.com@evil.test",
      "evil.test/example.com",
      "evil.test#.example.com",
      "evil.test?.example.com",
      "evil.test\\.example.com",
      "exa mple.com",
    ]) {
      expect(scope.match(host), host).toBeNull();
    }
  });

  test("rule 3: exclude wins inside a programme, and a later programme can still own the host", () => {
    expect(scope.match("api.dev.example.com")).toBeNull();
    expect(scope.match("dev.example.com")?.name).toBe("main");
    expect(scope.match("192.0.2.5")?.name).toBe("second");
    expect(scope.match("192.0.2.6")?.name).toBe("main");
  });

  test("rules 4 and 15: an address matches exactly or by range, and an IPv4-mapped one as its IPv4 address", () => {
    expect(scope.match("192.0.2.1:8080")?.name).toBe("main");
    expect(scope.match("192.0.2.16")).toBeNull();
    // An IPv6 address is the same address however its groups are written.
    for (const host of ["[2001:db8::1]", "2001:db8::1", "2001:DB8:0:0:0:0:0:1", "[2001:0db8::0001]:443"]) {
      expect(scope.match(host)?.name, host).toBe("main");
    }
    expect(scope.match("[2001:db8:0:0:1::9]:443")).toBeNull();
    expect(scope.match("[2001:db9::1]")).toBeNull();
    expect(scope.match("[::ffff:192.0.2.1]")?.name).toBe("main");
    expect(scope.match("::ffff:192.0.2.1")?.name).toBe("main");
    expect(scope.match("[::ffff:c000:201]:8443")?.name).toBe("main");
    expect(scope.match("[::ffff:192.0.2.5]")?.name).toBe("second");
    expect(scope.match("[::ffff:192.0.2.99]")).toBeNull();
    // The mapped form of an address is that address and no IPv6 address: an IPv6 range does not hold it.
    const wide = parseScope(base('    include: ["::/0"]'));
    expect(wide.match("2001:db8::1")?.name).toBe("a");
    expect(wide.match("192.0.2.1")).toBeNull();
    expect(wide.match("::ffff:192.0.2.1")).toBeNull();
    // A name never matches an address entry, and names are never resolved.
    expect(scope.match("localhost")).toBeNull();
    expect(scope.match("192.0.2.1.example.org")).toBeNull();
  });

  test("rule 24: a host is matched as it is written, so nothing is trimmed", () => {
    for (const host of [
      "",
      " example.com",
      "example.com ",
      "example.com\n",
      "\texample.com",
      "example.com\0",
      "example.com\x1f",
      "example.com\x7f",
      "\x01example.com",
      "exa mple.com",
      "192.0.2.1 ",
      " 192.0.2.1",
      "192.0.2.1\0",
      "[2001:db8::1]\0",
      "[2001:db8::1] ",
    ]) {
      expect(scope.match(host), JSON.stringify(host)).toBeNull();
    }
  });

  test("rule 24: an IPv4 address counts only as four decimal parts without leading zeros", () => {
    // Every one of these is 192.0.2.1, which is in scope, to software that translates such notations.
    for (const host of [
      "3221225985",
      "0xc0.0.2.1",
      "0xC0000201",
      "192.0.2.01",
      "192.0.513",
      "192.513",
      "0300.0.2.1",
      "030000001001",
      "192.0.2.1..",
      "192.0.2.1:80:80",
      "[192.0.2.1]",
    ]) {
      expect(scope.match(host), host).toBeNull();
    }
    for (const host of ["192.0.2", "192.0.2.1.5", "192.0.2.256", "1.2.3", "127.1", "010.0.0.1", "0x7f.0.0.1"]) {
      expect(scope.match(host), host).toBeNull();
    }
    expect(scope.match("192.0.2.1")?.name).toBe("main");
    // A last label in hexadecimal is a number too (rule 23), so such a host is no name either.
    for (const host of ["0x7f", "0x7f.0x0.0x0.0x1", "192.0.2.0x1", "0xc0.0x0.0x2.0x1", "0XC0000201", "0x"]) {
      expect(scope.match(host), host).toBeNull();
    }
    // Below a wildcard as well: a name that ends in a number is in no scope, whatever is included.
    const wide = parseScope(base('    include: ["*.test", "*.example", "*.0xg"]'));
    for (const host of ["www.example.test", "a.example", "a.0xg", "0x1f.example", "a.0X1G.0xg"]) {
      expect(wide.match(host)?.name, host).toBe("a");
    }
    for (const host of ["a.0x1f", "example.0x1f", "a.0X1F", "a.0x", "a.0X", "a.example.0x1f.", "a.0x1f:443"]) {
      expect(canonicalHost(host), host).toBeNull();
      expect(wide.match(host), host).toBeNull();
    }
  });

  test("rule 24: a host that is not ASCII, or has a character an entry cannot have, is in no scope", () => {
    for (const host of [
      "bücher.example",
      "BÜCHER.example",
      "www.exämple.com",
      "\u{ff45}xample.com",
      "www.example.\u{212a}om",
      // The Kelvin sign turns into a small "k" when small letters are made, which would give a name in scope.
      "xn--bcher-\u{212a}va.example",
      "example\u{3002}com",
      "www\u{2024}example.com",
      "exa%6dple.com",
      "%65xample.com",
      "www.example.com%00",
      "www_.example.com-",
      "-www.example.com",
      "www-.example.com",
      "*.example.com",
      "www.example.com,",
      "[example.com]",
      "[2001:db8::1",
      "[2001:db8::1]x",
      "example.com:80a",
      "example.com:99999",
      "example.com::80",
      `${"a".repeat(64)}.example.com`,
      `${"a.".repeat(125)}example.com`,
    ]) {
      expect(scope.match(host), JSON.stringify(host)).toBeNull();
    }
    expect(scope.match(`${"a".repeat(63)}.example.com`)?.name).toBe("main");
    expect(scope.match("a_b.example.com")?.name).toBe("main");
    expect(scope.match("_a.example.com")?.name).toBe("main");
  });

  test("an address is in scope by its host as written, and only an http or https address has one", () => {
    for (const address of [
      "https://example.com/a",
      "http://example.com:8080/a",
      "HTTPS://EXAMPLE.COM/a",
      "https://www.example.com./a",
      "https://example.com",
      "https://example.com?x=1",
      "https://example.com#f",
      "https://example.com:00443/a",
      "https://[2001:db8::1]/a",
      "https://[2001:DB8::1]:8443/a",
      "https://[::ffff:192.0.2.1]/a.js",
      "https://192.0.2.1/a.js",
      "https://192.0.2.1./a.js",
      "https://example.com/redirect?to=https://evil.test/",
    ]) {
      expect(scope.matchAddress(address)?.name, address).toBe("main");
    }
    for (const address of [
      "ftp://example.com/a",
      "file:///etc/hosts",
      "//example.com/a",
      "example.com/a",
      "https:/example.com/a",
      "https:example.com",
      "https:\\\\example.com/a",
      "https://example.com\\a",
      "https://example.com@evil.test/",
      "https://evil.test/https://example.com/",
      ["https://user", "pw@example.com/a"].join(":"),
      " https://example.com/a",
      "https://example.com /a",
      "https://exa%6dple.com/a",
      "https://bücher.example/a",
      "https://3221225985/a.js",
      "https://0xc0.0.2.1/a.js",
      "https://192.0.2.1../a.js",
      "https://192.0.2.01/a.js",
      "https://[192.0.2.1]/a.js",
      "https://example.com:99999/a",
      "https:///example.com/a",
      // A colon with nothing after it is no port (rule 1), though a URL parser takes it for none at all.
      "https://example.com:/a",
      "https://example.com:",
      "https://www.example.com:?x=1",
      "https://192.0.2.1:/a.js",
      "https://[2001:db8::1]:/a",
      "https://example.com:000080/a",
      "https://example.com:443./a",
      "https://example.0x1f/a",
    ]) {
      expect(scope.matchAddress(address), JSON.stringify(address)).toBeNull();
    }
    expect(hostOfAddress("https://Example.com:443/x")).toEqual({ kind: "name", name: "example.com" });
    expect(hostOfAddress("http://192.0.2.1")).toEqual({ kind: "ip", address: { version: 4, value: 0xc0000201n } });
    expect(hostOfAddress("https://3221225985/")).toBeNull();
  });
});

describe("entries, rules 9, 10, 18 and 23", () => {
  test("rule 9: an entry is a bare host, a wildcard, an IP address or a range, and nothing else", () => {
    const refused: Array<[string, string]> = [
      ["https://example.com", "has a scheme"],
      ["http://192.0.2.1/", "has a scheme"],
      ["example.com:8443", "has a port"],
      ["192.0.2.1:443", "has a port"],
      ["example.com/app", "has a path"],
      ["example.com/", "has a path"],
      ["example.com/24", "has a path"],
      ["//example.com", "has a path"],
      ["user@example.com", "carries credentials"],
      ["user:secret@example.com", "carries credentials"],
      ["example .com", "contains white space"],
      [" example.com", "contains white space"],
      ["example.com ", "contains white space"],
      ["example.com\t", "contains white space"],
      ["example.com\u{a0}", "contains white space"],
      ["www.example.com\0", "has a control character"],
      ["\x01www.example.com", "has a control character"],
      ["www.example.com\x1f", "has a control character"],
      ["www.example.com\x7f", "has a control character"],
      ["www.exa\x1bmple.com", "has a control character"],
      ["*.example.org\0", "has a control character"],
      ["192.0.2.1\0", "has a control character"],
      ["192.0.2.0/28\0", "has a control character"],
      ["", "is empty"],
      ["fe80::1%eth0", "is not a valid IPv6 address"],
      ["*", 'uses "*" in a place that is not allowed'],
      ["*example.com", 'uses "*" in a place that is not allowed'],
      ["a.*.example.com", 'uses "*" in a place that is not allowed'],
      ["*.*.example.com", 'uses "*" in a place that is not allowed'],
    ];
    for (const [text, reason] of refused) {
      const found = entry(text);
      expect(found, JSON.stringify(text)).toHaveLength(1);
      expect(found[0], JSON.stringify(text)).toContain(reason);
      expect(found[0], JSON.stringify(text)).toMatch(/^programmes\[0\]\.include\[0\]: "/);
      expect(found[0], JSON.stringify(text)).not.toMatch(/\p{Cc}/u);
    }
    // The same holds for exclude.
    expect(problems(base('    include: ["example.com"]\n    exclude: ["example.com:8443"]'))).toEqual([
      'programmes[0].exclude[0]: "example.com:8443" has a port, or is not a valid IPv6 address. Entries are bare hosts, wildcards, IP addresses or ranges.',
    ]);
  });

  test("every allowed form loads, in small letters and without the trailing dot", () => {
    const scope = parseScope(
      base(
        '    include: ["Example.COM.", "*.Example.com", "localhost", "198.51.100.0/24", "198.51.100.7", "2001:db8::1", "2001:DB8::/32", "XN--Bcher-KVA.example"]\n    exclude: []',
      ),
    );
    expect(scope.programmes[0]?.include).toEqual([
      { kind: "host", host: "example.com" },
      { kind: "wildcard", suffix: "example.com" },
      { kind: "host", host: "localhost" },
      { kind: "cidr", cidr: { version: 4, base: 0xc6336400n, prefix: 24 } },
      { kind: "ip", address: { version: 4, value: 0xc6336407n } },
      { kind: "ip", address: { version: 6, value: 0x20010db8000000000000000000000001n } },
      { kind: "cidr", cidr: { version: 6, base: 0x20010db8n << 96n, prefix: 32 } },
      { kind: "host", host: "xn--bcher-kva.example" },
    ]);
    expect(scope.programmes[0]?.exclude).toEqual([]);
  });

  test("rule 23: entries are ASCII, and an xn-- label is a label like any other", () => {
    const notAscii = 'is not ASCII. For a name with other letters, write its "xn--" form.';
    for (const text of [
      "bücher.example",
      "*.bücher.example",
      "BÜCHER.example",
      "\u{ff10}.example.com",
      "example\u{3002}com",
      "www.example.\u{212a}om",
      "exa\u{200b}mple.com",
      "exa\u{ad}mple.com",
      "\u{430}.example.com",
      "192.0.2.\u{661}",
      "192.0.2.0/2\u{ff18}",
    ]) {
      const found = entry(text);
      expect(found, JSON.stringify(text)).toHaveLength(1);
      expect(found[0], JSON.stringify(text)).toMatch(/^programmes\[0\]\.include\[0\]: "/);
      expect(found[0]?.endsWith(`" ${notAscii}`), `${JSON.stringify(text)}: ${found[0]}`).toBe(true);
    }
    expect(entry("bücher.example")).toEqual([`programmes[0].include[0]: "bücher.example" ${notAscii}`]);
    // The label is not decoded and not checked: one that stands for no name at all loads too.
    const scope = parseScope(
      base('    include: ["xn--bcher-kva.example", "xn--a.example", "*.xn--zz--zz.example", "XN--90AE.example"]'),
    );
    expect(scope.programmes[0]?.include).toEqual([
      { kind: "host", host: "xn--bcher-kva.example" },
      { kind: "host", host: "xn--a.example" },
      { kind: "wildcard", suffix: "xn--zz--zz.example" },
      { kind: "host", host: "xn--90ae.example" },
    ]);
    expect(scope.match("xn--bcher-kva.example")?.name).toBe("a");
    expect(scope.match("bücher.example")).toBeNull();
    expect(scope.match("x.xn--zz--zz.example")?.name).toBe("a");
  });

  test("rule 23: the form of a host name", () => {
    const notOne =
      "is not a host name. A host name is at most 253 characters long, in labels of 1 to 63 letters, digits, hyphens and underscores that do not begin or end with a hyphen.";
    const digits =
      "ends in a label of digits, as an IP address does, and is not one. An IPv4 address is four decimal numbers without leading zeros.";
    const fine = [
      "example.com",
      "example.com.",
      "localhost",
      "com",
      "a_b.example.com",
      "_dmarc.example.com",
      "a_.example.com",
      "a-b.example.com",
      "a--b.example.com",
      "1.example.com",
      "123.example",
      "1a.2b.3c",
      "0x7g",
      "0x7f.example",
      `${"a".repeat(63)}.example.com`,
      `${"a.".repeat(126)}a`,
      `${"a.".repeat(126)}a.`,
    ];
    for (const text of fine) {
      expect(entry(text), text).toEqual([]);
      expect(entry(`*.${text}`), text).toEqual([]);
    }
    expect(`${"a.".repeat(126)}a`.length).toBe(253);
    const wrong: Array<[string, string]> = [
      ["-bad.example.com", notOne],
      ["bad-.example.com", notOne],
      ["-.example.com", notOne],
      ["a..example.com", notOne],
      [".example.com", notOne],
      ["example.com..", notOne],
      [".", notOne],
      ["xn--.example", notOne],
      ["exa%6dple.com", notOne],
      ["example.com?x=1", notOne],
      ["example.com#top", notOne],
      ["exa!mple.com", notOne],
      ["example.com,example.org", notOne],
      ["exa\\mple.com", notOne],
      [`${"a".repeat(64)}.example.com`, notOne],
      [`${"a.".repeat(126)}ab`, notOne],
      ["example.123", digits],
      ["123", digits],
      ["1.2.3", digits],
      ["a.b.1", digits],
      ["example.0", digits],
    ];
    for (const [text, reason] of wrong) {
      const found = entry(text);
      expect(found, text).toHaveLength(1);
      expect(found[0], text).toMatch(/^programmes\[0\]\.include\[0\]: "/);
      expect(found[0]?.endsWith(` ${reason}`), `${text}: ${found[0]}`).toBe(true);
    }
    expect(entry("-bad.example.com")).toEqual([`programmes[0].include[0]: "-bad.example.com" ${notOne}`]);
    expect(entry("*.")).toEqual([`programmes[0].include[0]: "*." ${notOne}`]);
    expect(entry("*.123")).toEqual([`programmes[0].include[0]: "*.123" ${digits}`]);
  });

  test("rule 23: what is nearly an IPv4 address is no entry", () => {
    // Each of these is an address to software that translates such notations. Here it is neither an address,
    // which has four decimal parts without leading zeros, nor a host name, which does not end in digits.
    const digits =
      "ends in a label of digits, as an IP address does, and is not one. An IPv4 address is four decimal numbers without leading zeros.";
    for (const text of [
      "0x7f.1",
      "010.0.0.1",
      "3221225985",
      "127.1",
      "0177.0.0.1",
      "192.0.2.1.",
      "192.0.2.256",
      "192.0.2",
      "192.0.2.1.5",
      "0xc0.0.2.1",
      "192.0.2.01",
    ]) {
      expect(entry(text), text).toEqual([`programmes[0].include[0]: "${text}" ${digits}`]);
    }
  });

  /** What the URL parser of the platform makes of a host, or null when it refuses it. */
  const toUrlParser = (host: string): string | null => {
    try {
      return new URL(`http://${host}/`).hostname;
    } catch {
      return null;
    }
  };

  test("rule 23: a last label that is a hexadecimal number is a number too", () => {
    // "0x" and then hexadecimal digits, or none. A URL parser and some resolvers read a name that ends so as
    // an IP address, so as a name the entry would match nothing that is ever requested, and an exclude written
    // this way would exclude nothing.
    const hexadecimal =
      'ends in a label that is a hexadecimal number ("0x" and hexadecimal digits, or none), which some software reads as part of an IP address. An IPv4 address is four decimal numbers without leading zeros.';
    for (const text of [
      "a.0x1f",
      "example.0x1f",
      "a.0X1F",
      "example.0XdeadBEEF",
      "a.0x",
      "a.0X",
      "a.0x1f.",
      "0x7f",
      "0x7f.",
      "0xc0000201",
      "0XC0000201",
      "0x100000000",
      "192.0.2.0x1",
      "0xc0.0x0.0x2.0x1",
      "1.0x7f",
      "0x",
    ]) {
      expect(entry(text), text).toEqual([`programmes[0].include[0]: "${text}" ${hexadecimal}`]);
      expect(entry(`*.${text}`), text).toEqual([`programmes[0].include[0]: "*.${text}" ${hexadecimal}`]);
      expect(problems(base(`    include: ["example.com"]\n    exclude: ["${text}"]`)), text).toEqual([
        `programmes[0].exclude[0]: "${text}" ${hexadecimal}`,
      ]);
      // The URL parser of the platform reads such a name as an address, or refuses it as one that is wrong.
      const read = toUrlParser(text);
      expect(read === null || /^[0-9]+(?:\.[0-9]+){3}$/.test(read), `${text}: ${read}`).toBe(true);
    }
    // A last label that only begins like one is a label like any other, and so is such a number further left.
    for (const text of ["a.0xg", "a.0x1g", "0x1f.example.com", "a.x0", "a.x0x1f", "a.0x-1", "a.0x_1", "a.00x1"]) {
      expect(entry(text), text).toEqual([]);
      expect(entry(`*.${text}`), text).toEqual([]);
      expect(toUrlParser(text), text).toBe(text);
    }
  });

  test("rule 10: a range is written with its network address", () => {
    for (const range of ["192.0.2.0/28", "192.0.2.1/32", "0.0.0.0/0", "2001:db8::/32", "::/0"]) {
      expect(entry(range), range).toEqual([]);
    }
    expect(entry("192.0.2.1/28")).toEqual([
      'programmes[0].include[0]: "192.0.2.1/28" is not a valid range: the address has bits set beyond the prefix length.',
    ]);
    expect(entry("2001:db8::1/32")[0]).toContain("bits set beyond the prefix length");
    expect(entry("192.0.2.0/33")[0]).toContain("the prefix length is above 32");
    expect(entry("2001:db8::/129")[0]).toContain("the prefix length is above 128");
    expect(entry("192.0.2.0/")[0]).toContain("the prefix length is not a number");
    expect(entry("192.0.2.0/2x")[0]).toContain("the prefix length is not a number");
    // The address of a range is an address in its plain form too.
    expect(entry("192.0.02.0/28")[0]).toContain("has a path");
    expect(entry("3221225984/28")[0]).toContain("has a path");
  });

  test("rule 18: an entry is written in its plain form", () => {
    // An IPv4-mapped IPv6 address or range: the IPv4 form says the same and is the one to write.
    const mapped: Array<[string, string]> = [
      ["::ffff:192.0.2.1", "is an IPv4-mapped IPv6 address. Write the IPv4 address, 192.0.2.1."],
      ["::FFFF:192.0.2.1", "is an IPv4-mapped IPv6 address. Write the IPv4 address, 192.0.2.1."],
      ["::ffff:c000:201", "is an IPv4-mapped IPv6 address. Write the IPv4 address, 192.0.2.1."],
      ["0:0:0:0:0:ffff:c000:201", "is an IPv4-mapped IPv6 address. Write the IPv4 address, 192.0.2.1."],
      ["::ffff:192.0.2.0/124", "is a range of IPv4-mapped addresses. Write the IPv4 range, 192.0.2.0/28."],
      ["::ffff:192.0.2.1/128", "is a range of IPv4-mapped addresses. Write the IPv4 range, 192.0.2.1/32."],
      ["::ffff:0:0/96", "is a range of IPv4-mapped addresses. Write the IPv4 range, 0.0.0.0/0."],
      ["::ffff:192.0.2.1/124", "is not a valid range: the address has bits set beyond the prefix length."],
      ["::ffff:0:0/90", "is not a valid range: the address has bits set beyond the prefix length."],
    ];
    for (const [text, reason] of mapped) {
      expect(entry(text), text).toEqual([`programmes[0].include[0]: "${text}" ${reason}`]);
      expect(problems(base(`    include: ["example.com"]\n    exclude: ["${text}"]`)), text).toEqual([
        `programmes[0].exclude[0]: "${text}" ${reason}`,
      ]);
    }
    // An IPv6 range that merely holds those addresses is an IPv6 range, and other IPv6 addresses are fine.
    for (const plain of ["::/0", "::/80", "::fffe:0:0/95", "64:ff9b::/96", "64:ff9b::192.0.2.1", "::1", "::"]) {
      expect(entry(plain), plain).toEqual([]);
    }

    for (const text of ["[2001:db8::1]", "[2001:db8::]/32", "[::1]", "[192.0.2.1]", "[example.com]"]) {
      expect(entry(text), text).toEqual([
        `programmes[0].include[0]: "${text}" is written with brackets. Write an IPv6 address without them.`,
      ]);
    }
    for (const text of ["192.0.2.0/255.255.255.240", "192.0.2.0/255.255.255.0", "2001:db8::/ffff:ffff::"]) {
      expect(entry(text), text).toEqual([
        `programmes[0].include[0]: "${text}" has a netmask after the slash. Write the length of the prefix, as in 192.0.2.0/28.`,
      ]);
    }
    for (const text of ["*.192.0.2.1", "*.2001:db8::1", "*.::1"]) {
      expect(entry(text), text).toEqual([
        `programmes[0].include[0]: "${text}" puts a wildcard in front of an IP address.`,
      ]);
    }
    // An address or a range followed by a dot is neither, and no host name. As a host that is checked, the
    // same address is matched without its dot (rule 1).
    const dotted: Array<[string, string]> = [
      ["192.0.2.1.", "ends in a label of digits, as an IP address does, and is not one."],
      ["198.51.100.7.", "ends in a label of digits, as an IP address does, and is not one."],
      ["192.0.2.0/28.", "is not a valid range: the prefix length is not a number."],
      ["192.0.2.0./28", "has a path."],
      ["2001:db8::1.", "has a port, or is not a valid IPv6 address."],
      ["2001:db8::/32.", "is not a valid range: the prefix length is not a number."],
      ["::1.", "has a port, or is not a valid IPv6 address."],
    ];
    for (const [text, reason] of dotted) {
      expect(entry(text), text).toHaveLength(1);
      expect(entry(text)[0], text).toContain(`programmes[0].include[0]: "${text}" ${reason}`);
      expect(problems(base(`    include: ["example.com"]\n    exclude: ["${text}"]`))[0], text).toContain(
        `programmes[0].exclude[0]: "${text}" ${reason}`,
      );
    }
    const scope = parseScope(base('    include: ["192.0.2.1", "198.51.100.0/24"]'));
    expect(scope.match("192.0.2.1.")?.name).toBe("a");
    expect(scope.match("198.51.100.7.")?.name).toBe("a");
    expect(scope.match("198.51.100.7.:8443")?.name).toBe("a");
  });
});

describe("lists, keys and names, rules 11, 12, 21, 22, 25 and 26", () => {
  test("rule 11: include and exclude are lists of strings, and a key with no value is an error", () => {
    expect(problems(base("    include:"))).toEqual([
      "programmes[0].include: has no value. It must be a list of strings.",
    ]);
    expect(problems(base("    exclude: []"))).toEqual([
      "programmes[0].include: missing. It must be a list of strings.",
    ]);
    expect(problems(base('    include: ["example.com"]\n    exclude:'))).toEqual([
      "programmes[0].exclude: has no value. It must be a list of strings.",
    ]);
    for (const other of ["example.com", '"example.com"', '{ host: "example.com" }', "7"]) {
      expect(problems(base(`    include: ${other}`)), other).toEqual([
        "programmes[0].include: must be a list of strings.",
      ]);
    }
    expect(problems(base('    include: ["example.com"]\n    exclude: "status.example.com"'))).toEqual([
      "programmes[0].exclude: must be a list of strings.",
    ]);
    expect(problems(base('    include: ["example.com", ["x.example.com"], { a: b }]'))).toEqual([
      "programmes[0].include[1]: must be a string.",
      "programmes[0].include[2]: must be a string.",
    ]);
    expect(problems(base('    include:\n      - "example.com"\n      -\n      - "example.org"'))).toEqual([
      "programmes[0].include[1]: has no value.",
    ]);
    // An empty exclude list is a value, and it is fine. An empty include list is not (rule 8).
    expect(problems(base('    include: ["example.com"]\n    exclude: []'))).toEqual([]);
    expect(problems(base("    include: []"))).toEqual(["programmes[0].include: must list at least one entry."]);
  });

  test("rules 11 and 21: no key with nothing after it is read as a default", () => {
    expect(problems('version:\nprogrammes:\n  - name: a\n    include: ["example.com"]')).toEqual([
      "version: no value is not supported. This tool reads version 1, written as the plain number 1.",
    ]);
    expect(problems("version: 1\nprogrammes:")).toEqual(["programmes: must list at least one programme."]);
    expect(problems('version: 1\nprogrammes:\n  - name:\n    include: ["example.com"]')).toEqual([
      "programmes[0].name: has no value.",
    ]);
    expect(problems(base('    include: ["example.com"]\n    request:'))).toEqual([
      "programmes[0].request: has no value. Leave the key out, or give it a mapping.",
    ]);
    expect(problems(withRequest("user_agent:"))).toEqual(["programmes[0].request.user_agent: has no value."]);
    expect(problems(withRequest("headers:"))).toEqual([
      "programmes[0].request.headers: has no value. Leave the key out, or give it a mapping of header names to values.",
    ]);
    expect(problems(withRequest('headers: { "X-Research": }'))).toEqual([
      'programmes[0].request.headers: the value of "X-Research" has no value.',
    ]);
    expect(problems(withRequest("rate_limit:"))).toEqual([
      "programmes[0].request.rate_limit: has no value. Leave the key out, or give it a mapping.",
    ]);
    expect(problems(withRequest("rate_limit: { requests_per_second: }"))[0]).toContain(
      "requests_per_second: must be a number above 0 and up to 1000",
    );
    expect(problems(withRequest("rate_limit: { concurrency: }"))[0]).toContain(
      "concurrency: must be a whole number from 1 to 1000",
    );
    // An empty mapping is a value: a block that sets nothing.
    expect(problems(withRequest("rate_limit: {}"))).toEqual([]);
    expect(problems(withRequest("headers: {}"))).toEqual([]);
    expect(problems(base('    include: ["example.com"]\n    request: {}'))).toEqual([]);
  });

  test("rule 8: a value of the wrong shape is an error", () => {
    expect(problems("- just\n- a list")).toEqual([
      "The scope file must be a mapping with the keys version and programmes.",
    ]);
    expect(problems("")).toEqual(["The scope file must be a mapping with the keys version and programmes."]);
    expect(problems("# nothing here")).toEqual([
      "The scope file must be a mapping with the keys version and programmes.",
    ]);
    expect(problems("just a word")).toEqual(["The scope file must be a mapping with the keys version and programmes."]);
    expect(problems('version: 1\nprogrammes:\n  - "a"')).toEqual(["programmes[0]: must be a mapping."]);
    expect(problems("version: 1\nprogrammes: { name: a }")).toEqual(["programmes: must list at least one programme."]);
    expect(problems(base('    include: ["example.com"]\n    request: []'))).toEqual([
      "programmes[0].request: must be a mapping.",
    ]);
    expect(problems(withRequest("headers: []"))).toEqual([
      "programmes[0].request.headers: must be a mapping of header names to values.",
    ]);
    expect(problems(withRequest("rate_limit: 5"))).toEqual(["programmes[0].request.rate_limit: must be a mapping."]);
    expect(problems(named("[a]"))).toEqual(["programmes[0].name: must be a string."]);
    expect(problems(withRequest("user_agent: { a: b }"))).toEqual([
      "programmes[0].request.user_agent: must be a string.",
    ]);
    expect(problems(withRequest('headers: { "X-Research": [a] }'))).toEqual([
      'programmes[0].request.headers: the value of "X-Research" must be a string.',
    ]);
  });

  test("rule 12: a key twice in one mapping is an error, at every level and however it is written", () => {
    expect(problems('version: 1\nversion: 1\nprogrammes:\n  - name: a\n    include: ["example.com"]')).toEqual([
      'A key appears more than once in the same mapping: "version" at line 2.',
    ]);
    // Every double key in the file is reported, each in its place. A key in quotes is the same key.
    expect(
      problems(
        'version: 1\nprogrammes:\n  - name: a\n    "name": b\n    include: ["example.com"]\n    include: ["example.org"]\n    request: { headers: { "X-A": "1", X-A: "2" } }',
      ),
    ).toEqual([
      'A key appears more than once in the same mapping: "name" at line 4.',
      'A key appears more than once in the same mapping: "include" at line 6.',
      'A key appears more than once in the same mapping: "X-A" at line 7.',
    ]);
    const twice = "A key appears more than once in the same mapping";
    expect(problems(withRequest("rate_limit: { concurrency: 1, concurrency: 2 }"))[0]).toContain(twice);
    expect(problems(withRequest('user_agent: "a"\n      user_agent: "b"'))[0]).toContain(twice);
    expect(
      problems(
        base('    include: ["example.com"]\n    request: { user_agent: "a" }\n    request: { user_agent: "b" }'),
      )[0],
    ).toContain(twice);
    // The first of the two is the one that is read on, so nothing later in the file hides behind the second.
    expect(problems(base('    include: ["example.com"]\n    include: ["example.com:8443"]'))).toEqual([
      'A key appears more than once in the same mapping: "include" at line 5.',
    ]);
    // The same key in two different mappings is fine.
    expect(
      problems(
        'version: 1\nprogrammes:\n  - name: a\n    include: ["example.com"]\n  - name: b\n    include: ["example.org"]',
      ),
    ).toEqual([]);
    // A key that is a list or a mapping is no key of this format.
    expect(problems('version: 1\n? [a, b]\n: c\nprogrammes:\n  - name: a\n    include: ["example.com"]')).toEqual([
      "top level: the key at line 2 is not a word. Keys are names, not lists or mappings.",
    ]);
    expect(problems('version: 1\n7: c\ntrue: d\nprogrammes:\n  - name: a\n    include: ["example.com"]')).toEqual([
      'top level: unknown key "7". Allowed: version, programmes.',
      'top level: unknown key "true". Allowed: version, programmes.',
    ]);
  });

  test("rules 12 and 22: a programme name has 1 to 100 printable characters, and no two are the same", () => {
    const file = (names: string[]): string =>
      [
        "version: 1",
        "programmes:",
        ...names.map((name, index) => `  - name: ${yq(name)}\n    include: ["h${index}.example.com"]`),
      ].join("\n");
    expect(problems(file(["a", "b", "a", "a"]))).toEqual([
      'programmes[2].name: "a" is already the name of programmes[0].',
      'programmes[3].name: "a" is already the name of programmes[0].',
    ]);
    // Names are compared without the white space around them, and otherwise as they are written.
    expect(problems(file(["alpha", " alpha", "alpha\t", "\u{a0}alpha\u{2003}"]))).toEqual([
      'programmes[1].name: "alpha" is already the name of programmes[0].',
      'programmes[2].name: "alpha" is already the name of programmes[0].',
      'programmes[3].name: "alpha" is already the name of programmes[0].',
    ]);
    expect(problems(file(["alpha", "Alpha", "al pha", "alpha."]))).toEqual([]);
    // The name that is kept is the one without the white space around it.
    expect(parseScope(file(["  Example programme 2026  "])).programmes[0]?.name).toBe("Example programme 2026");

    // White space is the list of rule 22 and nothing else. Each character of it is taken off either end, so
    // a name with it there is the same name, and a name of nothing else is empty.
    const white = [
      ...[0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680],
      ...Array.from({ length: 11 }, (_, index) => 0x2000 + index),
      ...[0x2028, 0x2029, 0x202f, 0x205f, 0x3000],
    ];
    expect(white).toHaveLength(25);
    for (const code of white) {
      const space = String.fromCodePoint(code);
      const where = `U+${code.toString(16)}`;
      expect(parseScope(file([`${space}abc${space}`])).programmes[0]?.name, where).toBe("abc");
      // Only the ends are taken off. Inside a name the character stays, and none but the plain space prints.
      const inside = problems(file([`${space}${space}a${space}b${space}`]));
      if (code === 0x20) expect(inside, where).toEqual([]);
      else expect(inside[0], where).toContain("programmes[0].name: has a character in it that does not print (");
      expect(problems(file(["abc", `${space}abc`, `abc${space}`])), where).toEqual([
        'programmes[1].name: "abc" is already the name of programmes[0].',
        'programmes[2].name: "abc" is already the name of programmes[0].',
      ]);
      expect(problems(file([`${space}${space}`])), where).toEqual([
        "programmes[0].name: is empty. A name has 1 to 100 printable characters.",
      ]);
    }
    const all = white.map((code) => String.fromCodePoint(code)).join("");
    expect(parseScope(file([`${all}abc${all}`])).programmes[0]?.name).toBe("abc");
    // Anything else stays in the name, at its edge too, and what does not print makes the name an error:
    // the separators U+001C to U+001F, which some software takes for white space, the byte order mark and
    // the other characters of no width, and the control characters.
    const stays = [
      ...[0x1c, 0x1d, 0x1e, 0x1f, 0xfeff, 0x200b, 0x200c, 0x200d, 0x2060, 0x180e],
      ...[0x00, 0x08, 0x0e, 0x1b, 0x7f, 0x80, 0x84, 0x86, 0x9f, 0xad, 0x061c, 0x200e, 0x202e],
    ];
    for (const code of stays) {
      const character = String.fromCodePoint(code);
      const where = `U+${code.toString(16)}`;
      for (const name of [`${character}abc`, `abc${character}`, ` ${character} abc `, `abc ${character}`, character]) {
        const found = problems(file([name]));
        expect(found, where).toHaveLength(1);
        expect(found[0], where).toContain("programmes[0].name: has a character in it that does not print (");
      }
      // Such a name is no second writing of the name without the character: it is refused for the character.
      const found = problems(file(["abc", `${character}abc`, `abc${character}`]));
      expect(found, where).toHaveLength(2);
      expect(found[0], where).toContain("programmes[1].name: has a character in it that does not print (");
      expect(found[1], where).toContain("programmes[2].name: has a character in it that does not print (");
    }

    // One to a hundred characters, counted as characters and not as the two halves some are stored in.
    expect(problems(file(["x".repeat(100)]))).toEqual([]);
    expect(problems(file(["\u{1f600}".repeat(100)]))).toEqual([]);
    expect(problems(file(["x".repeat(101)]))).toEqual([
      "programmes[0].name: is 101 characters long. A name has 1 to 100 printable characters.",
    ]);
    expect(problems(file([`  ${"x".repeat(100)}  `]))).toEqual([]);
    for (const blank of ["", "   ", "\t", "\u{a0}", " \u{2028} "]) {
      expect(problems(file([blank])), JSON.stringify(blank)).toEqual([
        "programmes[0].name: is empty. A name has 1 to 100 printable characters.",
      ]);
    }
    // Printable: no control or format character, nothing unassigned or for private use, no space but the plain one.
    for (const inside of [
      "\x07",
      "\x1b",
      "\x7f",
      "\x85",
      "\u{200b}",
      "\u{202e}",
      "\u{a0}",
      "\u{2028}",
      "\u{e000}",
      "\u{feff}",
    ]) {
      const found = problems(file([`a${inside}b`]));
      expect(found, JSON.stringify(inside)).toHaveLength(1);
      expect(found[0], JSON.stringify(inside)).toContain(
        "programmes[0].name: has a character in it that does not print (",
      );
      expect(found[0], JSON.stringify(inside)).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
    }
    for (const fine of [
      "Example programme 2026",
      "bücher & co.",
      "\u{65e5}\u{672c}\u{8a9e}",
      "a-b_c/d (e) #1",
      "\u{1f600} team",
    ]) {
      expect(problems(file([fine])), fine).toEqual([]);
    }
    // A name need not be in quotes when it is a plain word. A name of several words does (rule 19).
    expect(parseScope(named("example-programme")).programmes[0]?.name).toBe("example-programme");
    expect(parseScope(named('"Example programme 2026"')).programmes[0]?.name).toBe("Example programme 2026");
    expect(problems(named("Example programme 2026"))).toEqual([
      'programmes[0].name: must be in quotes: "Example programme 2026" is not a plain word. Without quotes a string starts with a letter and goes on with letters, digits, dots, hyphens and underscores.',
    ]);
    expect(problems('version: 1\nprogrammes:\n  - include: ["example.com"]')).toEqual([
      "programmes[0].name: missing. A name has 1 to 100 printable characters.",
    ]);
  });

  test("rule 21: anchors, aliases, tags and merge keys are not read", () => {
    expect(
      problems(
        'version: 1\nprogrammes:\n  - name: a\n    include: &hosts ["example.com"]\n  - name: b\n    include: *hosts',
      ),
    ).toEqual([
      "An anchor (&hosts) at line 4. Anchors are not read; write a value out where it is used.",
      'An alias (*hosts) at line 6. Aliases are not read. If this is an entry that starts with "*", put it in quotes.',
    ]);
    // An anchor that nothing uses is one too, on any kind of value and on a key.
    for (const line of ['include: &h ["example.com"]', 'include: [&h "example.com"]', '&k include: ["example.com"]']) {
      const found = problems(base(`    ${line}`));
      expect(found, line).toHaveLength(1);
      expect(found[0], line).toMatch(/^An anchor \(&[hk]\) at line 4\./);
    }
    // The usual way to meet an alias: an entry that starts with "*" and has no quotes.
    expect(problems(base("    include: [*.example.com]"))).toEqual([
      'An alias (*.example.com) at line 4. Aliases are not read. If this is an entry that starts with "*", put it in quotes.',
    ]);
    const bare = problems(base("    include: [*]"));
    expect(bare).toHaveLength(1);
    expect(bare[0]).toMatch(
      /^The file is not valid YAML: .* at line 4, column \d+\. Put entries that start with "\*" in quotes\.$/,
    );

    const tags: Array<[line: string, tag: string]> = [
      ['include: [!!str "example.com"]', "tag:yaml.org,2002:str"],
      ['include: !!seq ["example.com"]', "tag:yaml.org,2002:seq"],
      ['include: [!handle "example.com"]', "!handle"],
      ['include: [! "example.com"]', "!"],
      ['include: ["example.com"]\n    request: !!map { user_agent: "a/1" }', "tag:yaml.org,2002:map"],
      ['include: ["example.com"]\n    request: !!set { user_agent }', "tag:yaml.org,2002:set"],
      ['include: ["example.com"]\n    request: { rate_limit: { concurrency: !!int 4 } }', "tag:yaml.org,2002:int"],
      ["include: [!!binary ZXhhbXBsZS5jb20=]", "tag:yaml.org,2002:binary"],
      ['!!str include: ["example.com"]', "tag:yaml.org,2002:str"],
    ];
    for (const [line, tag] of tags) {
      const found = problems(base(`    ${line}`));
      expect(found, line).toHaveLength(1);
      expect(found[0], line).toMatch(/^A tag \(.*\) at line \d+\. Tags are not read; take it out\.$/);
      expect(found[0], line).toContain(`(${tag})`);
    }

    expect(
      problems(
        'version: 1\nprogrammes:\n  - name: a\n    include: ["example.com"]\n    <<: { exclude: ["status.example.com"] }',
      ),
    ).toEqual(["A merge key (<<) at line 5. Merge keys are not read; write the keys out."]);
    // In quotes it is an ordinary key, and an unknown one.
    expect(problems(base('    include: ["example.com"]\n    "<<": { exclude: [] }'))).toEqual([
      'programmes[0]: unknown key "<<". Allowed: name, include, exclude, request.',
    ]);
    // A long tag or anchor does not make a long message.
    const long = problems(
      base(`    include: [!${"t".repeat(5000)} "example.com", &${"a".repeat(5000)} "example.org"]`),
    );
    expect(long).toHaveLength(2);
    expect(Math.max(...long.map((problem) => problem.length))).toBeLessThan(200);
  });

  test("rule 21: the file is one YAML document", () => {
    const one = base('    include: ["example.com"]');
    expect(problems(`${one}\n---\nversion: 1\n`)).toEqual([
      "The file holds more than one YAML document. A scope file is a single document.",
    ]);
    expect(problems(`${one}\n...\nversion: 1\n`)).toEqual([
      "The file holds more than one YAML document. A scope file is a single document.",
    ]);
    // The marks around a single document are fine.
    expect(problems(`---\n${one}\n...\n`)).toEqual([]);
  });

  test("rule 22: the file is UTF-8 and at most 1 MiB", () => {
    expect(MAX_SCOPE_BYTES).toBe(1_048_576);
    const padded = (bytes: number, filler: string = "x"): string => {
      const file = base('    include: ["example.com"]\n# ');
      const room = bytes - new TextEncoder().encode(file).length;
      return file + filler.repeat(Math.floor(room / new TextEncoder().encode(filler).length));
    };
    const encode = (text: string): Uint8Array => new TextEncoder().encode(text);
    expect(encode(padded(1_048_576))).toHaveLength(1_048_576);
    expect(problems(padded(1_048_576))).toEqual([]);
    expect(parseScopeBytes(encode(padded(1_048_576))).programmes).toHaveLength(1);
    const tooLong = "The file is 1048577 bytes long. A scope file has at most 1048576 bytes (1 MiB).";
    expect(problems(padded(1_048_577))).toEqual([tooLong]);
    expect(() => parseScopeBytes(encode(padded(1_048_577)))).toThrow(tooLong);
    // The length is counted in bytes: half a million characters of three bytes each are too many.
    const wide = padded(1_500_000, "\u{20ac}");
    expect(wide.length).toBeLessThan(600_000);
    expect(problems(wide)).toEqual([
      `The file is ${encode(wide).length} bytes long. A scope file has at most 1048576 bytes (1 MiB).`,
    ]);
    expect(encode(wide).length).toBeGreaterThan(1_400_000);

    // Bytes that are not UTF-8 are refused. They are not read with a mark in their place.
    const latin1 = Uint8Array.from([...encode(base('    include: ["b')), 0xfc, ...encode('cher.example"]')]);
    expect(() => parseScopeBytes(latin1)).toThrow("The file is not UTF-8 text.");
    expect(() => parseScopeBytes(Uint8Array.from([0xff, 0xfe, 0x76, 0x00]))).toThrow("The file is not UTF-8 text.");
    expect(() => parseScopeBytes(Uint8Array.from([...encode("version: 1\n# "), 0xc3]))).toThrow(
      "The file is not UTF-8 text.",
    );
    // Half of a pair of characters on its own cannot be written as UTF-8 either.
    expect(problems(base('    include: ["example.com"]\n# \u{d83d}'))).toEqual(["The file is not UTF-8 text."]);
    // A byte order mark at the start is part of UTF-8, and line ends of either kind are fine.
    const marked = Uint8Array.from([0xef, 0xbb, 0xbf, ...encode(base('    include: ["example.com"]'))]);
    expect(parseScopeBytes(marked).programmes).toHaveLength(1);
    expect(problems(base('    include: ["example.com"]\n').replaceAll("\n", "\r\n"))).toEqual([]);
  });

  test("rule 25: no control character but tabs and line ends, and no line or paragraph separator", () => {
    const told = (code: number, line: number): string =>
      `The file has the character U+${code.toString(16).toUpperCase().padStart(4, "0")} in it, at line ${line}. Besides tabs and line ends, a scope file holds no control character and no line or paragraph separator, in comments either.`;
    const one = base('    include: ["example.com"]');
    for (const code of [0x00, 0x01, 0x07, 0x08, 0x0b, 0x0c, 0x0e, 0x1b, 0x1f, 0x7f, 0x80, 0x85, 0x9f, 0x2028, 0x2029]) {
      const character = String.fromCodePoint(code);
      const places: Array<[file: string, line: number]> = [
        [`# a note${character}\n${one}`, 1],
        [`${one} # a note ${character} with it`, 4],
        [base(`    include: ["exam${character}ple.com"]`), 4],
        [`version: 1\nprogrammes:\n  - name: "a${character}b"\n    include: ["example.com"]`, 3],
        [withRequest(`user_agent: "tool/1.0${character}"`), 6],
        [`${one}\n${character}`, 5],
        [`${character}${one}`, 1],
      ];
      for (const [file, line] of places) {
        const where = `U+${code.toString(16)} at line ${line}`;
        expect(problems(file), where).toEqual([told(code, line)]);
        expect(() => parseScopeBytes(new TextEncoder().encode(file)), where).toThrow(told(code, line));
      }
    }
    // The first one is named, and it is the only problem, however many there are.
    expect(problems(`# \x01\n# \x02\n${"\0".repeat(5000)}`)).toEqual([told(1, 1)]);
    // Lines are counted by any of the three line ends.
    expect(problems("version: 1\r\nprogrammes:\r  - name: a\n# \x85")).toEqual([told(0x85, 4)]);

    // A carriage return ends a line, with or without a line feed after it, as YAML has it.
    const plain = parseScope(one).programmes;
    for (const end of ["\r\n", "\r"]) {
      expect(parseScope(`${one}\n`.replaceAll("\n", end)).programmes, JSON.stringify(end)).toEqual(plain);
      expect(parseScope(`# a note${end}${one}${end}# and one more${end}`).programmes, JSON.stringify(end)).toEqual(
        plain,
      );
    }
    // So a note ends there too, and the key on the next line counts.
    const hidden = parseScope(
      'version: 1\nprogrammes:\n  - name: a\n    include: ["*.example.com"] # a note\r    exclude: ["status.example.com"]\n',
    );
    expect(hidden.programmes[0]?.exclude).toEqual([{ kind: "host", host: "status.example.com" }]);
    expect(hidden.match("status.example.com")).toBeNull();
    expect(hidden.match("www.example.com")?.name).toBe("a");
    // A string with one in it runs over two lines, and the place of a mistake counts it as a line end.
    expect(problems(named('"a\r      b"'))).toEqual([
      "programmes[0].name: runs over more than one line. Write it on one line.",
    ]);
    expect(problems(named('"a\rb"'))[0]).toMatch(/^The file is not valid YAML: .* at line 3, column \d+\.$/);
    expect(problems('version: 1\rprogrammes:\r  - name: a\r    include: ["example.com"]\r    excludes: []\r')).toEqual([
      'programmes[0]: unknown key "excludes". Allowed: name, include, exclude, request.',
    ]);
    expect(problems("version: 1\rprogrammes:\r  - name: &x a\r")).toEqual([
      "An anchor (&x) at line 3. Anchors are not read; write a value out where it is used.",
    ]);

    // Line ends of either kind are fine, a tab in a note or in quotes is, and so is every character that is
    // neither kind of thing.
    const fine = [
      `${one} # a note with a tab\tin it`,
      `${one}\n    request: { user_agent: "tool/1.0\tand a tab" }`,
      `${one}\n`.replaceAll("\n", "\r\n"),
      `${one} # caf\u{e9} \u{a0}\u{ad}\u{200b}\u{202e}\u{3000}\u{fffd}\u{1f600}`,
    ];
    for (const file of fine) expect(problems(file), JSON.stringify(file)).toEqual([]);
    // Written as an escape in double quotes, such a character is not in the file. It is judged where it arrives.
    expect(problems(named('"a\\x85b"'))).toEqual([
      'programmes[0].name: has a character in it that does not print ("\\u{85}"). A name has 1 to 100 printable characters.',
    ]);
    expect(problems(`${one} # the text \\x85 and \\u2028 in a note`)).toEqual([]);
    // A byte order mark is accepted at the very start, and there it is no part of the first key.
    expect(problems(`\u{feff}${one}`)).toEqual([]);
    const marked = Uint8Array.from([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(one)]);
    expect(parseScopeBytes(marked).programmes).toHaveLength(1);
    // Inside a comment one is ignored, like any other character of a comment.
    expect(problems(`${one}\n# \u{feff}\n`)).toEqual([]);
    expect(problems(`# \u{feff} a note\n${one} # and \u{feff} one more`)).toEqual([]);
  });

  test("rule 26: a tab stands inside a quoted string or inside a comment, and nowhere else", () => {
    const told = (line: number): string =>
      `The file has a tab at line ${line} that is not inside a quoted string or a comment. A tab may stand there and nowhere else.`;
    const one = base('    include: ["example.com"]');
    const stray: Array<[file: string, line: number]> = [
      // After a value, between a key and its value, in front of a comment.
      ['version: 1\nprogrammes:\n  - name: a\t\n    include: ["example.com"]\n', 3],
      ['version: 1\nprogrammes:\n  - name:\ta\n    include: ["example.com"]\n', 3],
      ['version: 1\nprogrammes:\n  - name: a\t# c\n    include: ["example.com"]\n', 3],
      ['version:\t1\nprogrammes:\n  - name: a\n    include: ["example.com"]\n', 1],
      [named('"a"\t'), 3],
      [named("'a'\t"), 3],
      [named("a\tb"), 3],
      [`${one}\t`, 4],
      [withRequest("rate_limit: { requests_per_second:\t2 }"), 6],
      // On a line of its own, alone, among spaces or in front of a comment.
      [`${one}\n\t\n`, 5],
      [`${one}\n\t# c\n`, 5],
      [`${one}\n    request: {}\n \t \n`, 6],
      [`\t\n${one}`, 1],
      // In a list or a mapping in brackets.
      [base('    include: [\t"example.com"]'), 4],
      [base('    include: ["example.com",\t"a.example"]'), 4],
      [base('    include: ["example.com"\t]'), 4],
      [base('    include:\t["example.com"]'), 4],
      [base('    include:\n      -\t"example.com"'), 5],
      [withRequest('headers: {\t"X-Research": "v" }'), 6],
      [withRequest('headers: { "X-Research":\t"v" }'), 6],
      // Around the document.
      [`%YAML\t1.2\n---\n${one}`, 1],
      [`---\t\n${one}`, 1],
      [`${one}\n...\t\n`, 5],
    ];
    for (const [file, line] of stray) {
      expect(problems(file), JSON.stringify(file)).toEqual([told(line)]);
      expect(() => parseScopeBytes(new TextEncoder().encode(file)), JSON.stringify(file)).toThrow(told(line));
    }
    // The first one is named, and it is the only problem, whatever else is wrong with the file.
    expect(problems('version:\t2\nprogrammes:\n  - name: a\t\n    include: ["example.com:80"]\n')).toEqual([told(1)]);
    // Lines are counted by any of the three line ends.
    expect(problems('version: 1\r\nprogrammes:\r  - name: a\t\r\n    include: ["example.com"]\r\n')).toEqual([told(3)]);
    // Where YAML has its own word for a tab, the file is refused in the words of YAML.
    expect(problems('version: 1\nprogrammes:\n  - name: a\n\t  include: ["example.com"]')).toEqual([
      "The file is not valid YAML: Tabs are not allowed as indentation at line 4, column 1.",
    ]);

    // Inside a comment and inside quotes of either kind a tab may stand.
    const fine = [
      `${one} # a note with a tab\tin it`,
      `#\ta note\n${one}`,
      `${one}\n    # a note\t\n`,
      `${one}\n    request: { user_agent: "tool/1.0\tand a tab" }`,
      `${one}\n    request: { user_agent: 'tool/1.0\tand a tab' }`,
      withRequest('headers: { "X-Research": "a\tb" }'),
      `%YAML 1.2 # a note\twith a tab\n---\n${one}`,
    ];
    for (const file of fine) expect(problems(file), JSON.stringify(file)).toEqual([]);
    expect(parseScope(withRequest('user_agent: "a\tb"')).programmes[0]?.request.userAgent).toBe("a\tb");
    // In quotes a tab is part of the value, and is judged by the rule for that value.
    expect(parseScope(named('"a\t"')).programmes[0]?.name).toBe("a");
    expect(problems(named('"a\tb"'))).toEqual([
      'programmes[0].name: has a character in it that does not print ("\\t"). A name has 1 to 100 printable characters.',
    ]);
    expect(problems(base('    include: ["example\t.com"]'))).toEqual([
      'programmes[0].include[0]: "example\\t.com" contains white space. Entries are bare hosts, wildcards, IP addresses or ranges.',
    ]);
    expect(problems(withRequest('headers: { "X\tA": "v" }'))).toEqual([
      'programmes[0].request.headers: "X\\tA" is not a valid header name.',
    ]);
    expect(problems(withRequest('user_agent: "a\t"'))[0]).toContain(
      "user_agent: begins or ends with a space or a tab.",
    );
  });

  test("rule 26: a comment starts at the beginning of a line or after a space", () => {
    const one = base('    include: ["example.com"]');
    const fine = [
      `# c\n${one}`,
      `${one} # c`,
      `${one} #c`,
      `${one}  # c`,
      `${one}\n    # c`,
      `${one}\n#`,
      named("a #c"),
      named('"a" # c'),
      base('    include: ["example.com", # c\n      "a.example"]'),
      base('    include: [ # c\n      "example.com"]'),
      base('    include: # c\n      - "example.com"'),
      base('    include:\n      - # c\n        "example.com"'),
      'version: 1 # c\nprogrammes: # c\n  - name: a # c\n    include: ["example.com"] # c',
    ];
    for (const file of fine) expect(problems(file), JSON.stringify(file)).toEqual([]);
    expect(parseScope(named("a #c")).programmes[0]?.name).toBe("a");
    // In quotes a "#" is part of the value.
    expect(parseScope(named('"a#c"')).programmes[0]?.name).toBe("a#c");
    expect(parseScope(named("'a #c'")).programmes[0]?.name).toBe("a #c");

    // Directly after a value in quotes, a bracket, a brace, a comma or a colon it is an error.
    const glued: Array<[file: string, line: number]> = [
      [`${one}# c`, 4],
      [named('"a"#c'), 3],
      [named("'a'#c"), 3],
      [`${one}\n    request: {}#c`, 5],
      [base('    include: ["example.com",# c\n      "a.example"]'), 4],
      [base('    include: [# c\n      "example.com"]'), 4],
      [`${one}\n    request: {# c\n      user_agent: "a" }`, 5],
      [base('    include: ["example.com"#c\n    ]'), 4],
      ['{"version": 1, "programmes": [{"name":# c\n "a", "include": ["example.com"]}]}', 1],
    ];
    for (const [file, line] of glued) {
      const found = problems(file);
      expect(found, JSON.stringify(file)).toHaveLength(1);
      expect(found[0], JSON.stringify(file)).toMatch(
        new RegExp(
          `^The file is not valid YAML: Comments must be separated from other tokens by white space characters at line ${line}, column \\d+\\.$`,
        ),
      );
    }
    // Directly after a word without quotes it is part of the word, which is then no plain word (rule 19),
    // and after the number of the version it makes something that is no number (rule 20).
    expect(problems(named("a#c"))).toEqual([
      'programmes[0].name: must be in quotes: "a#c" is not a plain word. Without quotes a string starts with a letter and goes on with letters, digits, dots, hyphens and underscores.',
    ]);
    expect(problems('version: 1#c\nprogrammes:\n  - name: a\n    include: ["example.com"]')).toEqual([
      "version: 1#c is not supported. This tool reads version 1, written as the plain number 1.",
    ]);
    expect(problems(base('    include:# c\n      - "example.com"')).length).toBeGreaterThan(0);
  });
});

describe("the request block, rules 7, 13, 14, 16, 17 and 20", () => {
  const owned = "is refused because the HTTP client owns it, or it changes how the connection behaves.";

  test("rule 7: a header by which proxies say where a request came from or should go is refused, in any case", () => {
    const refused = [
      // The single names.
      ...["Via", "Forwarded", "X-Host", "X-Original-Host", "X-HTTP-Host-Override", "X-Original-URL", "X-Rewrite-URL"],
      ...["X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"],
      // Every name with "forwarded" in it.
      ...["X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Server"],
      ...["X-Forwarded", "Forwarded-For", "X-My-Forwarded-Thing", "XForwardedFor", "Forwardedx", "unforwarded"],
      // Every name that ends in "-ip", "-addr" or "clientip".
      ...["X-Real-IP", "X-Originating-IP", "X-Client-IP", "X-Remote-IP", "True-Client-IP", "CF-Connecting-IP"],
      ...["X-Edge-Client-IP", "X-Cluster-Client-IP", "X-ProxyUser-Ip", "X-IP", "-ip"],
      ...["X-Remote-Addr", "X-Custom-Addr", "-addr", "X-ClientIP", "ClientIP", "X_clientip"],
    ];
    for (const header of refused) {
      for (const name of [header, header.toLowerCase(), header.toUpperCase()]) {
        expect(problems(withRequest(`headers: { "${name}": "x" }`)), name).toEqual([
          `programmes[0].request.headers: "${name}" is refused because it spoofs the origin or identity of a request.`,
        ]);
      }
    }
    // A name that only resembles one of them is a header like any other.
    const fine = [
      ...["X-Zip", "X-Membership", "X-Hostname", "X-Bug-Bounty", "X-Address", "IP", "Addr", "X_ip", "Xip", "X-Ipv4"],
      ...["X-Addr-Book", "X-Client-IP-Note", "X-Via", "Via-X", "X-Host-Id", "X-Original-Hostname", "X-HTTP-Methods"],
      ...["X-Rewrite-URLs", "X-Forward", "X-Forwarding", "X-Clientip-Id", "X-Original-URL-Note", "Client-Id"],
    ];
    const file = withRequest(`headers: { ${fine.map((name) => `"${name}": "v"`).join(", ")} }`);
    expect(problems(file)).toEqual([]);
    expect(Object.keys(parseScope(file).programmes[0]?.request.headers ?? {})).toEqual(fine);
  });

  test("rule 13: headers that the HTTP client owns or that change the connection are refused, in any case", () => {
    const headers = [
      ...["Host", "Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive", "Upgrade"],
      ...["TE", "Trailer", "Expect", "Proxy-Authorization", "Proxy-Connection"],
    ];
    for (const header of headers) {
      for (const name of [header, header.toLowerCase(), header.toUpperCase()]) {
        expect(problems(withRequest(`headers: { "${name}": "x" }`)), name).toEqual([
          `programmes[0].request.headers: "${name}" ${owned}`,
        ]);
      }
    }
    // The refusal is for the name, whatever else may be wrong with the header.
    expect(problems(withRequest('headers: { "Host": 7 }'))).toEqual([`programmes[0].request.headers: "Host" ${owned}`]);
  });

  test("rule 13: header names are HTTP tokens", () => {
    for (const name of [
      "X Research",
      "X:Research",
      "X/Research",
      "(X)",
      "X@Research",
      "Ünicode",
      "",
      "X\x07",
      "X\u{200b}",
    ]) {
      const found = problems(withRequest(`headers: { ${JSON.stringify(name)}: "a" }`));
      expect(found, JSON.stringify(name)).toHaveLength(1);
      expect(found[0], JSON.stringify(name)).toMatch(
        /^programmes\[0\]\.request\.headers: ".*" is not a valid header name\.$/,
      );
      expect(found[0], JSON.stringify(name)).not.toMatch(/[\p{Cc}\p{Cf}]/u);
    }
    for (const name of [
      "X-Research",
      "x_research",
      "X.Research",
      "Accept-Language",
      "X-1",
      "!#$%&'*+.^_|~",
      "Cookie",
    ]) {
      expect(problems(withRequest(`headers: { ${JSON.stringify(name)}: "a" }`)), name).toEqual([]);
    }
    // Without quotes a header name is a plain word like any other string (rule 19).
    const plain = parseScope(
      withRequest('headers:\n        X-Research: "a"\n        x_research.v2: "b"\n        Cookie: "c"'),
    );
    expect(Object.keys(plain.programmes[0]?.request.headers ?? {})).toEqual(["X-Research", "x_research.v2", "Cookie"]);
    expect(
      problems(withRequest('headers:\n        yes: "v"\n        123: "v"\n        _a: "v"\n        X-Ok: "v"')),
    ).toEqual([
      'programmes[0].request.headers: the header name "yes" must be in quotes: "yes" is a word that YAML may read as something other than a string.',
      'programmes[0].request.headers: the header name "123" must be in quotes: "123" is not a plain word. Without quotes a string starts with a letter and goes on with letters, digits, dots, hyphens and underscores.',
      'programmes[0].request.headers: the header name "_a" must be in quotes: "_a" is not a plain word. Without quotes a string starts with a letter and goes on with letters, digits, dots, hyphens and underscores.',
    ]);
    expect(problems(withRequest('headers: { "yes": "v", "123": "v", "_a": "v", ' + "'null': \"v\" }"))).toEqual([]);
    // Any token is a name, the ones that are special to a programming language included.
    const scope = parseScope(withRequest('headers: { "__proto__": "p", "constructor": "c", "toString": "t" }'));
    expect(Object.entries(scope.programmes[0]?.request.headers ?? {})).toEqual([
      ["__proto__", "p"],
      ["constructor", "c"],
      ["toString", "t"],
    ]);
    const none = parseScope(base('    include: ["example.com"]')).programmes[0]?.request.headers ?? {};
    expect(Object.keys(none)).toEqual([]);
    expect(none["constructor"]).toBeUndefined();
    // Elsewhere such a name is an unknown key like any other, and it changes nothing about the file.
    expect(problems('__proto__: { version: 1 }\nprogrammes:\n  - name: a\n    include: ["example.com"]')).toEqual([
      'top level: unknown key "__proto__". Allowed: version, programmes.',
      "version: missing. This tool reads version 1.",
    ]);
    expect(problems(base('    include: ["example.com"]\n    __proto__: { exclude: ["example.com"] }'))).toEqual([
      'programmes[0]: unknown key "__proto__". Allowed: name, include, exclude, request.',
    ]);
  });

  test("rule 17: two header names that differ only in case are one header twice", () => {
    expect(problems(withRequest('headers: { "X-A": "1", "x-a": "2" }'))).toEqual([
      'programmes[0].request.headers: "x-a" and "X-A" are the same header. Names differ in more than case.',
    ]);
    expect(problems(withRequest('headers: { "X-A": "1", "X-B": "2", "x-b": "3", "X-a": "4" }'))).toEqual([
      'programmes[0].request.headers: "x-b" and "X-B" are the same header. Names differ in more than case.',
      'programmes[0].request.headers: "X-a" and "X-A" are the same header. Names differ in more than case.',
    ]);
    expect(problems(withRequest('headers: { "X-A": "1", "X-B": "2", "X-AB": "3" }'))).toEqual([]);
    // Each programme has its own headers.
    expect(
      problems(
        'version: 1\nprogrammes:\n  - name: a\n    include: ["example.com"]\n    request: { headers: { "X-A": "1" } }\n  - name: b\n    include: ["example.org"]\n    request: { headers: { "x-a": "2" } }',
      ),
    ).toEqual([]);
  });

  test("rule 16: a header value and the user agent are one line of printable ASCII, with tabs inside", () => {
    const line = "It is one line of printable ASCII characters, with tabs allowed inside.";
    const wrong: Array<[yaml: string, reason: string]> = [
      ['"a\\nb"', `has a line break in it. ${line}`],
      ['"a\\r\\nX-Evil: 1"', `has a line break in it. ${line}`],
      ['"a\\rb"', `has a line break in it. ${line}`],
      ['"handle\\n"', `has a line break in it. ${line}`],
      ['"a\\0b"', `has a control character in it ("\\u0000"). ${line}`],
      ['"a\\x01b"', `has a control character in it ("\\u0001"). ${line}`],
      ['"a\\x1bb"', `has a control character in it ("\\u001b"). ${line}`],
      ['"a\\x7Fb"', `has a control character in it ("\\u{7f}"). ${line}`],
      ['"caf\\xE9"', `has "é" in it, which is not an ASCII character. ${line}`],
      ['"日本"', `has "日" in it, which is not an ASCII character. ${line}`],
      ['"a\\x85b"', `has "\\u{85}" in it, which is not an ASCII character. ${line}`],
      ['"a\u{a0}b"', `has "\\u{a0}" in it, which is not an ASCII character. ${line}`],
      ['"a\\u2028b"', `has "\\u{2028}" in it, which is not an ASCII character. ${line}`],
      ['""', `is empty. ${line}`],
      ["''", `is empty. ${line}`],
      ['" a"', `begins or ends with a space or a tab. ${line}`],
      ['"a "', `begins or ends with a space or a tab. ${line}`],
      ['"\\ta"', `begins or ends with a space or a tab. ${line}`],
      ['"a\\t"', `begins or ends with a space or a tab. ${line}`],
      ['"   "', `begins or ends with a space or a tab. ${line}`],
      // How the value is written comes first (rule 19): in quotes or as a plain word, on one line, and not as a block.
      [
        "tool/1.0",
        'must be in quotes: "tool/1.0" is not a plain word. Without quotes a string starts with a letter and goes on with letters, digits, dots, hyphens and underscores.',
      ],
      [
        "a b",
        'must be in quotes: "a b" is not a plain word. Without quotes a string starts with a letter and goes on with letters, digits, dots, hyphens and underscores.',
      ],
      [
        "7",
        'must be in quotes: "7" is not a plain word. Without quotes a string starts with a letter and goes on with letters, digits, dots, hyphens and underscores.',
      ],
      ["on", 'must be in quotes: "on" is a word that YAML may read as something other than a string.'],
      ['"a\n          b"', "runs over more than one line. Write it on one line."],
      ["|\n          handle", 'is written as a block, after "|" or ">". Write it on one line, in quotes.'],
      ["|-\n          handle", 'is written as a block, after "|" or ">". Write it on one line, in quotes.'],
      [">-\n          handle", 'is written as a block, after "|" or ">". Write it on one line, in quotes.'],
    ];
    for (const [yaml, reason] of wrong) {
      expect(problems(withRequest(`headers:\n        X-Research: ${yaml}`)), yaml).toEqual([
        `programmes[0].request.headers: the value of "X-Research" ${reason}`,
      ]);
      expect(problems(withRequest(`user_agent: ${yaml}`)), yaml).toEqual([
        `programmes[0].request.user_agent: ${reason}`,
      ]);
    }
    const fine = [
      '"a\\tb"',
      '"tool/1.0 (+https://example.org/contact; research)"',
      '"handle_01; team=red, id=7"',
      '"a  b"',
      '"~"',
      '"yes"',
      '"7"',
      "'it''s'",
      "handle",
      "tool-1.0_x",
      `"${" !#$%&'()*+,-./0123456789:;<=>?@ABCXYZ[]^_abcxyz{|}~".trim()}"`,
    ];
    for (const yaml of fine) {
      expect(problems(withRequest(`user_agent: ${yaml}`)), yaml).toEqual([]);
      expect(problems(withRequest(`headers:\n        X-Research: ${yaml}`)), yaml).toEqual([]);
    }
    const scope = parseScope(
      withRequest(
        'user_agent: "tool/1.0 (+contact)"\n      headers: { "X-Research": "a\\tb", "X-Plain": handle, "X-Single": \'it\'\'s\' }',
      ),
    );
    expect(scope.programmes[0]?.request).toMatchObject({
      userAgent: "tool/1.0 (+contact)",
      headers: { "X-Research": "a\tb", "X-Plain": "handle", "X-Single": "it's" },
    });
  });

  test("rules 14 and 20: numbers are written plainly, and within bounds", () => {
    const limits = (text: string) => parseScope(withRequest(`rate_limit: ${text}`)).programmes[0]?.request;
    expect(limits("{ requests_per_second: 0.5, concurrency: 1 }")).toMatchObject({
      requestsPerSecond: 0.5,
      concurrency: 1,
    });
    expect(limits("{ requests_per_second: 25 }")).toMatchObject({ requestsPerSecond: 25, concurrency: 4 });
    expect(limits("{ concurrency: 16 }")).toMatchObject({ requestsPerSecond: 2, concurrency: 16 });
    expect(limits("{}")).toMatchObject({ requestsPerSecond: 2, concurrency: 4 });
    // A rate has up to four digits, up to three more after a point, and is above 0 and at most 1000.
    const rates: Array<[string, number]> = [
      ["1", 1],
      ["2.5", 2.5],
      ["2.50", 2.5],
      ["10.0", 10],
      ["0.001", 0.001],
      ["0.010", 0.01],
      ["0.5", 0.5],
      ["999.999", 999.999],
      ["1000", 1000],
      ["1000.0", 1000],
      ["1000.000", 1000],
    ];
    for (const [text, value] of rates) {
      expect(limits(`{ requests_per_second: ${text} }`)?.requestsPerSecond, text).toBe(value);
    }
    // The number of requests in flight has up to four digits and is 1 to 1000.
    for (const text of ["1", "2", "10", "999", "1000"]) {
      expect(limits(`{ concurrency: ${text} }`)?.concurrency, text).toBe(Number(text));
    }

    const rate =
      "programmes[0].request.rate_limit.requests_per_second: must be a number above 0 and up to 1000, in plain digits without quotes, with at most three digits after the point, such as 2 or 0.5.";
    const whole =
      "programmes[0].request.rate_limit.concurrency: must be a whole number from 1 to 1000, in plain digits without quotes, such as 4.";
    const never = [
      "-1",
      "+2",
      "1e1",
      "1E1",
      "010",
      "00",
      "1_0",
      "0x10",
      "0o10",
      "0b1",
      "1:30",
      ".inf",
      "-.inf",
      ".nan",
      '"2"',
      "'2'",
    ];
    // Too large, in a few digits or in hundreds of them: none of these is read as the largest number there is.
    const tooLarge = ["1001", "9999", "10000", "99999999999999999999", "9".repeat(400), `1${"0".repeat(400)}`];
    const neither = [...never, ...tooLarge, "true", "~", "null", "[2]", "{}", "two", "2 3", "2,5", "|\n          2"];
    const noRate = ["0", "0.0", "0.00", "0.000", "-0.5", ".5", "2.", "1.2.3", "0.5e1", "0.0001", "1.2345", "1000.001"];
    for (const value of [...neither, ...noRate, "1001.0", "10000.5", `0.${"0".repeat(400)}1`, `${"9".repeat(400)}.5`]) {
      expect(problems(withRequest(`rate_limit:\n        requests_per_second: ${value}`)), value).toEqual([rate]);
    }
    for (const value of [...neither, "0", "4.0", "3.0", "2.5", "0.5", "04", "4.", "1000.0"]) {
      expect(problems(withRequest(`rate_limit:\n        concurrency: ${value}`)), value).toEqual([whole]);
    }
    const version = (value: string): string[] =>
      problems(`version: ${value}\nprogrammes:\n  - name: a\n    include: ["example.com"]`);
    expect(version("1")).toEqual([]);
    const versions: Array<[string, string]> = [
      ["2", "2"],
      ["0", "0"],
      ["1.0", "1.0"],
      ["01", "01"],
      ["+1", "+1"],
      ["0x1", "0x1"],
      ["1e0", "1e0"],
      ["true", "true"],
      ["~", "~"],
      ['"1"', '"1"'],
      ["'1'", '"1"'],
      ["[1]", "a list"],
      ["{ major: 1 }", "a mapping"],
    ];
    for (const [value, shown] of versions) {
      expect(version(value), value).toEqual([
        `version: ${shown} is not supported. This tool reads version 1, written as the plain number 1.`,
      ]);
    }
    expect(problems('programmes:\n  - name: a\n    include: ["example.com"]')).toEqual([
      "version: missing. This tool reads version 1.",
    ]);
  });
});

describe("strings, rule 19", () => {
  const notPlain =
    "is not a plain word. Without quotes a string starts with a letter and goes on with letters, digits, dots, hyphens and underscores.";
  /** Every way to write a word in capitals and small letters. */
  const capitalisations = (word: string): string[] =>
    [...word].reduce<string[]>(
      (all, letter) => all.flatMap((start) => [start + letter.toLowerCase(), start + letter.toUpperCase()]),
      [""],
    );
  const RESERVED = ["y", "n", "yes", "no", "on", "off", "true", "false", "null"].flatMap(capitalisations);

  // Words that need no quotes: a letter, then letters, digits, dots, hyphens and underscores.
  const PLAIN = [
    "handle",
    "A",
    "z",
    "name-1",
    "v1.2.3",
    "a1",
    "e3",
    "example_programme-2.v1",
    "a-",
    "a.",
    "a_",
    "a..b",
    "a--b",
    "a__b",
    "Z9",
    "xn--bcher-kva",
    // Words that only begin like one of the nine, or hold one.
    "yes-no",
    "nulls",
    "truthy",
    "No.",
    "on_",
    "offline",
    "ye",
    "tru",
    "nul",
    "y1",
    "n-",
    "TRUE.",
    "Null0",
    "yess",
    "o",
    "x.yes",
    "false-",
  ];

  // Everything else is written in quotes.
  const NEEDS_QUOTES = [
    // Numbers, dates and addresses, in any notation.
    ...["0", "7", "123", "-1", "+1", "010", "1_000", "0x10", "0o7", "+0o7", "0b101", "1:30", "0:30", "190:20:30"],
    ...["1.5", "1.", ".5", "1e3", ".inf", "-.Inf", ".NaN", "2026-01-01", "2026-1-1", "2001-12-14t21:59:43.10-05:00"],
    ...["1.2.3", "198.51.100.7", "192.0.2.1", "192.0.2.0/28", "2001:db8::1", "::1", "1a", "12ab", "0x", "09_", "08_9"],
    // Words that begin with something other than a letter.
    ...["_", "_a", "-a", "--", ".", "..", ".a", "+", "=", "~", "<<", "?a"],
    // Words with a space, or with punctuation other than dots, hyphens and underscores.
    ...["a b", "a  b", "two words here", "tool/1.0", "a,b", "a#b", "a:b", "a@b", "a+b", "a=b", "a(b)", "a;b", "a!b"],
    ...["a$b", "a%b", "a&b", "a*b", "a?b", "a^b", "a|b", "a~b", "a<b", "a>b", "a'b", 'a"b', "a\\b", "a[b]", "a{b}"],
    // Letters and digits that are not ASCII.
    ...["é", "éa", "aé", "naïve", "日本", "\u{ff21}", "\u{430}", "a\u{ff11}", "a\u{a0}b", "a\u{200b}b"],
  ];

  test("the nine words that YAML may read as something else need quotes, in any capitalisation", () => {
    expect(RESERVED).toHaveLength(92);
    expect(new Set(RESERVED).size).toBe(92);
    for (const word of RESERVED) {
      const told = `must be in quotes: "${word}" is a word that YAML may read as something other than a string.`;
      expect(problems(named(word)), word).toEqual([`programmes[0].name: ${told}`]);
      expect(problems(base(`    include:\n      - ${word}`)), word).toEqual([`programmes[0].include[0]: ${told}`]);
      expect(problems(base(`    include: ["example.com"]\n    exclude: [${word}]`)), word).toEqual([
        `programmes[0].exclude[0]: ${told}`,
      ]);
      expect(problems(withRequest(`user_agent: ${word}`)), word).toEqual([`programmes[0].request.user_agent: ${told}`]);
      expect(problems(withRequest(`headers:\n        X-Research: ${word}`)), word).toEqual([
        `programmes[0].request.headers: the value of "X-Research" ${told}`,
      ]);
      expect(problems(withRequest(`headers:\n        ${word}: "v"`)), word).toEqual([
        `programmes[0].request.headers: the header name "${word}" ${told}`,
      ]);
    }
  });

  test("in quotes the same words are strings", () => {
    for (const word of RESERVED) {
      for (const inQuotes of [`"${word}"`, `'${word}'`]) {
        const scope = parseScope(
          `version: 1\nprogrammes:\n  - name: ${inQuotes}\n    include: [${inQuotes}]\n    request:\n      user_agent: ${inQuotes}\n      headers: { ${inQuotes}: ${inQuotes} }`,
        );
        expect(scope.programmes[0]?.name, word).toBe(word);
        // As an entry such a word is a host name of one label.
        expect(scope.programmes[0]?.include, word).toEqual([{ kind: "host", host: word.toLowerCase() }]);
        expect(scope.programmes[0]?.request.userAgent, word).toBe(word);
        expect(Object.entries(scope.programmes[0]?.request.headers ?? {}), word).toEqual([[word, word]]);
      }
    }
  });

  test("a plain word needs no quotes", () => {
    for (const word of PLAIN) {
      const scope = parseScope(
        `version: 1\nprogrammes:\n  - name: ${word}\n    include: ["example.com"]\n    request:\n      user_agent: ${word}\n      headers:\n        ${word}: ${word}`,
      );
      expect(scope.programmes[0]?.name, word).toBe(word);
      expect(scope.programmes[0]?.request.userAgent, word).toBe(word);
      expect(Object.entries(scope.programmes[0]?.request.headers ?? {}), word).toEqual([[word, word]]);
    }
    const scope = parseScope(
      'version: 1\nprogrammes:\n  - name: example-programme\n    include: [example.com, api.example.org, localhost, a_b.example.com, xn--bcher-kva.example, Example.NET., "*.example.com"]\n    exclude: [status.example.com]\n    request:\n      headers: { X-Research: handle_01 }',
    );
    expect(scope.programmes[0]?.name).toBe("example-programme");
    expect(scope.programmes[0]?.include).toEqual([
      { kind: "host", host: "example.com" },
      { kind: "host", host: "api.example.org" },
      { kind: "host", host: "localhost" },
      { kind: "host", host: "a_b.example.com" },
      { kind: "host", host: "xn--bcher-kva.example" },
      { kind: "host", host: "example.net" },
      { kind: "wildcard", suffix: "example.com" },
    ]);
    expect(scope.programmes[0]?.request.headers).toEqual({ "X-Research": "handle_01" });
    expect(scope.match("www.example.com")?.name).toBe("example-programme");
    expect(scope.match("status.example.com")).toBeNull();
  });

  test("everything else is written in quotes", () => {
    const told =
      /^must be in quotes: ".*" is not a plain word\. Without quotes a string starts with a letter and goes on with letters, digits, dots, hyphens and underscores\.$/;
    for (const word of NEEDS_QUOTES) {
      const places: Array<[file: string, place: string]> = [
        [named(word), "programmes[0].name: "],
        [base(`    include:\n      - ${word}`), "programmes[0].include[0]: "],
        [withRequest(`user_agent: ${word}`), "programmes[0].request.user_agent: "],
        [
          withRequest(`headers:\n        X-Research: ${word}`),
          'programmes[0].request.headers: the value of "X-Research" ',
        ],
      ];
      for (const [file, place] of places) {
        const found = problems(file);
        expect(found, `${place}${word}`).toHaveLength(1);
        expect(found[0]?.startsWith(place), `${place}${word}: ${found[0]}`).toBe(true);
        expect(found[0]?.slice(place.length), `${place}${word}`).toMatch(told);
        expect(found[0], `${place}${word}`).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
      }
    }
    expect(problems(named("a b"))).toEqual([`programmes[0].name: must be in quotes: "a b" ${notPlain}`]);
    expect(entryYaml("192.0.2.1")).toEqual([`programmes[0].include[0]: must be in quotes: "192.0.2.1" ${notPlain}`]);
    expect(entryYaml("2001:db8::1")).toEqual([
      `programmes[0].include[0]: must be in quotes: "2001:db8::1" ${notPlain}`,
    ]);
    expect(entryYaml("192.0.2.0/28")).toEqual([
      `programmes[0].include[0]: must be in quotes: "192.0.2.0/28" ${notPlain}`,
    ]);
    expect(entryYaml("1:2:3:4:5:6:7:8")).toEqual([
      `programmes[0].include[0]: must be in quotes: "1:2:3:4:5:6:7:8" ${notPlain}`,
    ]);
    // A header name is a string too.
    for (const word of ["7", "123", "1.5", "0x10", "2026-01-01", "_a", "-a", "X-Research!", "x@y", "é"]) {
      expect(problems(withRequest(`headers:\n        ${word}: "v"`)), word).toEqual([
        `programmes[0].request.headers: the header name "${word}" must be in quotes: "${word}" ${notPlain}`,
      ]);
    }
  });

  test("in quotes each of them is a string", () => {
    // A user agent is printable ASCII and a name is anything that prints, so each word is tried where it may stand.
    for (const word of NEEDS_QUOTES.filter((text) => /^[\x20-\x7e]+$/.test(text))) {
      for (const inQuotes of [yq(word), `'${word.replaceAll("'", "''")}'`]) {
        const scope = parseScope(withRequest(`user_agent: ${inQuotes}\n      headers: { "X-Research": ${inQuotes} }`));
        expect(scope.programmes[0]?.request.userAgent, word).toBe(word);
        expect(scope.programmes[0]?.request.headers, word).toEqual({ "X-Research": word });
      }
    }
    for (const word of NEEDS_QUOTES.filter((text) => !/[\u{a0}\u{200b}]/u.test(text))) {
      expect(parseScope(named(yq(word))).programmes[0]?.name, word).toBe(word);
    }
    for (const address of ["192.0.2.1", "192.0.2.0/28", "2001:db8::1", "::1", "1:2:3:4:5:6:7:8"]) {
      expect(entryYaml(`"${address}"`), address).toEqual([]);
      expect(entryYaml(`'${address}'`), address).toEqual([]);
    }
    // In quotes a number is a string of digits, and then a host name or not as rule 23 says.
    expect(entryYaml('"123"')).toEqual([
      'programmes[0].include[0]: "123" ends in a label of digits, as an IP address does, and is not one. An IPv4 address is four decimal numbers without leading zeros.',
    ]);
    // As a header name such a word is a token or not, like any other.
    expect(problems(withRequest('headers: { "123": "v", "_a": "v", "1.5": "v" }'))).toEqual([]);
  });

  test("a string written as a block is refused", () => {
    const block = 'is written as a block, after "|" or ">". Write it on one line, in quotes.';
    for (const mark of ["|", ">", "|-", ">-", "|+", ">+", "|2", ">1-"]) {
      expect(problems(named(`${mark}\n      a`)), mark).toEqual([`programmes[0].name: ${block}`]);
      expect(problems(base(`    include:\n      - ${mark}\n        example.com`)), mark).toEqual([
        `programmes[0].include[0]: ${block}`,
      ]);
      expect(problems(withRequest(`user_agent: ${mark}\n        tool`)), mark).toEqual([
        `programmes[0].request.user_agent: ${block}`,
      ]);
      expect(problems(withRequest(`headers:\n        X-Research: ${mark}\n          handle`)), mark).toEqual([
        `programmes[0].request.headers: the value of "X-Research" ${block}`,
      ]);
    }
  });

  test("a string is written on one line", () => {
    const told = "runs over more than one line. Write it on one line.";
    expect(problems(named('"a\n      b"'))).toEqual([`programmes[0].name: ${told}`]);
    expect(problems(named("'a\n      b'"))).toEqual([`programmes[0].name: ${told}`]);
    expect(problems(named('"a\n\n      b"'))).toEqual([`programmes[0].name: ${told}`]);
    expect(problems(named('"a\\\n      b"'))).toEqual([`programmes[0].name: ${told}`]);
    expect(problems(named('"\n      a"'))).toEqual([`programmes[0].name: ${told}`]);
    expect(problems(base('    include: ["example.com", "www.\n      example.com"]'))).toEqual([
      `programmes[0].include[1]: ${told}`,
    ]);
    expect(problems(withRequest('user_agent: "tool/1.0\n        (research)"'))).toEqual([
      `programmes[0].request.user_agent: ${told}`,
    ]);
    expect(problems(withRequest('headers: { "X-Research": "a\n        b" }'))).toEqual([
      `programmes[0].request.headers: the value of "X-Research" ${told}`,
    ]);
    // Without quotes, a word that goes on on the next line is two words.
    expect(problems(named("a\n      b"))).toEqual([`programmes[0].name: must be in quotes: "a b" ${notPlain}`]);
    // A line break written as an escape is a character of the value, which stands on one line.
    expect(problems(named('"a\\nb"'))).toEqual([
      'programmes[0].name: has a character in it that does not print ("\\n"). A name has 1 to 100 printable characters.',
    ]);
    // A list or a mapping takes as many lines as it likes, and a comment may follow a string.
    expect(
      problems(
        'version: 1\nprogrammes:\n  - name: "a" # the first\n    include: [\n      "example.com", # one\n      "example.org"\n    ]\n    request: {\n      user_agent: "tool/1.0"\n    }',
      ),
    ).toEqual([]);
  });
});

describe("a %YAML line", () => {
  test("it changes nothing about how a file is read", () => {
    // Every value is read as it is written, so the version of YAML a file names makes no difference.
    const file = withRequest(
      'rate_limit: { requests_per_second: 0.5, concurrency: 4 }\n      headers: { "X-Research": "yes" }',
    );
    const plain = parseScope(file);
    for (const line of [
      "%YAML 1.1",
      "%YAML 1.2",
      "%YAML 1.3",
      "%YAML   1.1   # the old one",
      "%FOO bar",
      "%TAG !e! tag:example.com,2000:",
    ]) {
      expect(parseScope(`${line}\n---\n${file}`).programmes, line).toEqual(plain.programmes);
    }
    for (const word of ["yes", "010", "1:30", "2026-01-01"]) {
      for (const line of ["%YAML 1.1", "%YAML 1.2"]) {
        expect(problems(`${line}\n---\n${withRequest(`user_agent: ${word}`)}`), `${line} ${word}`).toHaveLength(1);
        expect(
          problems(`${line}\n---\n${withRequest(`rate_limit: { concurrency: ${word} }`)}`),
          `${line} ${word}`,
        ).toHaveLength(1);
      }
    }
    // What is not valid YAML is refused as such: two %YAML lines, or a version of YAML that does not exist yet.
    expect(problems(`%YAML 1.1\n%YAML 1.2\n---\n${file}`)).toEqual([
      "The file has more than one %YAML line. YAML allows one.",
    ]);
    expect(problems(`%YAML 1.2\n# note\n\u{feff}%YAML 1.2\n---\n${file}`)).toEqual([
      "The file has more than one %YAML line. YAML allows one.",
    ]);
    expect(problems(`%YAML 2.0\n---\n${file}`)).toEqual([
      "The file asks for a version of YAML that this tool does not read. It reads 1.1 and 1.2.",
    ]);
    expect(problems(`%YAML\n---\n${file}`)[0]).toMatch(/^The file is not valid YAML: %YAML directive/);
    expect(problems(`%YAML one\n---\n${file}`)[0]).toMatch(/^The file is not valid YAML: Unsupported YAML version/);
    // Lines that only look like one, inside a value of the document, are part of that value. Such a value is
    // refused for running over several lines (rule 19), and for nothing else.
    expect(problems('{version: 1, programmes: [{name: "a\n%YAML b\n%YAML c", include: [example.com]}]}')).toEqual([
      "programmes[0].name: runs over more than one line. Write it on one line.",
    ]);
    expect(problems(`%YAML 1.2\n---\n${withRequest('user_agent: "a\n        %YAML 1.1\n        %YAML 1.1"')}`)).toEqual(
      ["programmes[0].request.user_agent: runs over more than one line. Write it on one line."],
    );
  });
});

describe("what the reader says", () => {
  test("all problems are reported together, each with its place", () => {
    const found = problems(
      [
        "version: 3",
        "programs: []",
        "programmes:",
        "  - name: ''",
        '    include: ["https://example.com/", "example.com:8443", "*", "a.*.example.com", "192.0.2.1/28", "::ffff:192.0.2.1", yes]',
        "    excludes: []",
        "    request:",
        "      user_agent: 7",
        '      headers: { "X-Forwarded-For": "203.0.113.7", "Host": "other.example", "Bad Name": "x", "X-Count": 3, "X-Note": "a ", "x-note": "b" }',
        "      rate_limit: { requests_per_second: -1, concurrency: 2.5, burst: 5 }",
      ].join("\n"),
    );
    expect(found).toEqual([
      'top level: unknown key "programs". Allowed: version, programmes.',
      "version: 3 is not supported. This tool reads version 1, written as the plain number 1.",
      'programmes[0]: unknown key "excludes". Allowed: name, include, exclude, request.',
      "programmes[0].name: is empty. A name has 1 to 100 printable characters.",
      'programmes[0].include[0]: "https://example.com/" has a scheme. Entries are bare hosts, wildcards, IP addresses or ranges.',
      'programmes[0].include[1]: "example.com:8443" has a port, or is not a valid IPv6 address. Entries are bare hosts, wildcards, IP addresses or ranges.',
      'programmes[0].include[2]: "*" uses "*" in a place that is not allowed. The wildcard must be the whole leftmost label, as in "*.example.com".',
      'programmes[0].include[3]: "a.*.example.com" uses "*" in a place that is not allowed. The wildcard must be the whole leftmost label, as in "*.example.com".',
      'programmes[0].include[4]: "192.0.2.1/28" is not a valid range: the address has bits set beyond the prefix length.',
      'programmes[0].include[5]: "::ffff:192.0.2.1" is an IPv4-mapped IPv6 address. Write the IPv4 address, 192.0.2.1.',
      'programmes[0].include[6]: must be in quotes: "yes" is a word that YAML may read as something other than a string.',
      'programmes[0].request.user_agent: must be in quotes: "7" is not a plain word. Without quotes a string starts with a letter and goes on with letters, digits, dots, hyphens and underscores.',
      'programmes[0].request.headers: "X-Forwarded-For" is refused because it spoofs the origin or identity of a request.',
      'programmes[0].request.headers: "Host" is refused because the HTTP client owns it, or it changes how the connection behaves.',
      'programmes[0].request.headers: "Bad Name" is not a valid header name.',
      'programmes[0].request.headers: the value of "X-Count" must be in quotes: "3" is not a plain word. Without quotes a string starts with a letter and goes on with letters, digits, dots, hyphens and underscores.',
      'programmes[0].request.headers: the value of "X-Note" begins or ends with a space or a tab. It is one line of printable ASCII characters, with tabs allowed inside.',
      'programmes[0].request.headers: "x-note" and "X-Note" are the same header. Names differ in more than case.',
      'programmes[0].request.rate_limit: unknown key "burst". Allowed: requests_per_second, concurrency.',
      "programmes[0].request.rate_limit.requests_per_second: must be a number above 0 and up to 1000, in plain digits without quotes, with at most three digits after the point, such as 2 or 0.5.",
      "programmes[0].request.rate_limit.concurrency: must be a whole number from 1 to 1000, in plain digits without quotes, such as 4.",
    ]);
  });

  test("YAML mistakes are explained, with their place", () => {
    const unclosed = problems("version: 1\nprogrammes: [");
    expect(unclosed[0]).toMatch(/^The file is not valid YAML: .* at line \d+, column \d+\.$/);
    expect(unclosed.join(" ")).not.toContain("in quotes");
    expect(problems("version: 1\nprogrammes:\n\t- name: a")[0]).toMatch(
      /^The file is not valid YAML: .*[Tt]ab.* at line 3, column 1\.$/,
    );
    // Small liberties that many YAML readers take are not taken: a comment needs a space in front of it.
    expect(problems(base('    include: ["example.com"]#note'))[0]).toContain("not valid YAML");
    expect(problems(base('    include: ["example.com"] #note'))).toEqual([]);
    // Flow style and JSON are YAML.
    expect(problems('{ version: 1, programmes: [ { name: a, include: [ "example.com" ] } ] }')).toEqual([]);
    expect(
      problems(
        JSON.stringify({ version: 1, programmes: [{ name: "a", include: ["example.com"], exclude: [] }] }).replace(
          '"version":1',
          '"version": 1',
        ),
      ),
    ).toEqual([]);
  });

  test("a message never carries a character that a terminal would act on", () => {
    // A file may not hold such a character as it is (rule 25). Written as an escape in double quotes it still
    // arrives in a key or a value, and from there in a message.
    const escape = "\x1b[31m";
    const found = problems(
      [
        "version: 1",
        `${yq(`top${escape}`)}: 1`,
        "programmes:",
        `  - name: ${yq(`a${escape}`)}`,
        `    include: [${yq(`example.com${escape}`)}]`,
        "    request:",
        `      headers: { ${yq(`X${escape}`)}: "v", "X-Note": ${yq(`v${escape}`)} }`,
      ].join("\n"),
    );
    expect(found).toEqual([
      'top level: unknown key "top\\u001b[31m". Allowed: version, programmes.',
      'programmes[0].name: has a character in it that does not print ("\\u001b"). A name has 1 to 100 printable characters.',
      'programmes[0].include[0]: "example.com\\u001b[31m" has a control character in it. Entries are bare hosts, wildcards, IP addresses or ranges.',
      'programmes[0].request.headers: "X\\u001b[31m" is not a valid header name.',
      'programmes[0].request.headers: the value of "X-Note" has a control character in it ("\\u001b"). It is one line of printable ASCII characters, with tabs allowed inside.',
    ]);
    // Characters that do not show are written out too, every one of them, wherever they stand.
    const hidden = problems(
      base(
        `    include: ["exa\u{fe0f}mple.com:80", "a\u{200b}b\u{200b}c.example.com:1", ${yq("example.com\u{2028}")}, ${yq("example.com\x85")}]`,
      ),
    );
    expect(hidden).toEqual([
      'programmes[0].include[0]: "exa\\u{fe0f}mple.com:80" is not ASCII. For a name with other letters, write its "xn--" form.',
      'programmes[0].include[1]: "a\\u{200b}b\\u{200b}c.example.com:1" is not ASCII. For a name with other letters, write its "xn--" form.',
      'programmes[0].include[2]: "example.com\\u{2028}" contains white space. Entries are bare hosts, wildcards, IP addresses or ranges.',
      'programmes[0].include[3]: "example.com\\u{85}" has a control character in it. Entries are bare hosts, wildcards, IP addresses or ranges.',
    ]);
    // The same for the one problem of a file that does hold such a character.
    const raw = problems(`version: 1 # ${escape}`);
    expect(raw).toEqual([
      "The file has the character U+001B in it, at line 1. Besides tabs and line ends, a scope file holds no control character and no line or paragraph separator, in comments either.",
    ]);
    // Whatever else ends up in a problem is treated the same way.
    const error = new ScopeError(["a\x1bb", "soft\xadhyphen", "bell\x07", "delete\x7f"]);
    expect(error.problems).toEqual(["a\\u{1b}b", "soft\\u{ad}hyphen", "bell\\u{7}", "delete\\u{7f}"]);
    expect([...found, ...hidden, ...raw, ...error.problems].join(" ")).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
  });

  test("a long value is cut where it is quoted, and a long list of problems after its first hundred", () => {
    const long = `${"a".repeat(300)} ${"b".repeat(199)}`;
    expect(entry(long)).toEqual([
      `programmes[0].include[0]: "${"a".repeat(199)}..." (cut; 500 characters in all) contains white space. Entries are bare hosts, wildcards, IP addresses or ranges.`,
    ]);
    // What does not show counts by what is written for it, so the reason is still there at the end.
    const unseen = entry(`${"\u{200b}".repeat(150)}example.com:80`);
    expect(unseen).toHaveLength(1);
    expect(unseen[0]?.length).toBeLessThan(400);
    expect(unseen[0]).toMatch(/\(cut; 164 characters in all\) is not ASCII\. /);

    const wrong = problems(
      base(`    include: [${Array.from({ length: 250 }, (_, i) => `"h${i}.example.com:8443"`).join(", ")}]`),
    );
    expect(wrong).toHaveLength(101);
    expect(wrong[0]).toContain('programmes[0].include[0]: "h0.example.com:8443" has a port');
    expect(wrong[99]).toContain('programmes[0].include[99]: "h99.example.com:8443" has a port');
    expect(wrong[100]).toBe("There are 150 more problems, which are not listed.");
    expect(problems(base(`    include: [${Array(100).fill('"a b"').join(", ")}]`))).toHaveLength(100);
    expect(problems(base(`    include: [${Array(101).fill('"a b"').join(", ")}]`))[100]).toBe(
      "There are 1 more problems, which are not listed.",
    );
    // Mistakes in the YAML itself are counted the same way.
    const broken = problems(base(`    include: [${Array(300).fill('"a" "b"').join(", ")}]`));
    expect(broken).toHaveLength(101);
    expect(broken[100]).toBe("There are 200 more problems, which are not listed.");

    // One problem is the message; several are a list.
    expect(new ScopeError(["only this"]).message).toBe("only this");
    expect(new ScopeError(["first", "second"]).message).toBe("- first\n- second");
    expect(
      new ScopeError(
        Array.from({ length: 120 }, (_, i) => `problem ${i}`),
        5,
      ).problems.slice(99),
    ).toEqual(["problem 99", "There are 25 more problems, which are not listed."]);
    expect(new ScopeError(["x".repeat(1500)]).problems[0]).toBe(`${"x".repeat(1000)} (cut)`);
    expect(new ScopeError(["x".repeat(1000)]).problems[0]).toBe("x".repeat(1000));
  });

  test("a file nested thousands of levels deep is refused like any other wrong file", () => {
    const nested = (depth: number): string => base(`    include: ${"[".repeat(depth)}${"]".repeat(depth)}`);
    expect(problems(nested(50))).toEqual(["programmes[0].include[0]: must be a string."]);
    for (const depth of [1500, 1800, 2000, 3000, 20_000, 200_000]) {
      const found = problems(nested(depth));
      expect(found.length, String(depth)).toBe(1);
      expect(
        ["programmes[0].include[0]: must be a string.", "The file is nested too deeply to be read."],
        String(depth),
      ).toContain(found[0]);
    }
    expect(problems(nested(200_000))).toEqual(["The file is nested too deeply to be read."]);
  });
});

describe("the examples in the documentation", () => {
  test("the scope file in the README and the one in the reference load, and mean what the text says", () => {
    for (const file of ["../../../README.md", "../../../docs/scope-file.md"]) {
      const text = readFileSync(new URL(file, import.meta.url), "utf8");
      const examples = [...text.matchAll(/```yaml\n([\s\S]*?)```/g)].map((match) => match[1] ?? "");
      expect(examples, file).toHaveLength(1);
      const scope = parseScope(examples[0] ?? "");
      expect(scope.programmes.map((programme) => programme.name)).toEqual(["example-programme"]);
      expect(scope.programmes[0]?.request).toEqual({
        userAgent: "name/1.0 (+contact)",
        headers: { "X-Research": "handle" },
        requestsPerSecond: 2,
        concurrency: 4,
      });
      expect(scope.match("example.com")?.name, file).toBe("example-programme");
      expect(scope.match("a.b.example.com")?.name, file).toBe("example-programme");
      expect(scope.match("192.0.2.7")?.name, file).toBe("example-programme");
      expect(scope.match("status.example.com"), file).toBeNull();
      expect(scope.match("192.0.2.16"), file).toBeNull();
    }
  });
});

describe("address parsing", () => {
  test("IPv4 and IPv6 literals", () => {
    expect(parseIp("192.0.2.1")).toEqual({ version: 4, value: 0xc0000201n });
    expect(parseIp("256.0.0.1")).toBeNull();
    expect(parseIp("010.0.0.1")).toBeNull();
    expect(parseIp("1.2.3")).toBeNull();
    expect(parseIp("::1")).toEqual({ version: 6, value: 1n });
    expect(parseIp("2001:db8::")).toEqual({ version: 6, value: 0x20010db8n << 96n });
    expect(parseIp("2001:db8:0:0:0:0:0:1")).toEqual({ version: 6, value: (0x20010db8n << 96n) | 1n });
    expect(parseIp("::ffff:192.0.2.1")).toEqual({ version: 4, value: 0xc0000201n });
    expect(parseIp("64:ff9b::192.0.2.1")).toEqual({ version: 6, value: (0x0064ff9bn << 96n) | 0xc0000201n });
    for (const bad of ["", ":", ":::", "1::2::3", "2001:db8", "g::1", "1:2:3:4:5:6:7:8:9", "12345::"]) {
      expect(parseIp(bad), bad).toBeNull();
    }
  });

  test("ranges of IPv4-mapped addresses", () => {
    // A range is read as it is written. That an entry may not be written this way is a rule of the scope file.
    expect(parseCidr("::ffff:192.0.2.0/124")).toEqual({
      ok: true,
      cidr: { version: 6, base: 0xffffc0000200n, prefix: 124 },
    });
    expect(parseCidr("::ffff:0:0/96")).toEqual({ ok: true, cidr: { version: 6, base: 0xffff00000000n, prefix: 96 } });
    expect(parseCidr("::ffff:192.0.2.1/124")).toEqual({
      ok: false,
      reason: "the address has bits set beyond the prefix length",
    });
    // Wider than the mapped block, or next to it: an IPv6 range like any other.
    expect(parseCidr("::/80")).toEqual({ ok: true, cidr: { version: 6, base: 0n, prefix: 80 } });
    expect(parseCidr("::fffe:0:0/95")).toEqual({ ok: true, cidr: { version: 6, base: 0xfffen << 32n, prefix: 95 } });
    expect(parseCidr("64:ff9b::/96")).toEqual({ ok: true, cidr: { version: 6, base: 0x0064ff9bn << 96n, prefix: 96 } });
  });

  test("ranges", () => {
    expect(parseCidr("192.0.2.0/28")).toEqual({ ok: true, cidr: { version: 4, base: 0xc0000200n, prefix: 28 } });
    expect(parseCidr("0.0.0.0/0").ok).toBe(true);
    expect(parseCidr("2001:db8::/32").ok).toBe(true);
    expect(parseCidr("192.0.2.0/40")).toEqual({ ok: false, reason: "the prefix length is above 32" });
    expect(parseCidr("192.0.2.0/x").ok).toBe(false);
    expect(parseCidr("example.com/24").ok).toBe(false);
    expect(parseCidr("2001:db8::/129").ok).toBe(false);
  });

  test("hosts as they are written", () => {
    expect(canonicalHost("EXAMPLE.com:443")).toEqual({ kind: "name", name: "example.com" });
    expect(canonicalHost("example.com.")).toEqual({ kind: "name", name: "example.com" });
    expect(canonicalHost("xn--Bcher-kva.example")).toEqual({ kind: "name", name: "xn--bcher-kva.example" });
    expect(canonicalHost("192.0.2.1:8080")).toEqual({ kind: "ip", address: { version: 4, value: 0xc0000201n } });
    expect(canonicalHost("192.0.2.1.")).toEqual({ kind: "ip", address: { version: 4, value: 0xc0000201n } });
    expect(canonicalHost("[2001:db8::1]:443")).toEqual({
      kind: "ip",
      address: { version: 6, value: (0x20010db8n << 96n) | 1n },
    });
    expect(canonicalHost("2001:DB8::1")).toEqual({
      kind: "ip",
      address: { version: 6, value: (0x20010db8n << 96n) | 1n },
    });
    expect(canonicalHost("[::ffff:192.0.2.1]")).toEqual({ kind: "ip", address: { version: 4, value: 0xc0000201n } });
    for (const host of ["", "   ", "a..b", "%65xample.com", " example.com", "example.com ", "3221225985", "0x7f.1"]) {
      expect(canonicalHost(host), JSON.stringify(host)).toBeNull();
    }
    for (const host of [
      "192.0.2.01",
      "192.0.2.1..",
      "192.0.2.01.",
      "[192.0.2.1]",
      "[example.com]",
      "b\u{fc}cher.example",
      "::ffff:192.0.2.1:80",
    ]) {
      expect(canonicalHost(host), JSON.stringify(host)).toBeNull();
    }
    // The host of a parsed URL comes without a port, and with brackets around an IPv6 address.
    expect(canonicalHostname("example.com")).toEqual({ kind: "name", name: "example.com" });
    expect(canonicalHostname("192.0.2.1")).toEqual({ kind: "ip", address: { version: 4, value: 0xc0000201n } });
    expect(canonicalHostname("[2001:db8::1]")).toEqual({
      kind: "ip",
      address: { version: 6, value: (0x20010db8n << 96n) | 1n },
    });
    expect(canonicalHostname("example.com:80")).toBeNull();
    expect(canonicalHostname("[2001:db8::1")).toBeNull();
    expect(canonicalHostname("")).toBeNull();
  });
});
