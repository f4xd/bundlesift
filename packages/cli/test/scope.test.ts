import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { parseCidr, parseIp } from "../src/scope/ip.ts";
import { canonicalHost, MAX_SCOPE_BYTES, parseScope, parseScopeBytes, ScopeError } from "../src/scope/scope.ts";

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

/** A one-programme file around the given lines. */
const base = (extra: string): string => `version: 1\nprogrammes:\n  - name: a\n${extra}`;

/** The same, with a request block around the given line. */
const withRequest = (line: string): string => base(`    include: ["example.com"]\n    request:\n      ${line}`);

/** A one-programme file with the given name, written as it stands. */
const named = (name: string): string => `version: 1\nprogrammes:\n  - name: ${name}\n    include: ["example.com"]`;

/** The problems of a file with one include entry, given as YAML. */
const entryYaml = (yaml: string): string[] => problems(base(`    include: [${yaml}]`));

/** The same for an entry given as text, which is put in quotes. */
const entry = (text: string): string[] => entryYaml(JSON.stringify(text));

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
    expect(scope.matchUrl(new URL(from))).not.toBeNull();
    expect(scope.matchUrl(new URL(to)) !== null).toBe(follow);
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
    expect(cases.match).toHaveLength(31);
    expect(cases.invalid_files).toHaveLength(77);
    expect(cases.valid_files).toHaveLength(8);
    expect(cases.redirects).toHaveLength(3);
  });

  test("each invalid file is refused for the reason its case names", () => {
    // A file refused for some other reason would pass the list above without proving the rule.
    const owned = "is refused because the HTTP client owns it";
    const rate = "requests_per_second: must be a positive number";
    const whole = "concurrency: must be a positive whole number";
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
      "header value that is not a string": 'the value of "X-Research" must be a string',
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
      "unquoted name that YAML 1.1 reads as a boolean":
        'name: must be a string, and "yes" without quotes is a truth value',
      "unquoted entry that YAML 1.1 reads as a boolean":
        'include[0]: must be a string, and "no" without quotes is a truth',
      "unquoted entry that YAML reads as a number": '"123" without quotes is a number to YAML',
      "unquoted name that YAML reads as null": '"null" without quotes is an empty value to YAML',
      "unquoted header value that YAML reads as a date": '"2026-01-01" without quotes is a date to YAML',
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

describe("matching rules beyond the shared cases", () => {
  const scope = parseScope(
    [
      "version: 1",
      "programmes:",
      "  - name: main",
      '    include: ["example.com", "*.example.com", "192.0.2.0/28", "2001:db8::/48", "bücher.example"]',
      '    exclude: ["192.0.2.5", "*.dev.example.com", "2001:db8:0:0:1::/80"]',
      "  - name: second",
      '    include: ["status.example.com", "192.0.2.5"]',
    ].join("\n"),
  );

  test("hosts are compared in their ASCII form, without port or trailing dot", () => {
    expect(scope.match("BÜCHER.example")?.name).toBe("main");
    expect(scope.match("xn--bcher-kva.example:8443")?.name).toBe("main");
    expect(scope.match("Www.Example.COM.")?.name).toBe("main");
    expect(scope.match("example.com..")).toBeNull();
  });

  test("a name that only contains an in-scope name is out of scope", () => {
    for (const host of [
      "example.com.evil.test",
      "evilexample.com",
      "example.com@evil.test",
      "evil.test/example.com",
      "evil.test#.example.com",
      "evil.test?.example.com",
      "evil.test\\\\.example.com",
      "exa mple.com",
    ]) {
      expect(scope.match(host), host).toBeNull();
    }
  });

  test("exclude wins inside a programme, and a later programme can still own the host", () => {
    expect(scope.match("api.dev.example.com")).toBeNull();
    expect(scope.match("dev.example.com")?.name).toBe("main");
    expect(scope.match("192.0.2.5")?.name).toBe("second");
    expect(scope.match("192.0.2.6")?.name).toBe("main");
  });

  test("addresses match exactly or by range, in every notation the URL parser accepts", () => {
    expect(scope.match("192.0.2.1:8080")?.name).toBe("main");
    expect(scope.match("192.0.2.16")).toBeNull();
    // 3221225985 is 192.0.2.1 written as one number; the URL parser reads it as that address.
    expect(scope.match("3221225985")?.name).toBe("main");
    expect(scope.match("0xc0.0.2.1")?.name).toBe("main");
    expect(scope.match("[2001:db8::1]")?.name).toBe("main");
    expect(scope.match("2001:db8::1")?.name).toBe("main");
    expect(scope.match("[2001:db8:0:0:1::9]:443")).toBeNull();
    expect(scope.match("[2001:db9::1]")).toBeNull();
    // An IPv4-mapped IPv6 address is the IPv4 address it stands for, for include and exclude alike.
    expect(scope.match("[::ffff:192.0.2.1]")?.name).toBe("main");
    expect(scope.match("[::ffff:192.0.2.5]")?.name).toBe("second");
    expect(scope.match("[::ffff:192.0.2.99]")).toBeNull();
  });

  test("a text with white space or a control character in or around it is not a host", () => {
    for (const host of [
      " example.com",
      "example.com ",
      "example.com\n",
      "\texample.com",
      "example.com\0",
      "example.com\x1f",
      "example.com\x7f",
      "\x01example.com",
      "192.0.2.1\0",
      "192.0.2.1 ",
      "[2001:db8::1]\0",
    ]) {
      expect(scope.match(host), JSON.stringify(host)).toBeNull();
    }
    expect(scope.match("example.com")?.name).toBe("main");
  });

  test("a name never matches an address entry and names are never resolved", () => {
    expect(scope.match("localhost")).toBeNull();
    expect(scope.match("192.0.2.1.example.org")).toBeNull();
  });

  test("only http and https addresses can be in scope", () => {
    expect(scope.matchUrl(new URL("https://example.com/a"))?.name).toBe("main");
    expect(scope.matchUrl(new URL("http://example.com:8080/a"))?.name).toBe("main");
    expect(scope.matchUrl(new URL("ftp://example.com/a"))).toBeNull();
    expect(scope.matchUrl(new URL("file:///etc/hosts"))).toBeNull();
    expect(scope.matchUrl(new URL("https://example.com@evil.test/"))).toBeNull();
    expect(scope.matchUrl(new URL("https://evil.test/https://example.com/"))).toBeNull();
  });
});

describe("entries, rules 9, 10 and 18", () => {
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
      ["example.com?x=1", "is not a valid host name"],
      ["example.com#top", "is not a valid host name"],
      ["exa%6dple.com", "is not a valid host name"],
      ["-bad-.example.com", "is not a valid host name"],
      ["a..example.com", "is not a valid host name"],
      ["*.", "is not a valid host name"],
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

  test("rule 9: every allowed form loads, in the form that hosts are compared in", () => {
    const scope = parseScope(
      base(
        '    include: ["Example.COM.", "*.Example.com", "localhost", "198.51.100.0/24", "198.51.100.7", "2001:db8::1", "2001:DB8::/32", "bücher.example"]\n    exclude: []',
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
  });

  test("an address in a notation that only some software reads as one is refused as an entry", () => {
    // No rule names these. To the URL parser and to a resolver each of them is an IP address, so as a host
    // name such an entry could match nothing, and an exclude written that way would exclude nothing.
    for (const text of ["0x7f.1", "010.0.0.1", "3221225985", "127.1", "0177.0.0.1", "192.0.2.1."]) {
      expect(entry(text), text).toEqual([
        `programmes[0].include[0]: "${text}" is an IP address in an unusual notation. Write IPv4 addresses as four decimal numbers.`,
      ]);
    }
  });
});

describe("lists, keys and names, rules 11, 12, 21 and 22", () => {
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
      "requests_per_second: must be a positive number",
    );
    expect(problems(withRequest("rate_limit: { concurrency: }"))[0]).toContain(
      "concurrency: must be a positive whole number",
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
        ...names.map((name, index) => `  - name: ${JSON.stringify(name)}\n    include: ["h${index}.example.com"]`),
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
    // A name need not be in quotes when it is a word that YAML reads as a string.
    expect(parseScope(named("example-programme")).programmes[0]?.name).toBe("example-programme");
    expect(parseScope(named("Example programme 2026")).programmes[0]?.name).toBe("Example programme 2026");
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
});

describe("the request block, rules 7, 13, 14, 16, 17 and 20", () => {
  const owned = "is refused because the HTTP client owns it, or it changes how the connection behaves.";

  test("rule 7: every header that spoofs origin or identity is refused, in any case", () => {
    for (const header of [
      "X-Forwarded-For",
      "X-Forwarded-Host",
      "X-Real-IP",
      "X-Originating-IP",
      "X-Client-IP",
      "X-Remote-IP",
      "X-Remote-Addr",
      "Forwarded",
      "True-Client-IP",
      "CF-Connecting-IP",
      "Via",
    ]) {
      for (const name of [header, header.toLowerCase(), header.toUpperCase()]) {
        expect(problems(withRequest(`headers: { "${name}": "x" }`)), name).toEqual([
          `programmes[0].request.headers: "${name}" is refused because it spoofs the origin or identity of a request.`,
        ]);
      }
    }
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
      ["|\n        handle", `has a line break in it. ${line}`],
      ['"a\\0b"', `has a control character in it ("\\u0000"). ${line}`],
      ['"a\\x01b"', `has a control character in it ("\\u0001"). ${line}`],
      ['"a\\x1bb"', `has a control character in it ("\\u001b"). ${line}`],
      ['"a\\x7Fb"', `has a control character in it ("\\u{7f}"). ${line}`],
      ['"caf\\xE9"', `has "é" in it, which is not an ASCII character. ${line}`],
      ['"日本"', `has "日" in it, which is not an ASCII character. ${line}`],
      ['"a\\x85b"', `has "\\u{85}" in it, which is not an ASCII character. ${line}`],
      ['"a\u{a0}b"', `has "\\u{a0}" in it, which is not an ASCII character. ${line}`],
      ['""', `is empty. ${line}`],
      ["''", `is empty. ${line}`],
      ['" a"', `begins or ends with a space or a tab. ${line}`],
      ['"a "', `begins or ends with a space or a tab. ${line}`],
      ['"\\ta"', `begins or ends with a space or a tab. ${line}`],
      ['"a\\t"', `begins or ends with a space or a tab. ${line}`],
      ['"   "', `begins or ends with a space or a tab. ${line}`],
    ];
    // A value that starts with "|" is a block of lines, and is written under its key.
    const header = (yaml: string): string =>
      yaml.startsWith("|")
        ? withRequest(`headers:\n        X-Research: ${yaml.replace("\n", "\n  ")}`)
        : withRequest(`headers: { "X-Research": ${yaml} }`);
    for (const [yaml, reason] of wrong) {
      expect(problems(header(yaml)), yaml).toEqual([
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
      "tool/1.0",
      "|-\n        handle",
      `"${" !#$%&'()*+,-./0123456789:;<=>?@ABCXYZ[]^_abcxyz{|}~".trim()}"`,
    ];
    for (const yaml of fine) {
      expect(problems(withRequest(`user_agent: ${yaml}`)), yaml).toEqual([]);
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

  test("rules 14 and 20: numbers are written plainly", () => {
    const limits = (text: string) => parseScope(withRequest(`rate_limit: ${text}`)).programmes[0]?.request;
    expect(limits("{ requests_per_second: 0.5, concurrency: 1 }")).toMatchObject({
      requestsPerSecond: 0.5,
      concurrency: 1,
    });
    expect(limits("{ requests_per_second: 25 }")).toMatchObject({ requestsPerSecond: 25, concurrency: 4 });
    expect(limits("{ requests_per_second: 2.50 }")).toMatchObject({ requestsPerSecond: 2.5 });
    expect(limits("{ requests_per_second: 0.001 }")).toMatchObject({ requestsPerSecond: 0.001 });
    expect(limits("{ requests_per_second: 10.0 }")).toMatchObject({ requestsPerSecond: 10 });
    expect(limits("{ concurrency: 16 }")).toMatchObject({ requestsPerSecond: 2, concurrency: 16 });
    expect(limits("{}")).toMatchObject({ requestsPerSecond: 2, concurrency: 4 });
    // A number too large to hold is the largest there is, which is as good as no limit.
    expect(limits(`{ concurrency: ${"9".repeat(400)} }`)?.concurrency).toBe(Number.MAX_VALUE);

    const rate =
      "programmes[0].request.rate_limit.requests_per_second: must be a positive number in plain digits without quotes, such as 2 or 0.5.";
    const whole =
      "programmes[0].request.rate_limit.concurrency: must be a positive whole number in plain digits without quotes, such as 4.";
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
    const neither = [...never, "true", "~", "null", "[2]", "{}", "two", "2 3", "2,5"];
    for (const value of [...neither, "0", "0.0", "0.000", "-0.5", ".5", "2.", "1.2.3", "0.5e1"]) {
      expect(problems(withRequest(`rate_limit:\n        requests_per_second: ${value}`)), value).toEqual([rate]);
    }
    for (const value of [...neither, "0", "4.0", "3.0", "2.5", "0.5", "04", "4."]) {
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

describe("words without quotes, rule 19", () => {
  const WORDS: Array<[word: string, reading: string]> = [
    ...["yes", "Yes", "YES", "no", "No", "NO", "on", "On", "ON", "off", "Off", "OFF"].map(
      (word) => [word, "a truth value"] as [string, string],
    ),
    ...["true", "True", "TRUE", "false", "False", "FALSE", "y", "Y", "n", "N"].map(
      (word) => [word, "a truth value"] as [string, string],
    ),
    ...["null", "Null", "NULL", "~"].map((word) => [word, "an empty value"] as [string, string]),
    ...[
      "0",
      "7",
      "123",
      "-1",
      "+1",
      "010",
      "00",
      "1_000",
      "1__",
      "0x10",
      "0xFF",
      "0o7",
      "0b101",
      "1:30",
      "190:20:30",
    ].map((word) => [word, "a number"] as [string, string]),
    ...[
      "1.5",
      "1.",
      ".5",
      "-.5",
      "1e3",
      "1E3",
      "1.5e-3",
      "6.8523015e+5",
      "1_0.5",
      "190:20:30.15",
      ".inf",
      "-.Inf",
      ".NaN",
    ].map((word) => [word, "a number"] as [string, string]),
    ...["2026-01-01", "2001-12-14t21:59:43.10-05:00", "2001-12-14 21:59:43.10 -5", "2001-12-15 2:59:43.10"].map(
      (word) => [word, "a date"] as [string, string],
    ),
  ];
  // Words that every reader of YAML takes for a string, and that need no quotes.
  const PLAIN = [
    "handle",
    "name-1",
    "v1.2.3",
    "1.2.3",
    "1.2.3.4",
    "tool/1.0",
    "a1",
    "1a",
    "12ab",
    "e3",
    "1e",
    "0x",
    "0xZZ",
    "yes-no",
    "nulls",
    "truthy",
    "No.",
    "o",
    "2026-1-1",
    "2026-01-01x",
    "12:60",
    "1:2:3:4:5:6:7:x",
    "--",
    ".",
    "..",
    "+",
    "_",
    "=",
    "TRUE.",
    "nul",
    "08_9",
    "0_8",
    "._1",
    "1.2e",
    "0b2",
    "0o8",
  ];

  test("a word that YAML 1.1 or 1.2 reads as something else is refused where a string is expected", () => {
    for (const [word, reading] of WORDS) {
      const told = `must be a string, and "${word}" without quotes is ${reading} to YAML. Put it in quotes.`;
      expect(problems(named(word)), word).toEqual([`programmes[0].name: ${told}`]);
      expect(problems(base(`    include:\n      - ${word}`)), word).toEqual([`programmes[0].include[0]: ${told}`]);
      expect(problems(base(`    include: ["example.com"]\n    exclude:\n      - ${word}`)), word).toEqual([
        `programmes[0].exclude[0]: ${told}`,
      ]);
      expect(problems(withRequest(`user_agent: ${word}`)), word).toEqual([`programmes[0].request.user_agent: ${told}`]);
      expect(problems(withRequest(`headers:\n        X-Research: ${word}`)), word).toEqual([
        `programmes[0].request.headers: the value of "X-Research" ${told}`,
      ]);
      // A header name is a string too.
      if (!word.includes(":") && !word.includes(" ")) {
        expect(problems(withRequest(`headers:\n        ${word}: "v"`)), word).toEqual([
          `programmes[0].request.headers: "${word}" without quotes is ${reading} to YAML. Put the header name in quotes.`,
        ]);
      }
    }
  });

  test("in quotes the same words are strings", () => {
    for (const [word] of WORDS) {
      for (const quotedWord of [JSON.stringify(word), `'${word}'`]) {
        expect(parseScope(named(quotedWord)).programmes[0]?.name, word).toBe(word);
        const scope = parseScope(
          withRequest(`user_agent: ${quotedWord}\n      headers: { "X-Research": ${quotedWord} }`),
        );
        expect(scope.programmes[0]?.request.userAgent, word).toBe(word);
        expect(scope.programmes[0]?.request.headers, word).toEqual({ "X-Research": word });
      }
    }
    // As an entry such a word is a string, and then a host name or not as the other rules say.
    expect(entry("no")).toEqual([]);
    expect(entry("true")).toEqual([]);
    expect(entry("123")).toEqual([
      'programmes[0].include[0]: "123" is an IP address in an unusual notation. Write IPv4 addresses as four decimal numbers.',
    ]);
    // As a header name it is a token like any other.
    expect(problems(withRequest('headers: { "yes": "v", "123": "v", "null": "v" }'))).toEqual([]);
    expect(problems(withRequest("headers: { 'true': \"v\" }"))).toEqual([]);
  });

  test("a word that is a string to every reader needs no quotes", () => {
    for (const word of PLAIN) {
      expect(parseScope(named(word)).programmes[0]?.name, word).toBe(word);
      expect(parseScope(withRequest(`user_agent: ${word}`)).programmes[0]?.request.userAgent, word).toBe(word);
    }
    const scope = parseScope(
      'version: 1\nprogrammes:\n  - name: example-programme\n    include: [example.com, api.example.org, 192.0.2.1, 192.0.2.0/28, 2001:db8::1, "2001:db8::/32", ::1]\n    exclude: [status.example.com]\n    request:\n      headers: { X-Research: handle_01 }',
    );
    expect(scope.programmes[0]?.name).toBe("example-programme");
    expect(scope.programmes[0]?.include.map((pattern) => pattern.kind)).toEqual([
      "host",
      "host",
      "ip",
      "cidr",
      "ip",
      "cidr",
      "ip",
    ]);
    expect(scope.match("192.0.2.1")?.name).toBe("example-programme");
    expect(scope.match("status.example.com")).toBeNull();
    // An IPv6 address made of digits only is a number in base sixty to YAML 1.1, and needs its quotes.
    expect(entryYaml("1:2:3:4:5:6:7:8")).toEqual([
      'programmes[0].include[0]: must be a string, and "1:2:3:4:5:6:7:8" without quotes is a number to YAML. Put it in quotes.',
    ]);
    expect(entryYaml('"1:2:3:4:5:6:7:8"')).toEqual([]);
  });

  test("a %YAML line changes nothing about how a file is read", () => {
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
    // Lines that only look like one, inside a value of the document, are part of that value.
    expect(problems('{version: 1, programmes: [{name: "a\n%YAML b\n%YAML c", include: [example.com]}]}')).toEqual([]);
    expect(problems(`%YAML 1.2\n---\n${withRequest('user_agent: "a\n        %YAML 1.1\n        %YAML 1.1"')}`)).toEqual(
      [],
    );
  });
});

describe("hosts, rule 15", () => {
  test("an IPv4-mapped IPv6 address is matched as its IPv4 address", () => {
    const scope = parseScope(
      [
        "version: 1",
        "programmes:",
        "  - name: mapped",
        '    include: ["192.0.2.1", "198.51.100.0/28", "2001:db8::/32", "::/96"]',
        '    exclude: ["198.51.100.5"]',
      ].join("\n"),
    );
    expect(scope.match("192.0.2.1")?.name).toBe("mapped");
    expect(scope.match("::ffff:192.0.2.1")?.name).toBe("mapped");
    expect(scope.match("[::ffff:c000:201]:8443")?.name).toBe("mapped");
    expect(scope.match("::ffff:198.51.100.4")?.name).toBe("mapped");
    expect(scope.match("198.51.100.5")).toBeNull();
    expect(scope.match("::ffff:198.51.100.5")).toBeNull();
    expect(scope.match("::ffff:203.0.113.5")).toBeNull();
    expect(scope.matchUrl(new URL("https://[::ffff:192.0.2.1]/a.js"))?.name).toBe("mapped");
    // The mapped form of an address is that address and no IPv6 address: an IPv6 range does not hold it.
    const wide = parseScope(base('    include: ["::/0"]'));
    expect(wide.match("2001:db8::1")?.name).toBe("a");
    expect(wide.match("192.0.2.1")).toBeNull();
    expect(wide.match("::ffff:192.0.2.1")).toBeNull();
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
      'programmes[0].include[6]: must be a string, and "yes" without quotes is a truth value to YAML. Put it in quotes.',
      'programmes[0].request.user_agent: must be a string, and "7" without quotes is a number to YAML. Put it in quotes.',
      'programmes[0].request.headers: "X-Forwarded-For" is refused because it spoofs the origin or identity of a request.',
      'programmes[0].request.headers: "Host" is refused because the HTTP client owns it, or it changes how the connection behaves.',
      'programmes[0].request.headers: "Bad Name" is not a valid header name.',
      'programmes[0].request.headers: the value of "X-Count" must be a string, and "3" without quotes is a number to YAML. Put it in quotes.',
      'programmes[0].request.headers: the value of "X-Note" begins or ends with a space or a tab. It is one line of printable ASCII characters, with tabs allowed inside.',
      'programmes[0].request.headers: "x-note" and "X-Note" are the same header. Names differ in more than case.',
      'programmes[0].request.rate_limit: unknown key "burst". Allowed: requests_per_second, concurrency.',
      "programmes[0].request.rate_limit.requests_per_second: must be a positive number in plain digits without quotes, such as 2 or 0.5.",
      "programmes[0].request.rate_limit.concurrency: must be a positive whole number in plain digits without quotes, such as 4.",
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
    const escape = "\x1b[31m";
    const found = problems(
      [
        "version: 1",
        `"top${escape}": 1`,
        "programmes:",
        `  - name: "a${escape}"`,
        `    include: ["example.com${escape}"]`,
        "    request:",
        `      headers: { "X${escape}": "v", "X-Note": "v${escape}" }`,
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
      base('    include: ["exa\u{fe0f}mple.com:80", "a\u{200b}b\u{200b}c.example.com:1", "example.com\u{2028}"]'),
    );
    expect(hidden).toEqual([
      'programmes[0].include[0]: "exa\\u{fe0f}mple.com:80" has a port, or is not a valid IPv6 address. Entries are bare hosts, wildcards, IP addresses or ranges.',
      'programmes[0].include[1]: "a\\u{200b}b\\u{200b}c.example.com:1" has a port, or is not a valid IPv6 address. Entries are bare hosts, wildcards, IP addresses or ranges.',
      'programmes[0].include[2]: "example.com\\u{2028}" contains white space. Entries are bare hosts, wildcards, IP addresses or ranges.',
    ]);
    // Whatever else ends up in a problem is treated the same way.
    const error = new ScopeError(["a\x1bb", "soft\xadhyphen", "bell\x07", "delete\x7f"]);
    expect(error.problems).toEqual(["a\\u{1b}b", "soft\\u{ad}hyphen", "bell\\u{7}", "delete\\u{7f}"]);
    expect([...found, ...hidden, ...error.problems].join(" ")).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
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
    expect(unseen[0]).toMatch(/\(cut; 164 characters in all\) has a port, or is not a valid IPv6 address\./);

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

  test("canonical hosts", () => {
    expect(canonicalHost("EXAMPLE.com:443")).toEqual({ kind: "name", name: "example.com" });
    expect(canonicalHost("")).toBeNull();
    expect(canonicalHost("   ")).toBeNull();
    expect(canonicalHost("a..b")).toBeNull();
    expect(canonicalHost("%65xample.com")).toBeNull();
  });
});
