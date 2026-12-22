import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { parseCidr, parseIp } from "../src/scope/ip.ts";
import { canonicalHost, parseScope, ScopeError } from "../src/scope/scope.ts";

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

/** A value from a file as a message shows it: in quotes, with what would not show written as an escape. */
const shown = (text: string): string =>
  JSON.stringify(text).replace(
    /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu,
    (character) => `\\u{${(character.codePointAt(0) ?? 0).toString(16)}}`,
  );

/** A one-programme file around the given lines. */
const base = (extra: string): string => `version: 1\nprogrammes:\n  - name: a\n${extra}`;

/** The same, with a request block around the given line. */
const withRequest = (line: string): string => base(`    include: ["example.com"]\n    request:\n      ${line}`);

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
  });

  test.each(cases.valid_files)("valid file: $why", ({ scope: text }) => {
    expect(problems(text)).toEqual([]);
    expect(parseScope(text).programmes.length).toBeGreaterThan(0);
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
    expect(cases.invalid_files).toHaveLength(30);
    expect(cases.valid_files).toHaveLength(3);
    expect(cases.redirects).toHaveLength(3);
  });

  test("each invalid file is refused for the reason its case names", () => {
    // A file refused for some other reason would pass the list above without proving the rule.
    const expected: Record<string, string> = {
      "missing version": "version: missing",
      "unsupported version": "version: 2 is not supported",
      "empty programmes": "programmes: must list at least one programme",
      "programme without name": "programmes[0].name: must be a non-empty string",
      "empty include": "programmes[0].include: must list at least one entry",
      "unknown top-level key": 'top level: unknown key "programme"',
      "unknown programme key (typo of exclude)": 'programmes[0]: unknown key "excludes"',
      "wildcard in the middle": 'uses "*" in a place that is not allowed',
      "bare wildcard": 'uses "*" in a place that is not allowed',
      "partial-label wildcard": 'uses "*" in a place that is not allowed',
      "spoofing header": '"X-Forwarded-For" is refused because it spoofs',
      "spoofing header, different case": '"x-real-ip" is refused because it spoofs',
      "zero rate": "requests_per_second: must be a positive number",
      "invalid CIDR": "is not a valid range: the prefix length is above 32",
      "entry with a scheme": '"https://example.com" has a scheme',
      "entry with a port": '"example.com:8443" has a port',
      "entry with a path": '"example.com/app" has a path',
      "entry with credentials": '"user@example.com" carries credentials',
      "entry with whitespace": '"example .com" contains white space',
      "CIDR with host bits set": "the address has bits set beyond the prefix length",
      "exclude with no value": "programmes[0].exclude: has no value",
      "include is not a list": "programmes[0].include: must be a list of strings",
      "duplicate key": "A key appears more than once in the same mapping",
      "duplicate programme name": 'programmes[1].name: "a" is already the name of programmes[0]',
      "header value that is not a string": 'the value of "X-Research" must be a string',
      "header name that is not a token": '"X Research" is not a valid header name',
      "Host header": '"Host" is refused because the HTTP client sets it itself',
      "Content-Length header": '"content-length" is refused because the HTTP client sets it itself',
      "fractional concurrency": "concurrency: must be a positive whole number",
      "negative rate": "requests_per_second: must be a positive number",
    };
    expect(Object.keys(expected).sort()).toEqual(cases.invalid_files.map((file) => file.why).sort());
    for (const { why, scope: text } of cases.invalid_files) {
      const found = problems(text);
      expect(found, why).toHaveLength(1);
      expect(found[0], why).toContain(expected[why]);
    }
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

describe("strictness, rules 9 to 15 of the reference", () => {
  const entry = (text: string): string[] => problems(base(`    include: [${JSON.stringify(text)}]`));

  test("rule 9: an entry is a bare host, a wildcard, an IP address or a range, and nothing else", () => {
    const refused: Array<[string, string]> = [
      ["https://example.com", "has a scheme"],
      ["http://192.0.2.1/", "has a scheme"],
      ["example.com:8443", "has a port"],
      ["192.0.2.1:443", "has a port"],
      ["example.com/app", "has a path"],
      ["example.com/", "has a path"],
      ["example.com/24", "has a path"],
      ["192.0.2.0/28/x", "is not a valid range"],
      ["//example.com", "has a path"],
      ["user@example.com", "carries credentials"],
      ["user:secret@example.com", "carries credentials"],
      ["example .com", "contains white space"],
      [" example.com", "contains white space"],
      ["example.com ", "contains white space"],
      ["example.com\t", "contains white space"],
      ["www.example.com\0", "has a control character"],
      ["\x01www.example.com", "has a control character"],
      ["www.example.com\x1f", "has a control character"],
      ["www.example.com\x7f", "has a control character"],
      ["www.example.com\x85", "has a control character"],
      ["www.exa\x1bmple.com", "has a control character"],
      ["*.example.org\0", "has a control character"],
      ["192.0.2.1\0", "has a control character"],
      ["192.0.2.0/28\0", "has a control character"],
      ["", "is empty"],
      ["example.com?x=1", "is not a valid host name"],
      ["example.com#top", "is not a valid host name"],
      ["exa%6dple.com", "is not a valid host name"],
      ["[2001:db8::1]", "is written with brackets"],
      ["[2001:db8::]/32", "is written with brackets"],
    ];
    for (const [text, reason] of refused) {
      const found = entry(text);
      expect(found, text).toHaveLength(1);
      expect(found[0], text).toContain(reason);
      // The message quotes the entry as it is in the file, with what would not show written as an escape.
      expect(found[0], text).toContain(shown(text));
      expect(found[0], text).not.toMatch(/\p{Cc}/u);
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
    expect(entry("192.0.2.0/28")).toEqual([]);
    expect(entry("192.0.2.1/32")).toEqual([]);
    expect(entry("0.0.0.0/0")).toEqual([]);
    expect(entry("2001:db8::/32")).toEqual([]);
    expect(entry("192.0.2.1/28")).toEqual([
      'programmes[0].include[0]: "192.0.2.1/28" is not a valid range: the address has bits set beyond the prefix length.',
    ]);
    expect(entry("2001:db8::1/32")[0]).toContain("bits set beyond the prefix length");
    expect(entry("192.0.2.0/33")[0]).toContain("the prefix length is above 32");
    // A netmask is not a prefix length.
    expect(entry("192.0.2.0/255.255.255.240")).toEqual([
      'programmes[0].include[0]: "192.0.2.0/255.255.255.240" is not a valid range: the prefix length is not a number.',
    ]);
    expect(entry("192.0.2.0/")[0]).toContain("the prefix length is not a number");
    expect(entry("2001:db8::/129")[0]).toContain("the prefix length is above 128");
  });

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
    expect(problems(base('    include: ["example.com"]\n    exclude: ~'))).toEqual([
      "programmes[0].exclude: has no value. It must be a list of strings.",
    ]);
    expect(problems(base("    include: example.com"))).toEqual(["programmes[0].include: must be a list of strings."]);
    expect(problems(base('    include: { host: "example.com" }'))).toEqual([
      "programmes[0].include: must be a list of strings.",
    ]);
    expect(problems(base('    include: ["example.com", 42, true, ["x.example.com"], ~]'))).toEqual([
      "programmes[0].include[1]: each entry must be a string.",
      "programmes[0].include[2]: each entry must be a string.",
      "programmes[0].include[3]: each entry must be a string.",
      "programmes[0].include[4]: each entry must be a string.",
    ]);
    // An empty exclude list is a value, and it is fine.
    expect(problems(base('    include: ["example.com"]\n    exclude: []'))).toEqual([]);
  });

  test("rule 11 holds for every other key too: no value is never read as a default", () => {
    expect(problems('version:\nprogrammes:\n  - name: a\n    include: ["example.com"]')[0]).toContain(
      "is not supported",
    );
    expect(problems("version: 1\nprogrammes:")).toEqual(["programmes: must list at least one programme."]);
    expect(problems(base('    include: ["example.com"]\n    request:'))).toEqual([
      "programmes[0].request: must be a mapping.",
    ]);
    expect(problems(withRequest("user_agent:"))).toEqual(["programmes[0].request.user_agent: must be a string."]);
    expect(problems(withRequest("headers:"))).toEqual([
      "programmes[0].request.headers: must be a mapping of header names to values.",
    ]);
    expect(problems(withRequest("rate_limit:"))).toEqual(["programmes[0].request.rate_limit: must be a mapping."]);
    expect(problems(withRequest("rate_limit: { requests_per_second: }"))).toEqual([
      "programmes[0].request.rate_limit.requests_per_second: must be a positive number.",
    ]);
    expect(problems(withRequest("rate_limit: { concurrency: }"))).toEqual([
      "programmes[0].request.rate_limit.concurrency: must be a positive whole number.",
    ]);
    expect(problems('version: 1\nprogrammes:\n  - name:\n    include: ["example.com"]')).toEqual([
      "programmes[0].name: must be a non-empty string.",
    ]);
  });

  test("rule 12: duplicate keys are errors at every level", () => {
    const duplicate = "A key appears more than once in the same mapping";
    expect(problems('version: 1\nversion: 1\nprogrammes:\n  - name: a\n    include: ["example.com"]')[0]).toContain(
      duplicate,
    );
    expect(problems(base('    include: ["example.com"]\n    include: ["example.org"]'))[0]).toContain(duplicate);
    expect(problems(base('    include: ["example.com"]\n    name: b'))[0]).toContain(duplicate);
    expect(problems(withRequest('headers: { "X-A": "1", "X-A": "2" }'))[0]).toContain(duplicate);
    expect(problems(withRequest("rate_limit: { concurrency: 1, concurrency: 2 }"))[0]).toContain(duplicate);
    expect(problems(withRequest('user_agent: "a"\n      user_agent: "b"'))[0]).toContain(duplicate);
    // The message says where.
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
    // The same key in two different mappings is fine.
    expect(
      problems(
        'version: 1\nprogrammes:\n  - name: a\n    include: ["example.com"]\n  - name: b\n    include: ["example.org"]',
      ),
    ).toEqual([]);
    expect(
      problems(
        base('    include: ["example.com"]\n    request: { user_agent: "a" }\n    request: { user_agent: "b" }'),
      )[0],
    ).toContain(duplicate);
  });

  test("rule 12: duplicate programme names are errors", () => {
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
    expect(problems(file(["a", "b", "c"]))).toEqual([]);
    // Names are compared exactly as written.
    expect(problems(file(["alpha", "Alpha", "alpha "]))).toEqual([]);
  });

  test("rule 13: header names are HTTP tokens", () => {
    for (const name of ["X Research", "X:Research", "X/Research", "(X)", "X@Research", "Ünicode", ""]) {
      const found = problems(withRequest(`headers: { ${JSON.stringify(name)}: "a" }`));
      expect(found, name).toEqual([`programmes[0].request.headers: "${name}" is not a valid header name.`]);
    }
    for (const name of ["X-Research", "x_research", "X.Research", "Accept-Language", "X-1", "!#$%&'*+.^_|~"]) {
      expect(problems(withRequest(`headers: { ${JSON.stringify(name)}: "a" }`)), name).toEqual([]);
    }
  });

  test("rule 13: header values are strings", () => {
    for (const value of ["7", "7.5", "true", "~", "[a]", "{ a: b }"]) {
      expect(problems(withRequest(`headers: { "X-Research": ${value} }`)), value).toEqual([
        'programmes[0].request.headers: the value of "X-Research" must be a string. Put it in quotes.',
      ]);
    }
    const scope = parseScope(withRequest('headers: { "X-Research": "7", "X-Empty": "", "X-Plain": handle }'));
    expect(scope.programmes[0]?.request.headers).toEqual({ "X-Research": "7", "X-Empty": "", "X-Plain": "handle" });
  });

  test("rule 13: headers the HTTP client owns are refused, in any case", () => {
    for (const header of ["Host", "Content-Length", "Transfer-Encoding", "Connection"]) {
      for (const name of [header, header.toLowerCase(), header.toUpperCase()]) {
        expect(problems(withRequest(`headers: { "${name}": "x" }`)), name).toEqual([
          `programmes[0].request.headers: "${name}" is refused because the HTTP client sets it itself.`,
        ]);
      }
    }
  });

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
        const found = problems(withRequest(`headers: { "${name}": "x" }`));
        expect(found, name).toHaveLength(1);
        expect(found[0], name).toContain("spoofs");
      }
    }
  });

  test("rule 14: the rate may be fractional, the concurrency may not", () => {
    const limits = (text: string) => parseScope(withRequest(`rate_limit: ${text}`)).programmes[0]?.request;
    expect(limits("{ requests_per_second: 0.5, concurrency: 1 }")).toMatchObject({
      requestsPerSecond: 0.5,
      concurrency: 1,
    });
    expect(limits("{ requests_per_second: 25 }")).toMatchObject({ requestsPerSecond: 25, concurrency: 4 });
    expect(limits("{ concurrency: 16 }")).toMatchObject({ requestsPerSecond: 2, concurrency: 16 });
    expect(limits("{}")).toMatchObject({ requestsPerSecond: 2, concurrency: 4 });

    for (const value of ["2.5", "0.5", "0", "-1", '"2"', "true", ".inf", ".nan", "[2]"]) {
      expect(problems(withRequest(`rate_limit: { concurrency: ${value} }`)), value).toEqual([
        "programmes[0].request.rate_limit.concurrency: must be a positive whole number.",
      ]);
    }
    for (const value of ["0", "-1", "-0.5", '"2"', "true", ".inf", ".nan"]) {
      expect(problems(withRequest(`rate_limit: { requests_per_second: ${value} }`)), value).toEqual([
        "programmes[0].request.rate_limit.requests_per_second: must be a positive number.",
      ]);
    }
  });

  test("rule 15: an IPv4-mapped IPv6 address is its IPv4 address, in entries and in hosts", () => {
    const scope = parseScope(
      [
        "version: 1",
        "programmes:",
        "  - name: mapped",
        '    include: ["::ffff:192.0.2.1", "198.51.100.0/28"]',
        '    exclude: ["::ffff:198.51.100.5"]',
      ].join("\n"),
    );
    expect(scope.programmes[0]?.include[0]).toEqual({ kind: "ip", address: { version: 4, value: 0xc0000201n } });
    expect(scope.match("192.0.2.1")?.name).toBe("mapped");
    expect(scope.match("::ffff:192.0.2.1")?.name).toBe("mapped");
    expect(scope.match("[::ffff:c000:201]:8443")?.name).toBe("mapped");
    expect(scope.match("::ffff:198.51.100.4")?.name).toBe("mapped");
    expect(scope.match("198.51.100.5")).toBeNull();
    expect(scope.match("::ffff:198.51.100.5")).toBeNull();
    expect(scope.match("::ffff:203.0.113.5")).toBeNull();
    expect(scope.matchUrl(new URL("https://[::ffff:192.0.2.1]/a.js"))?.name).toBe("mapped");
  });

  test("rule 15: a range of IPv4-mapped addresses is the IPv4 range, so an exclude written that way excludes", () => {
    const scope = parseScope(
      [
        "version: 1",
        "programmes:",
        "  - name: mapped",
        '    include: ["::ffff:192.0.2.0/124", "198.51.100.0/28", "2001:db8::/32"]',
        '    exclude: ["::ffff:198.51.100.4/126", "::ffff:192.0.2.9"]',
      ].join("\n"),
    );
    expect(scope.programmes[0]?.include[0]).toEqual({
      kind: "cidr",
      cidr: { version: 4, base: 0xc0000200n, prefix: 28 },
    });
    expect(scope.programmes[0]?.exclude[0]).toEqual({
      kind: "cidr",
      cidr: { version: 4, base: 0xc6336404n, prefix: 30 },
    });
    for (const host of ["192.0.2.1", "::ffff:192.0.2.1", "[::ffff:c000:20f]:443", "198.51.100.3", "198.51.100.8"]) {
      expect(scope.match(host)?.name, host).toBe("mapped");
    }
    for (const host of ["198.51.100.4", "198.51.100.7", "::ffff:198.51.100.5", "192.0.2.9", "192.0.2.16"]) {
      expect(scope.match(host), host).toBeNull();
    }
    // A wider IPv6 range stays an IPv6 range: an IPv4 address is not in it, in either notation.
    const wide = parseScope(base('    include: ["::/0"]'));
    expect(wide.match("2001:db8::1")?.name).toBe("a");
    expect(wide.match("192.0.2.1")).toBeNull();
    expect(wide.match("::ffff:192.0.2.1")).toBeNull();
  });
});

describe("points the reference does not settle, and what this reader does", () => {
  test("values of the wrong type are errors", () => {
    for (const name of ["7", "true", '""', '"   "', "[a]"]) {
      expect(problems(`version: 1\nprogrammes:\n  - name: ${name}\n    include: ["example.com"]`), name).toEqual([
        "programmes[0].name: must be a non-empty string.",
      ]);
    }
    const versioned = (value: string): string[] =>
      problems(`version: ${value}\nprogrammes:\n  - name: a\n    include: ["example.com"]`);
    expect(versioned("[1]")).toEqual(["version: a list is not supported. This tool reads version 1."]);
    expect(versioned("{ major: 1 }")).toEqual(["version: a mapping is not supported. This tool reads version 1."]);
    expect(versioned('"1"')).toEqual(['version: "1" is not supported. This tool reads version 1.']);
    expect(versioned("true")).toEqual(["version: true is not supported. This tool reads version 1."]);
    // A value that contains itself is described like any other of its kind.
    expect(versioned("&again [*again]")).toEqual(["version: a list is not supported. This tool reads version 1."]);
    expect(versioned("&again { inner: *again }")).toEqual([
      "version: a mapping is not supported. This tool reads version 1.",
    ]);
    // A date, a set or binary data is none of these.
    for (const other of ["!!timestamp 2026-01-01", "!!set { a }", "!!binary AQ=="]) {
      expect(versioned(other), other).toEqual([
        "version: a value of another kind is not supported. This tool reads version 1.",
      ]);
    }
    expect(problems(withRequest("user_agent: 7"))).toEqual(["programmes[0].request.user_agent: must be a string."]);
    expect(problems(base('    include: ["example.com"]\n    request: []'))).toEqual([
      "programmes[0].request: must be a mapping.",
    ]);
    expect(problems(withRequest("headers: []"))).toEqual([
      "programmes[0].request.headers: must be a mapping of header names to values.",
    ]);
    expect(problems(withRequest("rate_limit: 5"))).toEqual(["programmes[0].request.rate_limit: must be a mapping."]);
    expect(problems('version: "1"\nprogrammes:\n  - name: a\n    include: ["example.com"]')[0]).toContain(
      "not supported",
    );
    expect(problems('version: 1\nprogrammes:\n  - "a"')).toEqual(["programmes[0]: must be a mapping."]);
  });

  test("a blank user agent loads; the default of the tool is then used", () => {
    expect(parseScope(withRequest('user_agent: ""')).programmes[0]?.request.userAgent).toBe("");
    expect(parseScope(withRequest('user_agent: "  "')).programmes[0]?.request.userAgent).toBe("  ");
  });

  test("a header value or user agent that could not be sent still loads; nothing is sent with it", () => {
    // The reference asks for a string and no more. What happens at request time is in the fetcher tests.
    const scope = parseScope(
      withRequest('headers: { "X-Note": "first\\nsecond" }\n      user_agent: "name\\r\\nX-Injected: 1"'),
    );
    expect(scope.programmes[0]?.request.headers).toEqual({ "X-Note": "first\nsecond" });
    expect(scope.programmes[0]?.request.userAgent).toBe("name\r\nX-Injected: 1");
  });

  test("a whole number written with a decimal point is a whole number", () => {
    expect(parseScope(withRequest("rate_limit: { concurrency: 4.0 }")).programmes[0]?.request.concurrency).toBe(4);
    expect(parseScope('version: 1.0\nprogrammes:\n  - name: a\n    include: ["example.com"]').programmes).toHaveLength(
      1,
    );
  });

  test("a header may have any token as its name", () => {
    const scope = parseScope(withRequest('headers: { "__proto__": "p", "constructor": "c", "toString": "t" }'));
    const headers = scope.programmes[0]?.request.headers ?? {};
    expect(Object.entries(headers)).toEqual([
      ["__proto__", "p"],
      ["constructor", "c"],
      ["toString", "t"],
    ]);
    // Anywhere else such a name is an unknown key like any other, and it changes nothing about the file.
    expect(problems('__proto__: { version: 1 }\nprogrammes:\n  - name: a\n    include: ["example.com"]')).toEqual([
      'top level: unknown key "__proto__". Allowed: version, programmes.',
      "version: missing. This tool reads version 1.",
    ]);
    expect(problems(base('    include: ["example.com"]\n    __proto__: { exclude: ["example.com"] }'))).toEqual([
      'programmes[0]: unknown key "__proto__". Allowed: name, include, exclude, request.',
    ]);
    // A programme without headers has none, whatever name is asked for.
    const none = parseScope(base('    include: ["example.com"]')).programmes[0]?.request.headers ?? {};
    expect(Object.keys(none)).toEqual([]);
    expect(none["constructor"]).toBeUndefined();
  });

  test("a key is a string; a number or a truth value is not turned into one", () => {
    expect(problems(withRequest('headers: { 1: "a" }'))).toEqual([
      "Keys must be strings, and 1 at line 6 is not one. Put it in quotes if it is meant as a name.",
    ]);
    expect(problems(withRequest('headers: { true: "a", ~: "b" }'))).toEqual([
      "Keys must be strings, and true at line 6 is not one. Put it in quotes if it is meant as a name.",
      "Keys must be strings, and ~ at line 6 is not one. Put it in quotes if it is meant as a name.",
    ]);
    // In YAML these are two keys. Read as text they would be one, and the second would replace the first.
    expect(problems(withRequest('headers: { 1: "a", "1": "b" }'))).toHaveLength(1);
    expect(
      problems('version: 1\nprogrammes:\n  - name: a\n    include: ["example.com"]\n    ? [a, b]\n    : c'),
    ).toEqual(["Keys must be strings, and the key at line 5 is not one."]);
    expect(problems(withRequest('headers: { "1": "a", "true": "b", "null": "c" }'))).toEqual([]);
  });

  test("a value with a YAML type of its own is not a mapping, a list or a string", () => {
    expect(problems(base('    include: ["example.com"]\n    request: !!set { user_agent }'))).toEqual([
      "programmes[0].request: must be a mapping.",
    ]);
    expect(problems(withRequest("headers: !!set { X-Research }"))).toEqual([
      "programmes[0].request.headers: must be a mapping of header names to values.",
    ]);
    expect(problems(withRequest("rate_limit: !!timestamp 2026-01-01"))).toEqual([
      "programmes[0].request.rate_limit: must be a mapping.",
    ]);
    expect(problems(withRequest('headers: { "X-Research": !!binary aGFuZGxl }'))).toEqual([
      'programmes[0].request.headers: the value of "X-Research" must be a string. Put it in quotes.',
    ]);
    expect(problems(base("    include: [!!binary ZXhhbXBsZS5jb20=]"))).toEqual([
      "programmes[0].include[0]: each entry must be a string.",
    ]);
    expect(problems("!!set { version, programmes }")).toEqual([
      "The scope file must be a mapping with the keys version and programmes.",
    ]);
  });

  test("a tag or a directive the YAML reader does not know is an error, not a guess", () => {
    const tagged = problems(withRequest('headers: { "X-Research": !handle tester }'));
    expect(tagged).toHaveLength(1);
    expect(tagged[0]).toContain("The file has something this tool does not read: Unresolved tag: !handle");
    const directive = problems(`%FOO bar\n---\n${base('    include: ["example.com"]')}`);
    expect(directive).toHaveLength(1);
    expect(directive[0]).toContain("The file has something this tool does not read: Unknown directive %FOO");
    // A tag that says what the value already is changes nothing.
    expect(problems(withRequest('headers: { "X-Research": !!str 7 }'))).toEqual([]);
  });

  test("anchors and aliases work, within limits", () => {
    const scope = parseScope(
      [
        "version: 1",
        "programmes:",
        "  - name: a",
        '    include: &hosts ["example.com", "*.example.com"]',
        "  - name: b",
        "    include: *hosts",
        '    exclude: ["status.example.com"]',
      ].join("\n"),
    );
    expect(scope.programmes[1]?.include).toEqual(scope.programmes[0]?.include);
    // One block shared by many programmes is an ordinary file, however long it is.
    const sharing = (programmes: number): string =>
      [
        "version: 1",
        "programmes:",
        '  - name: p0\n    include: &hosts ["h0.example.com"]\n    request: &common { user_agent: "name/1.0", headers: { "X-Research": "handle" } }',
        ...Array.from(
          { length: programmes },
          (_, i) => `  - name: p${i + 1}\n    include: *hosts\n    request: *common`,
        ),
      ].join("\n");
    const many = parseScope(sharing(1500));
    expect(many.programmes).toHaveLength(1501);
    expect(many.programmes[1500]?.request.headers).toEqual({ "X-Research": "handle" });
    // A value used in many places is read once, and every place gets the same result.
    expect(many.programmes[1500]?.include).toBe(many.programmes[0]?.include);
    expect(many.programmes[1500]?.request).toBe(many.programmes[0]?.request);

    const tooMany = "The file sets and uses anchors more than 10000 times in all. Write the repeated values out.";
    // More uses than that are refused, whether they are of one anchor or of many.
    expect(problems(sharing(5000))).toEqual([tooMany]);
    expect(problems(base(`    include: [&h "example.com"${", *h".repeat(10_000)}]`))).toEqual([tooMany]);
    const pairs = Array.from({ length: 5001 }, (_, i) => `&a${i} "h${i}.example.com", *a${i}`).join(", ");
    expect(problems(base(`    include: [${pairs}]`))).toEqual([tooMany]);
    expect(problems(base(`    include: [&h "example.com"${", *h".repeat(3000)}]`))).toEqual([]);

    // A file that grows without end when its anchors are followed is refused too, although it names few.
    const levels = ["a: &a [x, x, x, x, x, x, x, x, x, x]"];
    for (const [name, inner] of [..."bcdefgh"].map((letter, i) => [letter, "abcdefg"[i] ?? ""] as const)) {
      levels.push(`${name}: &${name} [${Array.from({ length: 10 }, () => `*${inner}`).join(", ")}]`);
    }
    expect(problems(["version: 1", ...levels, "programmes: *h"].join("\n"))).toEqual([tooMany]);
    // A smaller one of the same kind is read and found wrong in the ordinary way.
    const small = ["version: 1", ...levels.slice(0, 4), "programmes: *d"].join("\n");
    expect(problems(small)).toEqual([
      'top level: unknown key "a". Allowed: version, programmes.',
      'top level: unknown key "b". Allowed: version, programmes.',
      'top level: unknown key "c". Allowed: version, programmes.',
      'top level: unknown key "d". Allowed: version, programmes.',
      ...Array.from({ length: 10 }, (_, i) => `programmes[${i}]: must be a mapping.`),
    ]);
    expect(problems(base("    include: &again [*again]"))).toEqual([
      "programmes[0].include[0]: each entry must be a string.",
    ]);
  });

  test("a small file cannot ask for the work of a very large one", () => {
    const started = Date.now();
    // Each of these is a few hundred kilobytes at most. Read the simple way, each takes minutes or gigabytes.
    const shapes: Array<[label: string, text: string, first: string]> = [
      [
        "a list of a thousand entries shared by thousands of programmes",
        [
          "version: 1",
          "programmes:",
          `  - name: p0\n    include: &l [${Array.from({ length: 1000 }, (_, i) => `"h${i}.example.com"`).join(", ")}]`,
          ...Array.from({ length: 9000 }, (_, i) => `  - name: p${i + 1}\n    include: *l`),
        ].join("\n"),
        "",
      ],
      [
        "three hundred wrong entries in a programme that is repeated thousands of times",
        `version: 1\nprogrammes:\n  - &p { name: a, include: [${Array(300).fill('"a b"').join(", ")}] }\n${"  - *p\n".repeat(5000)}`,
        'programmes[0].include[0]: "a b" contains white space.',
      ],
      [
        "a very long name in a programme that is repeated thousands of times",
        `version: 1\nprogrammes:\n  - &p { name: "${"n".repeat(100_000)}", include: ["example.com"] }\n${"  - *p\n".repeat(5500)}`,
        'programmes[1].name: "nnnnnnnn',
      ],
      [
        "a mapping with a hundred thousand keys",
        withRequest(`headers:\n${Array.from({ length: 100_000 }, (_, i) => `        X-H${i}: "v"`).join("\n")}`),
        "",
      ],
      [
        "a hundred thousand keys that are not strings",
        withRequest(`headers:\n${Array.from({ length: 100_000 }, (_, i) => `        ${i}: "v"`).join("\n")}`),
        "Keys must be strings, and 0 at line 7 is not one.",
      ],
      [
        "fifty thousand unknown tags on one line",
        base(`    include: [${Array(50_000).fill('!x "example.com"').join(", ")}]`),
        "The file has something this tool does not read: Unresolved tag: !x at line 4, column 15.",
      ],
      [
        "a hundred thousand mistakes on one line",
        base(`    include: [${Array(100_000).fill('"a" "b"').join(", ")}]`),
        "The file is not valid YAML: Missing , or : between flow sequence items at line 4, column 19.",
      ],
    ];
    for (const [label, text, first] of shapes) {
      expect(text.length, label).toBeLessThan(4 * 1024 * 1024);
      const found = problems(text);
      if (first === "") {
        expect(found, label).toEqual([]);
        continue;
      }
      expect(found[0], label).toContain(first);
      // The first hundred problems and a count of the rest, each of a length a person can read.
      expect(found, label).toHaveLength(101);
      expect(found[100], label).toMatch(/^There are \d+ more problems, which are not listed\.$/);
      expect(Math.max(...found.map((problem) => problem.length)), label).toBeLessThan(1100);
    }
    // Generous, for a slow machine: the simple way takes minutes for some of these.
    expect(Date.now() - started).toBeLessThan(60_000);
  });

  test("limits: the length of the file, of a quoted value and of the list of problems", () => {
    const padded = (length: number): string => {
      const file = base('    include: ["example.com"]\n# ');
      return file + "x".repeat(length - file.length);
    };
    expect(problems(padded(4 * 1024 * 1024))).toEqual([]);
    expect(problems(padded(4 * 1024 * 1024 + 1))).toEqual([
      "The file is 4194305 characters long. This tool reads scope files of up to 4194304 characters.",
    ]);

    const long = `${"a".repeat(300)} ${"b".repeat(199)}`;
    expect(problems(base(`    include: ["${long}"]`))).toEqual([
      `programmes[0].include[0]: "${"a".repeat(200)}" (the first 200 of 500 characters) contains white space. Entries are bare hosts, wildcards, IP addresses or ranges.`,
    ]);

    const wrong = problems(
      base(`    include: [${Array.from({ length: 250 }, (_, i) => `"h${i}.example.com:8443"`).join(", ")}]`),
    );
    expect(wrong).toHaveLength(101);
    expect(wrong[0]).toContain('programmes[0].include[0]: "h0.example.com:8443" has a port');
    expect(wrong[99]).toContain('programmes[0].include[99]: "h99.example.com:8443" has a port');
    expect(wrong[100]).toBe("There are 150 more problems, which are not listed.");
    // Exactly a hundred are all listed.
    expect(problems(base(`    include: [${Array(100).fill('"a b"').join(", ")}]`))).toHaveLength(100);

    // One problem is the message; several are a list.
    expect(new ScopeError(["only this"]).message).toBe("only this");
    expect(new ScopeError(["first", "second"]).message).toBe("- first\n- second");
    expect(
      new ScopeError(
        Array.from({ length: 120 }, (_, i) => `problem ${i}`),
        5,
      ).problems.slice(99),
    ).toEqual(["problem 99", "There are 25 more problems, which are not listed."]);
    expect(new ScopeError([`${"x".repeat(1500)}`]).problems[0]).toBe(`${"x".repeat(1000)} (cut)`);
  });

  test("a file nested thousands of levels deep is refused like any other wrong file", () => {
    const nested = (depth: number): string => base(`    include: ${"[".repeat(depth)}${"]".repeat(depth)}`);
    expect(problems(nested(50))).toEqual(["programmes[0].include[0]: each entry must be a string."]);
    for (const depth of [1700, 1800, 1900, 2000, 3000, 20_000, 200_000]) {
      const found = problems(nested(depth));
      expect(found.length, String(depth)).toBeGreaterThan(0);
      if (found[0] !== "programmes[0].include[0]: each entry must be a string.") {
        expect(found, String(depth)).toEqual(["The file is nested too deeply to be read."]);
      }
    }
    expect(problems(nested(200_000))).toEqual(["The file is nested too deeply to be read."]);
  });

  test("the file is one YAML 1.2 document", () => {
    expect(problems(`${base('    include: ["example.com"]')}\n---\nversion: 1\n`)).toEqual([
      "The file holds more than one YAML document. A scope file is a single document.",
    ]);
    // A file cannot ask for another reading of itself. In YAML 1.1 "1:30" is ninety and "yes" is a truth value.
    const older = (line: string): string => `%YAML 1.1\n---\n${withRequest(line)}`;
    for (const line of ["rate_limit: { requests_per_second: 1:30 }", "headers: { X-Flag: yes }", 'user_agent: "x"']) {
      expect(problems(older(line)), line).toEqual([
        "The file asks to be read as YAML 1.1. This tool reads YAML 1.2; take the %YAML line out.",
      ]);
    }
    expect(problems(withRequest("rate_limit: { requests_per_second: 1:30 }"))).toEqual([
      "programmes[0].request.rate_limit.requests_per_second: must be a positive number.",
    ]);
    expect(problems(`%YAML 1.2\n---\n${withRequest('user_agent: "x"')}`)).toEqual([]);
    // YAML allows one such line. Two would let the first one say anything.
    for (const lines of ["%YAML 1.1\n%YAML 1.2", "%YAML 1.2\n%YAML 1.2", "%YAML 1.2\n# note\n%YAML   1.2"]) {
      const found = problems(`${lines}\n---\n${withRequest("rate_limit: { concurrency: 010 }")}`);
      expect(found, lines).toHaveLength(1);
      expect(found[0], lines).toMatch(/%YAML/);
    }
    // A line that only looks like one, inside the document, is not counted.
    expect(problems(`%YAML 1.2\n---\n${withRequest("user_agent: |\n        %YAML 1.1\n        %YAML 1.1")}`)).toEqual(
      [],
    );
    const newer = problems(`%YAML 1.3\n---\n${withRequest('user_agent: "x"')}`);
    expect(newer).toHaveLength(1);
    expect(newer[0]).toContain("The file has something this tool does not read: Unsupported YAML version 1.3");
    // In YAML 1.2 these are strings, not booleans or numbers.
    const scope = parseScope(
      "version: 1\nprogrammes:\n  - name: on\n    include: [no.example.com]\n    request:\n      headers: { X-Flag: yes }",
    );
    expect(scope.programmes[0]?.name).toBe("on");
    expect(scope.programmes[0]?.request.headers).toEqual({ "X-Flag": "yes" });
  });
});

describe("validation messages", () => {
  test("all problems are reported together, each with its place", () => {
    const found = problems(
      [
        "version: 3",
        "programs: []",
        "programmes:",
        "  - name: ''",
        '    include: ["https://example.com/", "example.com:8443", "*", "a.*.example.com", "192.0.2.1/28"]',
        "    excludes: []",
        "    request:",
        "      user_agent: 7",
        '      headers: { "X-Forwarded-For": "203.0.113.7", "Host": "other.example", "Bad Name": "x", "X-Count": 3 }',
        "      rate_limit: { requests_per_second: -1, concurrency: 2.5, burst: 5 }",
      ].join("\n"),
    );
    expect(found).toEqual([
      'top level: unknown key "programs". Allowed: version, programmes.',
      "version: 3 is not supported. This tool reads version 1.",
      'programmes[0]: unknown key "excludes". Allowed: name, include, exclude, request.',
      "programmes[0].name: must be a non-empty string.",
      'programmes[0].include[0]: "https://example.com/" has a scheme. Entries are bare hosts, wildcards, IP addresses or ranges.',
      'programmes[0].include[1]: "example.com:8443" has a port, or is not a valid IPv6 address. Entries are bare hosts, wildcards, IP addresses or ranges.',
      'programmes[0].include[2]: "*" uses "*" in a place that is not allowed. The wildcard must be the whole leftmost label, as in "*.example.com".',
      'programmes[0].include[3]: "a.*.example.com" uses "*" in a place that is not allowed. The wildcard must be the whole leftmost label, as in "*.example.com".',
      'programmes[0].include[4]: "192.0.2.1/28" is not a valid range: the address has bits set beyond the prefix length.',
      "programmes[0].request.user_agent: must be a string.",
      'programmes[0].request.headers: "X-Forwarded-For" is refused because it spoofs the origin or identity of a request.',
      'programmes[0].request.headers: "Host" is refused because the HTTP client sets it itself.',
      'programmes[0].request.headers: "Bad Name" is not a valid header name.',
      'programmes[0].request.headers: the value of "X-Count" must be a string. Put it in quotes.',
      'programmes[0].request.rate_limit: unknown key "burst". Allowed: requests_per_second, concurrency.',
      "programmes[0].request.rate_limit.requests_per_second: must be a positive number.",
      "programmes[0].request.rate_limit.concurrency: must be a positive whole number.",
    ]);
  });

  test("YAML mistakes are explained", () => {
    const unclosed = problems("version: 1\nprogrammes: [");
    expect(unclosed[0]).toContain("not valid YAML");
    expect(unclosed[0]).toMatch(/ at line \d+, column \d+/);
    // The advice about quotes is for entries that start with "*", and for nothing else.
    expect(unclosed.join(" ")).not.toContain("in quotes");
    expect(problems(base("    include: [*.example.com]"))).toEqual([
      'The file is not valid YAML: Unresolved alias (the anchor must be set before the alias): .example.com. Put entries that start with "*" in quotes.',
    ]);
    const bare = problems(base("    include: [*]"));
    expect(bare).toHaveLength(1);
    expect(bare[0]).toContain('Put entries that start with "*" in quotes.');
    // Small liberties that many YAML readers take are not taken: a comment needs a space in front of it.
    expect(problems(base('    include: ["example.com"]#note'))[0]).toContain("not valid YAML");
    expect(problems(base('    include: ["example.com"] #note'))).toEqual([]);
    expect(problems("- just\n- a list")).toEqual([
      "The scope file must be a mapping with the keys version and programmes.",
    ]);
    expect(problems("")).toEqual(["The scope file must be a mapping with the keys version and programmes."]);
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
        `      headers: { "X${escape}": "v", "Host${escape}": "v" }`,
        `  - name: "a${escape}"`,
        '    include: ["example.org"]',
      ].join("\n"),
    );
    expect(found).toEqual([
      'top level: unknown key "top\\u001b[31m". Allowed: version, programmes.',
      'programmes[0].include[0]: "example.com\\u001b[31m" has a control character in it. Entries are bare hosts, wildcards, IP addresses or ranges.',
      'programmes[0].request.headers: "X\\u001b[31m" is not a valid header name.',
      'programmes[0].request.headers: "Host\\u001b[31m" is not a valid header name.',
      'programmes[1].name: "a\\u001b[31m" is already the name of programmes[0].',
    ]);
    // Characters that do not show are written out too, every one of them, wherever they stand.
    const hidden = problems(
      base(
        '    include: ["exa️mple.com:80", "a\x1bb\x1bc.example.com", "example.com "]\n    request:\n      headers: { "X A B‮": "v" }',
      ),
    );
    expect(hidden).toEqual([
      'programmes[0].include[0]: "exa\\u{fe0f}mple.com:80" has a port, or is not a valid IPv6 address. Entries are bare hosts, wildcards, IP addresses or ranges.',
      'programmes[0].include[1]: "a\\u001bb\\u001bc.example.com" has a control character in it. Entries are bare hosts, wildcards, IP addresses or ranges.',
      'programmes[0].include[2]: "example.com\\u{a0}" contains white space. Entries are bare hosts, wildcards, IP addresses or ranges.',
      'programmes[0].request.headers: "X\\u{2028}A\\u{2029}B\\u{202e}" is not a valid header name.',
    ]);
    // Whatever else ends up in a problem is treated the same way.
    const error = new ScopeError(["a\x1bb", "soft\xadhyphen", "bell\x07", "delete\x7f"]);
    expect(error.problems).toEqual(["a\\u{1b}b", "soft\\u{ad}hyphen", "bell\\u{7}", "delete\\u{7f}"]);
    expect([...found, ...error.problems].join(" ")).not.toMatch(/[\p{Cc}\p{Cf}]/u);
  });

  test("other entries that are not hosts", () => {
    expect(problems(base('    include: ["*.192.0.2.1"]'))[0]).toContain("wildcard in front of an IP address");
    expect(problems(base('    include: ["0x7f.1"]'))[0]).toContain("unusual notation");
    expect(problems(base('    include: ["010.0.0.1"]'))[0]).toContain("unusual notation");
    expect(problems(base('    include: ["-bad-.example.com"]'))[0]).toContain("not a valid host name");
    expect(problems(base('    include: ["*.*.example.com"]'))[0]).toContain('uses "*" in a place that is not allowed');
    expect(problems(base('    include: ["*."]'))[0]).toContain("not a valid host name");
    expect(problems(base('    include: ["fe80::1%eth0"]'))[0]).toContain("is not a valid IPv6 address");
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
    expect(parseCidr("::ffff:192.0.2.0/124")).toEqual({
      ok: true,
      cidr: { version: 4, base: 0xc0000200n, prefix: 28 },
    });
    expect(parseCidr("::ffff:192.0.2.1/128")).toEqual({
      ok: true,
      cidr: { version: 4, base: 0xc0000201n, prefix: 32 },
    });
    expect(parseCidr("::ffff:0:0/96")).toEqual({ ok: true, cidr: { version: 4, base: 0n, prefix: 0 } });
    expect(parseCidr("::ffff:c000:200/120")).toEqual({ ok: true, cidr: { version: 4, base: 0xc0000200n, prefix: 24 } });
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
