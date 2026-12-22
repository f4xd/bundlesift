import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { parseCidr, parseIp } from "../src/scope/ip.ts";
import { canonicalHost, parseScope, ScopeError } from "../src/scope/scope.ts";

interface ConformanceCases {
  scope: string;
  match: Array<{ host: string; in_scope: boolean; programme?: string }>;
  invalid_files: Array<{ why: string; scope: string }>;
  redirects: Array<{ from: string; to: string; follow: boolean }>;
}

// The shared conformance cases. This file is a byte-for-byte copy of the one the recon tool keeps.
const cases = JSON.parse(
  readFileSync(new URL("./fixtures/scope-cases.json", import.meta.url), "utf8"),
) as ConformanceCases;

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
  });

  test.each(cases.redirects)("redirect $from to $to", ({ from, to, follow }) => {
    expect(scope.matchUrl(new URL(from))).not.toBeNull();
    expect(scope.matchUrl(new URL(to)) !== null).toBe(follow);
  });

  test("every case in the file was run", () => {
    expect(cases.match).toHaveLength(28);
    expect(cases.invalid_files).toHaveLength(14);
    expect(cases.redirects).toHaveLength(3);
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

describe("validation messages", () => {
  function problems(text: string): string[] {
    try {
      parseScope(text);
    } catch (error) {
      if (error instanceof ScopeError) return error.problems;
      throw error;
    }
    return [];
  }

  const base = (extra: string): string => `version: 1\nprogrammes:\n  - name: a\n${extra}`;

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
        "      user_agent: ''",
        '      headers: { "X-Forwarded-For": "1.1.1.1", "Host": "other.example", "Bad Name": "x" }',
        "      rate_limit: { requests_per_second: -1, concurrency: 0, burst: 5 }",
      ].join("\n"),
    );
    expect(found).toEqual([
      'top level: unknown key "programs". Allowed: version, programmes.',
      "version: 3 is not supported. This tool reads version 1.",
      'programmes[0]: unknown key "excludes". Allowed: name, include, exclude, request.',
      "programmes[0].name: must be a non-empty string.",
      'programmes[0].include[0]: "https://example.com/" is an address. Patterns are host names, IP addresses or ranges, without a scheme or path.',
      'programmes[0].include[1]: "example.com:8443" carries a port or is not a valid IPv6 address. Patterns have no port.',
      'programmes[0].include[2]: "*" uses "*" in a place that is not allowed. The wildcard must be the whole leftmost label, as in "*.example.com".',
      'programmes[0].include[3]: "a.*.example.com" uses "*" in a place that is not allowed. The wildcard must be the whole leftmost label, as in "*.example.com".',
      'programmes[0].include[4]: "192.0.2.1/28" is not a valid range: the address has bits set beyond the prefix length.',
      "programmes[0].request.user_agent: must be a non-empty single-line string.",
      'programmes[0].request.headers: "X-Forwarded-For" is refused because it spoofs the origin or identity of a request.',
      'programmes[0].request.headers: "Host" is refused because it would send a request to a host the scope check never saw.',
      'programmes[0].request.headers: "Bad Name" is not a valid header name.',
      'programmes[0].request.rate_limit: unknown key "burst". Allowed: requests_per_second, concurrency.',
      "programmes[0].request.rate_limit.requests_per_second: must be a positive number.",
      "programmes[0].request.rate_limit.concurrency: must be a positive number.",
    ]);
  });

  test("every refused header, in any case", () => {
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
        const found = problems(base(`    include: ["example.com"]\n    request:\n      headers: { "${name}": "x" }`));
        expect(found, name).toHaveLength(1);
        expect(found[0], name).toContain("spoofs");
      }
    }
  });

  test("YAML mistakes are explained", () => {
    expect(problems("version: 1\nversion: 1\nprogrammes: []")[0]).toContain("not valid YAML");
    expect(problems(base("    include: [*.example.com]"))[0]).toContain('Put patterns that start with "*" in quotes.');
    expect(problems("- just\n- a list")).toEqual([
      "The scope file must be a mapping with the keys version and programmes.",
    ]);
    expect(problems("")).toEqual(["The scope file must be a mapping with the keys version and programmes."]);
    expect(problems('version: "1"\nprogrammes:\n  - name: a\n    include: ["example.com"]')[0]).toContain(
      "not supported",
    );
  });

  test("lists must be lists and values must have the right type", () => {
    expect(problems(base("    include: example.com"))).toEqual(["programmes[0].include: must be a list of patterns."]);
    expect(problems(base('    include: ["example.com"]\n    exclude:'))).toEqual([
      "programmes[0].exclude: must be a list of patterns.",
    ]);
    expect(problems(base("    include: [42]"))).toEqual([
      "programmes[0].include[0]: each pattern must be a non-empty string.",
    ]);
    expect(problems(base('    include: ["exa mple.com"]'))[0]).toContain("contains white space");
    expect(problems(base('    include: ["*.192.0.2.1"]'))[0]).toContain("wildcard in front of an IP address");
    expect(problems(base('    include: ["0x7f.1"]'))[0]).toContain("unusual notation");
    expect(problems(base('    include: ["-bad-.example.com"]'))[0]).toContain("not a valid host name");
    expect(problems(base('    include: ["example.com"]\n    request: []'))).toEqual([
      "programmes[0].request: must be a mapping.",
    ]);
  });

  test("a valid file with every optional part", () => {
    const scope = parseScope(
      base(
        '    include: ["Example.COM.", "*.Example.com", "198.51.100.0/24", "2001:db8::1"]\n    exclude: []\n    request:\n      rate_limit: { concurrency: 2.9 }',
      ),
    );
    expect(scope.programmes[0]?.include).toEqual([
      { kind: "host", host: "example.com" },
      { kind: "wildcard", suffix: "example.com" },
      { kind: "cidr", cidr: { version: 4, base: 0xc6336400n, prefix: 24 } },
      { kind: "ip", address: { version: 6, value: 0x20010db8000000000000000000000001n } },
    ]);
    expect(scope.programmes[0]?.request.concurrency).toBe(2);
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
