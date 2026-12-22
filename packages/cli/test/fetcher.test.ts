import { describe, expect, test } from "vitest";
import {
  addressOf,
  clientRefusal,
  hostOf,
  ScopedFetcher,
  parseHttpUrl,
  type ResourceRequest,
} from "../src/net/fetcher.ts";
import { parseScope, Scope, type RequestSettings } from "../src/scope/scope.ts";
import { LONGEST_TIMER_MS, sleepInSteps } from "../src/net/limiter.ts";
import { FakeClock, FakeNetwork, redirect, SCOPE, script, status } from "./support.ts";

function setup(
  options: {
    retries?: number;
    maxRedirects?: number;
    maxBytes?: number;
    chance?: number;
    scope?: string;
    built?: Scope;
  } = {},
) {
  const clock = new FakeClock(options.chance ?? 0);
  const network = new FakeNetwork(clock);
  const fetcher = new ScopedFetcher({
    scope: options.built ?? parseScope(options.scope ?? SCOPE),
    userAgent: "tool-default/0.0",
    fetch: network.fetch,
    clock,
    ...(options.retries !== undefined ? { retries: options.retries } : {}),
    ...(options.maxRedirects !== undefined ? { maxRedirects: options.maxRedirects } : {}),
    ...(options.maxBytes !== undefined ? { maxBytes: options.maxBytes } : {}),
  });
  return { clock, network, fetcher };
}

const input = (url: string): ResourceRequest => ({ url, role: "script", via: "input", from: null });

describe("scope enforcement", () => {
  test("an in-scope address is requested with the settings of its programme", async () => {
    const { network, fetcher } = setup();
    network.on("https://www.example.com/app.js", "a();").on("https://app.example.org/b.js", "b();");
    const first = await fetcher.get(input("https://www.example.com/app.js"));
    const second = await fetcher.get(input("https://app.example.org/b.js"));
    expect(first?.body).toBe("a();");
    expect(second?.body).toBe("b();");
    expect(network.requests[0]?.headers).toMatchObject({ "user-agent": "conformance/1.0", "x-research": "tester" });
    expect(network.requests[0]?.redirect).toBe("manual");
    // The second programme sets nothing: the default user agent, and none of the first programme's headers.
    expect(network.requests[1]?.headers["user-agent"]).toBe("tool-default/0.0");
    expect(network.requests[1]?.headers["x-research"]).toBeUndefined();
    expect(fetcher.report()).toEqual({
      programmes: ["alpha", "beta"],
      downloaded: [
        {
          url: "https://app.example.org/b.js",
          finalUrl: "https://app.example.org/b.js",
          status: 200,
          bytes: 4,
          programme: "beta",
          redirects: [],
          role: "script",
        },
        {
          url: "https://www.example.com/app.js",
          finalUrl: "https://www.example.com/app.js",
          status: 200,
          bytes: 4,
          programme: "alpha",
          redirects: [],
          role: "script",
        },
      ],
      seenNotTouched: [],
      failed: [],
    });
  });

  test("an out-of-scope address is never requested and is recorded as seen, not touched", async () => {
    const { network, fetcher } = setup();
    for (const url of [
      "https://status.example.com/status.js",
      "https://vpn.corp.example.com/a.js",
      "https://cdn.example.net/x.js",
      "https://example.com.evil.test/a.js",
      "https://old.example.org/a.js",
      "https://192.0.2.16/a.js",
      "http://localhost:8080/a.js",
    ]) {
      expect(await fetcher.get(input(url)), url).toBeNull();
    }
    expect(network.requests).toEqual([]);
    expect(fetcher.requestCount).toBe(0);
    const report = fetcher.report();
    expect(report.seenNotTouched.map((entry) => entry.host).sort()).toEqual([
      "192.0.2.16",
      "cdn.example.net",
      "example.com.evil.test",
      "localhost",
      "old.example.org",
      "status.example.com",
      "vpn.corp.example.com",
    ]);
    expect(report.seenNotTouched.every((entry) => entry.via === "input" && entry.from === null)).toBe(true);
    expect(report.failed).toEqual([]);
  });

  test("addresses that are not plain http or https, or that carry credentials, are refused", async () => {
    const { network, fetcher } = setup();
    for (const url of [
      "ftp://www.example.com/a.js",
      "file:///etc/passwd",
      "javascript:alert(1)",
      ["https://user", "pw@www.example.com/a.js"].join(":"),
      "not a url",
      "//www.example.com/a.js",
    ]) {
      expect(await fetcher.get(input(url)), url).toBeNull();
    }
    expect(network.requests).toEqual([]);
    expect(fetcher.report().failed.map((failure) => failure.reason)).toEqual(
      Array.from({ length: 6 }, () => "invalid-url"),
    );
    expect(parseHttpUrl("https://www.example.com/a.js#frag")?.href).toBe("https://www.example.com/a.js");
  });

  test("a user name in front of the host does not change which host is checked", async () => {
    const { network, fetcher } = setup();
    // Here the host is evil.test and "www.example.com" is only a user name.
    expect(await fetcher.get(input("https://www.example.com@evil.test/a.js"))).toBeNull();
    expect(await fetcher.get(input("https://www.example.com%2f@evil.test/a.js"))).toBeNull();
    expect(network.requests).toEqual([]);
    expect(fetcher.report().failed.map((failure) => failure.reason)).toEqual(["invalid-url", "invalid-url"]);
  });
});

describe("a host is checked as the address writes it (rule 24)", () => {
  /** The reference scope and one more programme, for names that a URL parser reads as something else. */
  const ODD = `${SCOPE}
  - name: odd
    include: ["0.0.0.127", "xn--bcher-kva.example", "*.example.net"]
`;

  test("an IPv4 address in an unusual notation is not translated: the address is seen, not touched", async () => {
    const { network, fetcher } = setup();
    network.on("https://192.0.2.1/a.js", "ok();");
    // Each of these is 192.0.2.1 to a URL parser, and 192.0.2.1 is in scope.
    const odd = [
      ["https://3221225985/a.js", "3221225985"],
      ["https://0xc0.0.2.1/a.js", "0xc0.0.2.1"],
      ["https://0xC0000201/a.js", "0xC0000201"],
      ["https://192.0.2.0x1/a.js", "192.0.2.0x1"],
      ["https://192.0.2.01/a.js", "192.0.2.01"],
      ["https://192.0.513/a.js", "192.0.513"],
      ["https://192.513/a.js", "192.513"],
      ["https://0300.0.2.1/a.js", "0300.0.2.1"],
      ["https://192.0.2.01./a.js", "192.0.2.01."],
      ["http://3221225985:8080/a.js", "3221225985"],
    ] as const;
    for (const [url] of odd) expect(await fetcher.get(input(url)), url).toBeNull();
    expect(network.requests).toEqual([]);
    expect(fetcher.requestCount).toBe(0);
    const report = fetcher.report();
    expect(report.failed).toEqual([]);
    // Listed as it was written, not as the address it would have been read as.
    expect(report.seenNotTouched).toEqual(
      odd.map(([url, host]) => ({ url, host, via: "input", from: null })).sort((a, b) => (a.url < b.url ? -1 : 1)),
    );
    // Written as four decimal parts, the same address is requested, with or without a trailing dot (rule 1).
    expect((await fetcher.get(input("https://192.0.2.1/a.js")))?.body).toBe("ok();");
    expect((await fetcher.get(input("https://192.0.2.1./a.js")))?.finalUrl).toBe("https://192.0.2.1/a.js");
    expect(network.urls).toEqual(["https://192.0.2.1/a.js", "https://192.0.2.1/a.js"]);
  });

  test("a name that a URL parser reads as an address is not requested, whatever the scope holds", async () => {
    // "0x7f" is 0.0.0.127 to a URL parser. Its last label is a number, so a scope file cannot name it and it
    // is in no scope (rules 23 and 24). A scope put together by hand can hold it, and here both the name and
    // the address are in it.
    const built = new Scope([
      {
        name: "odd",
        include: [
          { kind: "host", host: "0x7f" },
          { kind: "ip", address: { version: 4, value: 127n } },
        ],
        exclude: [],
        request: { userAgent: null, headers: {}, requestsPerSecond: 2, concurrency: 4 },
      },
    ]);
    const { network, fetcher } = setup({ built });
    network.on("https://0.0.0.127/a.js", "ok();");
    expect(built.match("0x7f")).toBeNull();
    expect(built.match("0.0.0.127")?.name).toBe("odd");
    expect(await fetcher.get(input("https://0x7f/a.js"))).toBeNull();
    expect(network.requests).toEqual([]);
    expect(fetcher.report().seenNotTouched).toEqual([
      { url: "https://0x7f/a.js", host: "0x7f", via: "input", from: null },
    ]);
    expect((await fetcher.get(input("https://0.0.0.127/a.js")))?.body).toBe("ok();");
  });

  test("a colon with nothing after it, or with six digits, is no port: the address is seen, not touched", async () => {
    const { network, fetcher } = setup();
    network.on("https://www.example.com/a.js", "ok();").on("https://192.0.2.1/a.js", "ok();");
    // To a URL parser each of these is an address in scope: it drops a colon with nothing after it, and reads
    // any number of digits as a port. By rule 1 such a host is in no scope.
    const odd = [
      "https://www.example.com:/a.js",
      "HTTPS://WWW.EXAMPLE.COM:/a.js",
      "https://www.example.com.:/a.js",
      "https://www.example.com:?v=1",
      "https://192.0.2.1:/a.js",
      "https://www.example.com:000443/a.js",
      "https://192.0.2.1:000443/a.js",
    ];
    for (const url of odd) {
      expect(parseHttpUrl(url)?.port, url).toBe("");
      expect(await fetcher.get(input(url)), url).toBeNull();
    }
    expect(network.requests).toEqual([]);
    expect(fetcher.requestCount).toBe(0);
    const report = fetcher.report();
    expect(report.failed).toEqual([]);
    // Listed as it was written.
    expect(report.seenNotTouched.map((entry) => entry.url)).toEqual([...odd].sort());
    expect(report.seenNotTouched.every((entry) => entry.via === "input" && entry.from === null)).toBe(true);
    // With a port of one to five digits the same host is requested.
    expect((await fetcher.get(input("https://www.example.com:00443/a.js")))?.finalUrl).toBe(
      "https://www.example.com/a.js",
    );
    expect((await fetcher.get(input("https://192.0.2.1:443/a.js")))?.body).toBe("ok();");
    expect(network.urls).toEqual(["https://www.example.com/a.js", "https://192.0.2.1/a.js"]);
  });

  test("a host that is not plain ASCII, or is not written plainly, is not requested", async () => {
    const { network, fetcher } = setup({ scope: ODD });
    network.on("https://xn--bcher-kva.example/a.js", "ok();").on("https://www.example.com/a.js", "ok();");
    const notPlain = [
      // A URL parser turns each of these into a name that is in scope.
      "https://b\u{fc}cher.example/a.js",
      "https://B\u{dc}CHER.example/a.js",
      "https://www.example\u{3002}com/a.js",
      "https://\u{ff57}\u{ff57}\u{ff57}.example.com/a.js",
      "https://www%2eexample.com/a.js",
      "https://www.exa%6dple.com/a.js",
      "https://www.exa\tmple.com/a.js",
      "https://www.example.com\n/a.js",
      " https://www.example.com/a.js",
      "https:\\\\www.example.com/a.js",
      "https:/www.example.com/a.js",
      "https:www.example.com/a.js",
      "https://www.example.com\\a.js",
      "https://www.example.com\\@evil.test/a.js",
    ];
    for (const url of notPlain) expect(await fetcher.get(input(url)), JSON.stringify(url)).toBeNull();
    expect(network.requests).toEqual([]);
    const report = fetcher.report();
    expect(report.failed).toEqual([]);
    expect(report.seenNotTouched.map((entry) => entry.url).sort()).toEqual([...notPlain].sort());
    // In its "xn--" form the name is an entry, and an address that writes it so is requested.
    expect((await fetcher.get(input("https://XN--Bcher-kva.example/a.js")))?.finalUrl).toBe(
      "https://xn--bcher-kva.example/a.js",
    );
    // Capitals, a port and a trailing dot are still the same host.
    expect((await fetcher.get(input("HTTPS://WWW.EXAMPLE.COM:443/a.js")))?.finalUrl).toBe(
      "https://www.example.com/a.js",
    );
    expect(network.urls).toEqual(["https://xn--bcher-kva.example/a.js", "https://www.example.com/a.js"]);
  });

  test("a redirect to such a host is not followed, and is listed as it was written", async () => {
    const { network, fetcher } = setup();
    network
      .on("https://www.example.com/a", redirect("https://3221225985/x.js"))
      .on("https://www.example.com/b", redirect("//0xc0.0.2.1/x.js"))
      .on("https://www.example.com/c", redirect("https://192.0.2.01/x.js"))
      .on("https://www.example.com/d", redirect("https://www.exa\tmple.com/x.js"))
      .on("https://www.example.com/e", redirect("\\\\192.0.2.1/x.js"))
      .on("https://www.example.com/f", redirect("https://WWW.Example.COM./x.js"))
      .on("https://www.example.com/g", redirect("https://www.example.com:/x.js"))
      .on("https://www.example.com/h", redirect("//www.example.com:/x.js"))
      .on("https://www.example.com./x.js", "x();")
      .on("https://www.example.com/x.js", "never();")
      .on("https://192.0.2.1/x.js", "never();");
    for (const path of ["a", "b", "c", "d", "e", "g", "h"]) {
      expect(await fetcher.get(input(`https://www.example.com/${path}`)), path).toBeNull();
    }
    expect(network.hosts).toEqual(["www.example.com"]);
    expect(fetcher.report().failed).toEqual([]);
    expect(fetcher.report().seenNotTouched).toEqual([
      { url: "https://0xc0.0.2.1/x.js", host: "0xc0.0.2.1", via: "redirect", from: "https://www.example.com/b" },
      { url: "https://192.0.2.01/x.js", host: "192.0.2.01", via: "redirect", from: "https://www.example.com/c" },
      { url: "https://3221225985/x.js", host: "3221225985", via: "redirect", from: "https://www.example.com/a" },
      {
        url: "https://www.exa\tmple.com/x.js",
        host: "www.exa\tmple.com",
        via: "redirect",
        from: "https://www.example.com/d",
      },
      // A redirect to this very host, written with an empty port, which is then no host in scope (rule 1).
      {
        url: "https://www.example.com:/x.js",
        host: "www.example.com",
        via: "redirect",
        from: "https://www.example.com/g",
      },
      {
        url: "https://www.example.com:/x.js",
        host: "www.example.com",
        via: "redirect",
        from: "https://www.example.com/h",
      },
      { url: "https:\\\\192.0.2.1/x.js", host: "192.0.2.1", via: "redirect", from: "https://www.example.com/e" },
    ]);
    // A redirect to a host in scope, written with capitals and a trailing dot, is followed.
    expect((await fetcher.get(input("https://www.example.com/f")))?.body).toBe("x();");
    expect(network.urls.at(-1)).toBe("https://www.example.com./x.js");
  });

  test("a reference keeps its own host as it is written, and gets the host it was found at when it has none", () => {
    const base = new URL("https://www.example.com/dir/app.js");
    const sameHost: Array<[string, string]> = [
      ["app.js.map", "https://www.example.com/dir/app.js.map"],
      ["/maps/app.js.map?v=1", "https://www.example.com/maps/app.js.map?v=1"],
      ["../x.map", "https://www.example.com/x.map"],
      ["?v=2", "https://www.example.com/dir/app.js?v=2"],
      ["./a b.map", "https://www.example.com/dir/a%20b.map"],
      ["3221225985/x.map", "https://www.example.com/dir/3221225985/x.map"],
    ];
    for (const [reference, address] of sameHost) expect(addressOf(reference, base), reference).toBe(address);
    // With a host of its own, the reference is handed on untouched: nothing is trimmed, translated or put right.
    const asWritten: Array<[string, string]> = [
      ["https://cdn.example.net/app.js.map", "https://cdn.example.net/app.js.map"],
      ["HTTPS://WWW.EXAMPLE.COM/x", "HTTPS://WWW.EXAMPLE.COM/x"],
      ["https://3221225985/app.js.map", "https://3221225985/app.js.map"],
      ["http://0x7f.1/x", "http://0x7f.1/x"],
      ["//0xc0.0.2.1/x", "https://0xc0.0.2.1/x"],
      ["//cdn.example.net/x", "https://cdn.example.net/x"],
      ["\\\\evil.test/x", "https:\\\\evil.test/x"],
      ["/\\evil.test/x", "https:/\\evil.test/x"],
      [" https://www.example.com/x", " https://www.example.com/x"],
      ["ht\ttps://www.example.com/x", "ht\ttps://www.example.com/x"],
      ["\t//evil.test/x", "https:\t//evil.test/x"],
      ["https:evil.test/x", "https:evil.test/x"],
      ["data:application/json,{}", "data:application/json,{}"],
    ];
    for (const [reference, address] of asWritten) expect(addressOf(reference, base), reference).toBe(address);
    expect(addressOf("//cdn.example.net/x", new URL("http://www.example.com/"))).toBe("http://cdn.example.net/x");
    // What no URL parser makes an address of is none.
    for (const reference of ["https://exa mple.com/", "http://[::1", "https://example.com:99999/"]) {
      expect(addressOf(reference, base), reference).toBeNull();
    }
  });
});

describe("redirects", () => {
  test("every hop is checked before it is followed", async () => {
    const { network, fetcher } = setup();
    network
      .on("https://www.example.com/a", redirect("https://app.example.org/b"))
      .on("https://app.example.org/b", redirect("/c", 307))
      .on("https://app.example.org/c", "c();");
    const result = await fetcher.get(input("https://www.example.com/a"));
    expect(result).toMatchObject({
      url: "https://www.example.com/a",
      finalUrl: "https://app.example.org/c",
      body: "c();",
    });
    expect(fetcher.report().downloaded[0]).toMatchObject({
      url: "https://www.example.com/a",
      finalUrl: "https://app.example.org/c",
      programme: "beta",
      redirects: ["https://app.example.org/b", "https://app.example.org/c"],
    });
    // Headers of the first programme do not travel to the host of the second.
    expect(network.requests.map((request) => request.headers["x-research"])).toEqual(["tester", undefined, undefined]);
  });

  test("an out-of-scope hop is recorded and not requested", async () => {
    const { network, fetcher } = setup();
    network
      .on("https://www.example.com/a", redirect("https://status.example.com/"))
      .on("https://www.example.com/b", redirect("https://cdn.example.net/x.js"))
      .on("https://www.example.com/c", redirect("ftp://www.example.com/file"));
    for (const path of ["a", "b", "c"]) expect(await fetcher.get(input(`https://www.example.com/${path}`))).toBeNull();
    expect(network.hosts).toEqual(["www.example.com"]);
    expect(fetcher.report().seenNotTouched).toEqual([
      {
        url: "https://cdn.example.net/x.js",
        host: "cdn.example.net",
        via: "redirect",
        from: "https://www.example.com/b",
      },
      {
        url: "https://status.example.com/",
        host: "status.example.com",
        via: "redirect",
        from: "https://www.example.com/a",
      },
    ]);
    expect(fetcher.report().failed).toEqual([
      {
        url: "ftp://www.example.com/file",
        reason: "invalid-url",
        status: null,
        detail: expect.any(String) as string,
        via: "redirect",
      },
    ]);
  });

  test("a redirect loop ends after the allowed number of hops", async () => {
    const { network, fetcher } = setup({ maxRedirects: 3 });
    network.on("https://www.example.com/loop", redirect("https://www.example.com/loop"));
    expect(await fetcher.get(input("https://www.example.com/loop"))).toBeNull();
    expect(network.requests).toHaveLength(4);
    expect(fetcher.report().failed[0]).toMatchObject({ reason: "too-many-redirects", status: 302 });
  });
});

describe("rate limiting and concurrency", () => {
  test("requests to one host are spaced by the rate of its programme", async () => {
    const { clock, network, fetcher } = setup();
    for (let i = 0; i < 4; i++) network.on(`https://www.example.com/${i}.js`, "x();");
    await Promise.all([0, 1, 2, 3].map((i) => fetcher.get(input(`https://www.example.com/${i}.js`))));
    // One request a second for this programme.
    expect(network.requests.map((request) => request.at)).toEqual([0, 1000, 2000, 3000]);
    expect(clock.time).toBe(3000);
  });

  test("a fractional rate is honoured: half a request a second is one every two seconds", async () => {
    const { clock, network, fetcher } = setup({
      scope: [
        "version: 1",
        "programmes:",
        "  - name: slow",
        '    include: ["example.com"]',
        "    request:",
        "      rate_limit: { requests_per_second: 0.5, concurrency: 1 }",
      ].join("\n"),
    });
    for (let i = 0; i < 3; i++) network.on(`https://example.com/${i}.js`, "x();");
    await Promise.all([0, 1, 2].map((i) => fetcher.get(input(`https://example.com/${i}.js`))));
    expect(network.requests.map((request) => request.at)).toEqual([0, 2000, 4000]);
    expect(clock.time).toBe(4000);
  });

  test("a very low rate is waited for in full, in steps that a timer can take", async () => {
    // The lowest rate a scope file can give: one request in a thousand seconds.
    const lowest = setup({
      scope: [
        "version: 1",
        "programmes:",
        "  - name: slow",
        '    include: ["example.com"]',
        "    request:",
        "      rate_limit: { requests_per_second: 0.001 }",
      ].join("\n"),
    });
    lowest.network.on("https://example.com/0.js", "x();").on("https://example.com/1.js", "x();");
    await Promise.all([0, 1].map((i) => lowest.fetcher.get(input(`https://example.com/${i}.js`))));
    expect(lowest.network.requests.map((request) => request.at)).toEqual([0, 1_000_000]);

    // A scope put together by hand may ask for less. One request in ten million seconds: the second one
    // waits that long, not one millisecond.
    const { network, fetcher } = setup({
      built: new Scope([
        {
          name: "glacial",
          include: [{ kind: "host", host: "example.com" }],
          exclude: [],
          request: { userAgent: null, headers: {}, requestsPerSecond: 0.0000001, concurrency: 4 },
        },
      ]),
    });
    network.on("https://example.com/0.js", "x();").on("https://example.com/1.js", "x();");
    await Promise.all([0, 1].map((i) => fetcher.get(input(`https://example.com/${i}.js`))));
    expect(network.requests.map((request) => request.at)).toEqual([0, 10_000_000_000]);

    // The clock of the system waits in steps, because one timer cannot wait longer than about 24 days.
    const steps: number[] = [];
    await sleepInSteps(5_000_000_000, (step) => {
      steps.push(step);
      return Promise.resolve();
    });
    expect(steps).toEqual([LONGEST_TIMER_MS, LONGEST_TIMER_MS, 5_000_000_000 - 2 * LONGEST_TIMER_MS]);
    expect(LONGEST_TIMER_MS).toBe(2_147_483_647);
    const none: number[] = [];
    await sleepInSteps(0, (step) => Promise.resolve(void none.push(step)));
    await sleepInSteps(-5, (step) => Promise.resolve(void none.push(step)));
    expect(none).toEqual([]);
    const short: number[] = [];
    await sleepInSteps(250, (step) => Promise.resolve(void short.push(step)));
    expect(short).toEqual([250]);
  });

  test("the default is two requests a second, and jitter only ever adds time", async () => {
    const { network, fetcher } = setup({ chance: 0.999 });
    for (let i = 0; i < 3; i++) network.on(`https://app.example.org/${i}.js`, "x();");
    for (let i = 0; i < 3; i++) await fetcher.get(input(`https://app.example.org/${i}.js`));
    const gaps = network.requests.slice(1).map((request, index) => request.at - (network.requests[index]?.at ?? 0));
    for (const gap of gaps) {
      expect(gap).toBeGreaterThanOrEqual(500);
      expect(gap).toBeLessThanOrEqual(625);
    }
  });

  test("hosts are limited separately", async () => {
    const { network, fetcher } = setup();
    network.on("https://a.example.com/x.js", "x();").on("https://b.example.com/x.js", "x();");
    await Promise.all([
      fetcher.get(input("https://a.example.com/x.js")),
      fetcher.get(input("https://b.example.com/x.js")),
    ]);
    expect(network.requests.map((request) => request.at)).toEqual([0, 0]);
  });

  test("no more requests are in flight than the programme allows", async () => {
    const { network, fetcher } = setup();
    let inFlight = 0;
    let most = 0;
    const gates: Array<() => void> = [];
    for (let i = 0; i < 6; i++) {
      network.on(`https://h${i}.example.com/x.js`, async () => {
        inFlight++;
        most = Math.max(most, inFlight);
        await new Promise<void>((resolve) => gates.push(resolve));
        inFlight--;
        return script("x();");
      });
    }
    const all = Promise.all([0, 1, 2, 3, 4, 5].map((i) => fetcher.get(input(`https://h${i}.example.com/x.js`))));
    for (let round = 0; round < 6; round++) {
      await new Promise((resolve) => setTimeout(resolve, 5));
      gates.splice(0).forEach((open) => open());
    }
    const results = await all;
    expect(results.every((result) => result !== null)).toBe(true);
    // The first programme allows two at a time.
    expect(most).toBe(2);
  });
});

describe("one host, however an address spells it", () => {
  test("the host of an address is written one way", () => {
    expect(hostOf(new URL("https://WWW.Example.COM./a.js"))).toBe("www.example.com");
    expect(hostOf(new URL("https://www.example.com/a.js"))).toBe("www.example.com");
    expect(hostOf(new URL("http://[::ffff:192.0.2.1]:8080/"))).toBe("192.0.2.1");
    expect(hostOf(new URL("http://[::ffff:c000:201]/"))).toBe("192.0.2.1");
    expect(hostOf(new URL("http://192.0.2.1/"))).toBe("192.0.2.1");
    expect(hostOf(new URL("http://[2001:DB8:0:0::1]/"))).toBe("[2001:db8::1]");
  });

  test("the rate of a host is counted once for all its spellings", async () => {
    // One request a second for this programme: to the host, not to each way of writing it.
    const spaced = async (urls: string[]): Promise<number[]> => {
      const { network, fetcher } = setup();
      for (const url of urls) network.on(new URL(url).href, "x();");
      await Promise.all(urls.map((url) => fetcher.get(input(url))));
      expect(network.requests).toHaveLength(urls.length);
      return network.requests.map((request) => request.at);
    };
    expect(
      await spaced([
        "https://www.example.com/0.js",
        "https://www.example.com./1.js",
        "https://WWW.example.com/2.js",
        "https://www.example.com./3.js",
      ]),
    ).toEqual([0, 1000, 2000, 3000]);
    expect(
      await spaced([
        "https://192.0.2.1/0.js",
        "https://[::ffff:192.0.2.1]/1.js",
        "https://[::FFFF:C000:201]/2.js",
        "https://[0:0:0:0:0:ffff:192.0.2.1]:443/3.js",
      ]),
    ).toEqual([0, 1000, 2000, 3000]);
    // Two hosts are still two hosts.
    expect(await spaced(["https://www.example.com/0.js", "https://api.example.com/1.js"])).toEqual([0, 0]);
  });

  test("a host that asked the tool to stop is left alone under every spelling", async () => {
    const { network, fetcher } = setup({ retries: 0 });
    network.on("https://www.example.com/a.js", () => status(429, "", { "retry-after": "1" }));
    network.on("https://www.example.com./b.js", "b();");
    network.on("https://192.0.2.1/a.js", () => status(429, "", { "retry-after": "1" }));
    network.on("https://[::ffff:c000:201]/b.js", "b();");
    expect(await fetcher.get(input("https://www.example.com/a.js"))).toBeNull();
    expect(await fetcher.get(input("https://www.example.com./b.js"))).toBeNull();
    expect(await fetcher.get(input("https://192.0.2.1/a.js"))).toBeNull();
    expect(await fetcher.get(input("https://[::ffff:192.0.2.1]/b.js"))).toBeNull();
    expect(network.urls).toEqual(["https://www.example.com/a.js", "https://192.0.2.1/a.js"]);
    expect(fetcher.report().failed.map((failure) => [failure.url, failure.reason])).toEqual([
      ["https://192.0.2.1/a.js", "rate-limited"],
      ["https://[::ffff:c000:201]/b.js", "host-backed-off"],
      ["https://www.example.com./b.js", "host-backed-off"],
      ["https://www.example.com/a.js", "rate-limited"],
    ]);
  });
});

describe("answers that mean slow down or stop", () => {
  test("Retry-After is honoured, then the request is tried again at a lower rate", async () => {
    const { clock, network, fetcher } = setup();
    network.on("https://www.example.com/a.js", (_request, count) =>
      count === 1 ? status(429, "slow down", { "retry-after": "7" }) : script("a();"),
    );
    const result = await fetcher.get(input("https://www.example.com/a.js"));
    expect(result?.body).toBe("a();");
    expect(network.requests).toHaveLength(2);
    expect(network.requests[1]?.at).toBeGreaterThanOrEqual(7000);
    expect(clock.sleeps).toContain(7000);
    expect(fetcher.report().failed).toEqual([]);
  });

  test("a host that keeps rate limiting is left alone for the rest of the run", async () => {
    const { network, fetcher } = setup({ retries: 1 });
    network.on("https://www.example.com/a.js", () => status(429, "", { "retry-after": "1" }));
    network.on("https://www.example.com/b.js", "b();").on("https://other.example.com/c.js", "c();");
    expect(await fetcher.get(input("https://www.example.com/a.js"))).toBeNull();
    expect(await fetcher.get(input("https://www.example.com/b.js"))).toBeNull();
    expect((await fetcher.get(input("https://other.example.com/c.js")))?.body).toBe("c();");
    expect(network.urls).toEqual([
      "https://www.example.com/a.js",
      "https://www.example.com/a.js",
      "https://other.example.com/c.js",
    ]);
    const failed = fetcher.report().failed;
    expect(failed.map((failure) => [failure.url, failure.reason, failure.status])).toEqual([
      ["https://www.example.com/a.js", "rate-limited", 429],
      ["https://www.example.com/b.js", "host-backed-off", null],
    ]);
    expect(failed[0]?.detail).toContain("stopped requesting this host");
  });

  test("a pause longer than the tool will wait is not waited for", async () => {
    const { clock, network, fetcher } = setup();
    network.on("https://www.example.com/a.js", () => status(503, "", { "retry-after": "86400" }));
    expect(await fetcher.get(input("https://www.example.com/a.js"))).toBeNull();
    expect(network.requests).toHaveLength(1);
    expect(clock.slept).toBe(0);
    expect(fetcher.report().failed[0]).toMatchObject({ reason: "rate-limited", status: 503 });
    expect(fetcher.report().failed[0]?.detail).toContain("86400 seconds");
  });

  test("a block page is reported and never retried or worked around", async () => {
    const { network, fetcher } = setup();
    network.on(
      "https://www.example.com/a.js",
      () =>
        new Response("<html><title>Attention Required</title>Please complete the CAPTCHA</html>", {
          status: 403,
          headers: { "content-type": "text/html" },
        }),
    );
    network.on("https://www.example.com/b.js", "b();");
    expect(await fetcher.get(input("https://www.example.com/a.js"))).toBeNull();
    expect(await fetcher.get(input("https://www.example.com/b.js"))).toBeNull();
    expect(network.requests).toHaveLength(1);
    expect(Object.keys(network.requests[0]?.headers ?? {}).sort()).toEqual(["accept", "user-agent", "x-research"]);
    expect(fetcher.report().failed.map((failure) => failure.reason)).toEqual(["blocked", "host-backed-off"]);
  });

  test("a challenge served with status 200 is a block too", async () => {
    const { network, fetcher } = setup();
    network.on(
      "https://www.example.com/a.js",
      () =>
        new Response("<!doctype html><html><body>Just a moment...</body></html>", {
          status: 200,
          headers: { "content-type": "text/html" },
        }),
    );
    expect(await fetcher.get(input("https://www.example.com/a.js"))).toBeNull();
    expect(fetcher.report().failed[0]?.reason).toBe("blocked");
  });

  test("three refusals in a row stop the tool on that host", async () => {
    const { network, fetcher } = setup();
    for (let i = 0; i < 5; i++) network.on(`https://www.example.com/${i}.js`, () => status(403, "Forbidden"));
    for (let i = 0; i < 5; i++) await fetcher.get(input(`https://www.example.com/${i}.js`));
    expect(network.requests).toHaveLength(3);
    expect(fetcher.report().failed.map((failure) => failure.reason)).toEqual([
      "http-error",
      "http-error",
      "blocked",
      "host-backed-off",
      "host-backed-off",
    ]);
  });
});

describe("request settings from the scope file", () => {
  /** One programme for www.example.com with the given request lines, and one without any for app.example.org. */
  const scopeWith = (...lines: string[]): string =>
    [
      "version: 1",
      "programmes:",
      "  - name: custom",
      '    include: ["www.example.com"]',
      "    request:",
      ...lines.map((line) => `      ${line}`),
      "  - name: plain",
      '    include: ["app.example.org"]',
    ].join("\n");

  /**
   * The same two programmes put together by hand. The reader refuses a value that cannot be sent, so the
   * check that the fetcher makes for itself can only be reached with a scope that did not come from a file.
   */
  const scopeOf = (request: Partial<RequestSettings>): Scope =>
    new Scope(
      ["custom:www.example.com", "plain:app.example.org"].map((pair, index) => {
        const [name = "", host = ""] = pair.split(":");
        const settings = { userAgent: null, headers: {}, requestsPerSecond: 2, concurrency: 4 };
        return {
          name,
          include: [{ kind: "host", host }],
          exclude: [],
          request: index === 0 ? { ...settings, ...request } : settings,
        };
      }),
    );
  const headersOf = (pairs: Array<[string, string]>): Record<string, string> => {
    const headers = Object.create(null) as Record<string, string>;
    for (const [name, value] of pairs) headers[name] = value;
    return headers;
  };

  test("the user agent and the headers of the programme are sent as the file has them", async () => {
    const { network, fetcher } = setup({
      scope: scopeWith('user_agent: "tool/1.0 (+contact)"', 'headers: { "X-Note": "a\\tb; c=d", "constructor": "c" }'),
    });
    network.on("https://www.example.com/a.js", "a();").on("https://app.example.org/b.js", "b();");
    expect((await fetcher.get(input("https://www.example.com/a.js")))?.body).toBe("a();");
    expect((await fetcher.get(input("https://app.example.org/b.js")))?.body).toBe("b();");
    expect(network.requests[0]?.headers).toEqual({
      "user-agent": "tool/1.0 (+contact)",
      accept: "application/javascript, text/javascript, */*;q=0.1",
      "x-note": "a\tb; c=d",
      constructor: "c",
    });
    expect(network.requests[1]?.headers).toEqual({
      "user-agent": "tool-default/0.0",
      accept: "application/javascript, text/javascript, */*;q=0.1",
    });
  });

  test("a header of the programme replaces the one of the tool, whatever its case", async () => {
    const { network, fetcher } = setup({
      scope: scopeWith(
        'user_agent: "from-user-agent/1"',
        'headers: { "user-agent": "from-headers/2", "ACCEPT": "text/plain" }',
      ),
    });
    network.on("https://www.example.com/a.js", "a();");
    expect((await fetcher.get(input("https://www.example.com/a.js")))?.body).toBe("a();");
    // No header is sent twice and none is merged into a list of values.
    expect(network.requests[0]?.headers).toEqual({ "user-agent": "from-headers/2", accept: "text/plain" });
  });

  test("the fetcher checks for itself that a value can be sent as it is, and never sends it in another shape", async () => {
    const control = "has a control character in it, a line break for example.";
    const blank = "starts or ends with white space.";
    const unsendable: Array<[request: Partial<RequestSettings>, sentence: string]> = [
      [{ headers: { "X-Note": "first\nsecond" } }, `The value of "X-Note" ${control}`],
      [{ headers: { "X-Note": "a\r\nX-Injected: 1" } }, `The value of "X-Note" ${control}`],
      // A line break or white space at the end would be dropped by the request function without a word.
      [{ headers: { "X-Note": "handle\n" } }, `The value of "X-Note" ${control}`],
      [{ headers: { "X-Note": "a\0b" } }, `The value of "X-Note" ${control}`],
      [{ headers: { "X-Note": "\x01abc" } }, `The value of "X-Note" ${control}`],
      [{ headers: { "X-Note": "abc\x1f" } }, `The value of "X-Note" ${control}`],
      [{ headers: { "X-Note": "a\x7fb" } }, `The value of "X-Note" ${control}`],
      [{ userAgent: "name/1\r\nX-Injected: 1" }, `The value of "User-Agent" ${control}`],
      [{ headers: { "X-Note": "\u{65e5}\u{672c}" } }, 'The value of "X-Note" is refused'],
      [{ headers: { "X-Note": " padded" } }, `The value of "X-Note" ${blank}`],
      [{ headers: { "X-Note": "padded\t" } }, `The value of "X-Note" ${blank}`],
      [{ userAgent: "  name/1.0  " }, `The value of "User-Agent" ${blank}`],
      [
        { headers: headersOf([["__proto__", "x"]]) },
        '"__proto__" is a header the HTTP client sets, drops or refuses by itself.',
      ],
    ];
    for (const [request, sentence] of unsendable) {
      const { clock, network, fetcher } = setup({ built: scopeOf(request) });
      network.on("https://www.example.com/a.js", "a();").on("https://app.example.org/b.js", "b();");
      expect(await fetcher.get(input("https://www.example.com/a.js")), sentence).toBeNull();
      expect(await fetcher.get(input("https://www.example.com/b.js")), sentence).toBeNull();
      // Nothing was sent to the host of that programme, and nothing was waited for or tried again.
      expect(network.requests, sentence).toEqual([]);
      expect(fetcher.requestCount).toBe(0);
      expect(clock.sleeps).toEqual([]);
      const failed = fetcher.report().failed;
      expect(failed.map((failure) => [failure.url, failure.reason, failure.status])).toEqual([
        ["https://www.example.com/a.js", "network-error", null],
        ["https://www.example.com/b.js", "network-error", null],
      ]);
      expect(failed[0]?.detail).toContain('Not requested: the request headers of programme "custom" cannot be sent.');
      expect(failed[0]?.detail).toContain(sentence);
      // The other programme is not affected.
      expect((await fetcher.get(input("https://app.example.org/b.js")))?.body).toBe("b();");
      expect(network.hosts).toEqual(["app.example.org"]);
    }
  });

  test("a scope put together by hand: a blank user agent is the default, and of two spellings of a name the later is sent", async () => {
    for (const blank of ["", "   "]) {
      const { network, fetcher } = setup({ built: scopeOf({ userAgent: blank }) });
      network.on("https://www.example.com/a.js", "a();");
      expect((await fetcher.get(input("https://www.example.com/a.js")))?.body).toBe("a();");
      expect(network.requests[0]?.headers["user-agent"], JSON.stringify(blank)).toBe("tool-default/0.0");
    }
    const { network, fetcher } = setup({
      built: scopeOf({ headers: { "X-A": "1", "x-a": "2", "X-Empty": "", "X-Latin": "caf\xe9" } }),
    });
    network.on("https://www.example.com/a.js", "a();");
    expect((await fetcher.get(input("https://www.example.com/a.js")))?.body).toBe("a();");
    expect(network.requests[0]?.headers).toMatchObject({ "x-a": "2", "x-empty": "", "x-latin": "caf\xe9" });
  });

  test("a header that the request function of Node overwrites is not sent, whatever its case", async () => {
    // No rule refuses this name, so the file loads. Node puts its own value in the header.
    for (const name of ["Sec-Fetch-Mode", "sec-fetch-mode", "SEC-FETCH-MODE"]) {
      const { clock, network, fetcher } = setup({ scope: scopeWith(`headers: { "${name}": "navigate" }`) });
      network.on("https://www.example.com/a.js", "a();");
      expect(await fetcher.get(input("https://www.example.com/a.js")), name).toBeNull();
      expect(network.requests, name).toEqual([]);
      expect(clock.sleeps, name).toEqual([]);
      expect(fetcher.report().failed[0]?.detail, name).toBe(
        `Not requested: the request headers of programme "custom" cannot be sent. "${name}" is a header the HTTP client sets, drops or refuses by itself.`,
      );
    }
  });

  /** What the request function of Node throws when it turns a request down before sending it. */
  const refusal = (message: string, code: string = "UND_ERR_INVALID_ARG"): Error =>
    Object.assign(new TypeError("fetch failed"), { cause: Object.assign(new Error(message), { code }) });

  test("a request the HTTP client turns down over a header is not tried again, for that address or the next", async () => {
    // A name this tool does not know as owned by the client, as another version of Node might treat it.
    const { clock, network, fetcher } = setup({ scope: scopeWith('headers: { "X-Odd": "1" }') });
    network
      .on("https://www.example.com/a.js", () => refusal("invalid x-odd header"))
      .on("https://www.example.com/b.js", () => refusal("invalid x-odd header"));
    expect(await fetcher.get(input("https://www.example.com/a.js"))).toBeNull();
    expect(await fetcher.get(input("https://www.example.com/b.js"))).toBeNull();
    // One call reached the request function, which sent nothing. There was no second try and no second call.
    expect(network.urls).toEqual(["https://www.example.com/a.js"]);
    expect(fetcher.requestCount).toBe(0);
    expect(clock.sleeps).toEqual([]);
    expect(fetcher.report().failed.map((failure) => failure.detail)).toEqual([
      'Not requested: the request headers of programme "custom" cannot be sent. The HTTP client refuses them: invalid x-odd header.',
      'Not requested: the request headers of programme "custom" cannot be sent. The HTTP client refuses them: invalid x-odd header.',
    ]);
  });

  test("addresses that stood in line when the client turned the headers down are not handed over or waited for", async () => {
    const { clock, network, fetcher } = setup({
      scope: scopeWith('headers: { "X-Odd": "1" }', "rate_limit: { requests_per_second: 1, concurrency: 1 }"),
    });
    const urls = [0, 1, 2, 3, 4, 5].map((i) => `https://www.example.com/${i}.js`);
    for (const url of urls) network.on(url, () => refusal("invalid x-odd header"));
    // All at once, as the command line tool starts them.
    const results = await Promise.all(urls.map((url) => fetcher.get(input(url))));
    expect(results).toEqual([null, null, null, null, null, null]);
    expect(network.urls).toEqual([urls[0]]);
    expect(fetcher.requestCount).toBe(0);
    expect(clock.time).toBe(0);
    expect(fetcher.report().failed).toHaveLength(6);
  });

  test("requests that were already waiting for their turn on the host are not handed over either", async () => {
    const { clock, network, fetcher } = setup({
      scope: scopeWith('headers: { "X-Odd": "1" }', "rate_limit: { requests_per_second: 1, concurrency: 3 }"),
    });
    const urls = [0, 1, 2].map((i) => `https://www.example.com/${i}.js`);
    for (const url of urls) network.on(url, () => refusal("invalid x-odd header"));
    // Three may be in flight, so all three are past the line and wait for their second on the host.
    const results = await Promise.all(urls.map((url) => fetcher.get(input(url))));
    expect(results).toEqual([null, null, null]);
    // The first was handed to the client and turned down. The other two woke up later and were not handed over.
    expect(network.urls).toEqual([urls[0]]);
    expect(network.requests.map((request) => request.at)).toEqual([0]);
    expect(clock.time).toBe(2000);
    expect(fetcher.requestCount).toBe(0);
    expect(fetcher.report().failed.map((failure) => failure.detail)).toEqual(
      Array.from(
        { length: 3 },
        () =>
          'Not requested: the request headers of programme "custom" cannot be sent. The HTTP client refuses them: invalid x-odd header.',
      ),
    );
  });

  test("a header named __proto__ in another case is a header like any other", async () => {
    // The request function drops the name in small letters only, so that spelling alone is not sent.
    for (const [name, sent] of [
      ["__PROTO__", true],
      ["__Proto__", true],
      ["__proto__", false],
    ] as const) {
      const seen: Array<string | null> = [];
      const fetcher = new ScopedFetcher({
        scope: parseScope(scopeWith(`headers: { "${name}": "x" }`)),
        userAgent: "tool-default/0.0",
        clock: new FakeClock(),
        fetch: (_input, init) => {
          seen.push(new Headers(init?.headers).get(name));
          return Promise.resolve(script("a();"));
        },
      });
      const result = await fetcher.get(input("https://www.example.com/a.js"));
      expect(result !== null, name).toBe(sent);
      expect(seen, name).toEqual(sent ? ["x"] : []);
    }
  });

  test("only a refusal over a header, from the client itself, counts as one", async () => {
    const others: Array<[label: string, error: unknown, detail: string]> = [
      ["another code", refusal("invalid x-odd header", "ECONNRESET"), "fetch failed (ECONNRESET)"],
      ["not about a header", refusal("invalid request path"), "fetch failed (UND_ERR_INVALID_ARG)"],
      ["no cause", new TypeError("fetch failed"), "fetch failed"],
      ["not an error", "boom", "boom"],
    ];
    for (const [label, error, detail] of others) {
      expect(clientRefusal(error), label).toBeNull();
      const { network, fetcher } = setup({ scope: scopeWith('headers: { "X-Odd": "1" }') });
      // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- a request function may reject with anything
      network.on("https://www.example.com/a.js", () => Promise.reject(error));
      expect(await fetcher.get(input("https://www.example.com/a.js")), label).toBeNull();
      // An error of the network: tried three times in all, and counted.
      expect(network.requests, label).toHaveLength(3);
      expect(fetcher.requestCount, label).toBe(3);
      expect(fetcher.report().failed[0]?.detail, label).toBe(`The request failed after 3 attempts: ${detail}`);
    }
    expect(clientRefusal(refusal("invalid keep-alive header"))).toBe("invalid keep-alive header");
    expect(clientRefusal(refusal("expect header not supported", "UND_ERR_NOT_SUPPORTED"))).toBe(
      "expect header not supported",
    );
  });

  test("a script is asked for as a script and a source map as JSON", async () => {
    const { network, fetcher } = setup();
    network.on("https://www.example.com/a.js", "a();").on("https://www.example.com/a.js.map", "{}");
    await fetcher.get(input("https://www.example.com/a.js"));
    await fetcher.get({ url: "https://www.example.com/a.js.map", role: "source-map", via: "source-map", from: null });
    expect(network.requests.map((request) => request.headers["accept"])).toEqual([
      "application/javascript, text/javascript, */*;q=0.1",
      "application/json, */*;q=0.1",
    ]);
  });

  test("an error of the network with a cause is still a network error and is retried", async () => {
    const { network, fetcher } = setup();
    network.on("https://www.example.com/a.js", () =>
      Object.assign(new TypeError("fetch failed"), {
        cause: Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" }),
      }),
    );
    expect(await fetcher.get(input("https://www.example.com/a.js"))).toBeNull();
    expect(network.requests).toHaveLength(3);
    expect(fetcher.requestCount).toBe(3);
    expect(fetcher.report().failed[0]?.detail).toBe("The request failed after 3 attempts: fetch failed (ECONNREFUSED)");
  });
});

describe("errors", () => {
  test("network errors are retried with a growing pause, then reported", async () => {
    const { clock, network, fetcher } = setup();
    network.on("https://www.example.com/a.js", () => new TypeError("connect failed"));
    expect(await fetcher.get(input("https://www.example.com/a.js"))).toBeNull();
    expect(network.requests).toHaveLength(3);
    expect(clock.sleeps.filter((sleep) => sleep === 1000 || sleep === 2000)).toEqual([1000, 2000]);
    expect(fetcher.report().failed[0]).toMatchObject({ reason: "network-error", status: null });
  });

  test("a timeout is reported as one", async () => {
    const { network, fetcher } = setup({ retries: 0 });
    network.on("https://www.example.com/a.js", () => Object.assign(new Error("timed out"), { name: "TimeoutError" }));
    expect(await fetcher.get(input("https://www.example.com/a.js"))).toBeNull();
    expect(fetcher.report().failed[0]?.reason).toBe("timeout");
  });

  test("server errors are retried; a missing file is not", async () => {
    const { network, fetcher } = setup();
    network.on("https://www.example.com/flaky.js", (_request, count) => (count < 3 ? status(502) : script("ok();")));
    network.on("https://www.example.com/down.js", () => status(500));
    expect((await fetcher.get(input("https://www.example.com/flaky.js")))?.body).toBe("ok();");
    expect(await fetcher.get(input("https://www.example.com/down.js"))).toBeNull();
    expect(await fetcher.get(input("https://www.example.com/missing.js"))).toBeNull();
    expect(network.urls.filter((url) => url.endsWith("flaky.js"))).toHaveLength(3);
    expect(network.urls.filter((url) => url.endsWith("down.js"))).toHaveLength(3);
    expect(network.urls.filter((url) => url.endsWith("missing.js"))).toHaveLength(1);
    expect(fetcher.report().failed.map((failure) => [failure.reason, failure.status])).toEqual([
      ["http-error", 500],
      ["http-error", 404],
    ]);
  });

  test("an HTML page where a script was expected, and an answer that is too large", async () => {
    const { network, fetcher } = setup({ maxBytes: 100 });
    network.on(
      "https://www.example.com/spa.js",
      () =>
        new Response("<!doctype html><html><body>app shell</body></html>", {
          status: 200,
          headers: { "content-type": "text/html; charset=utf-8" },
        }),
    );
    network.on("https://www.example.com/big.js", () => script("x".repeat(500)));
    network.on("https://www.example.com/declared.js", () => script("y", { "content-length": "5000" }));
    for (const name of ["spa", "big", "declared"])
      expect(await fetcher.get(input(`https://www.example.com/${name}.js`))).toBeNull();
    expect(fetcher.report().failed.map((failure) => [failure.url.split("/").pop(), failure.reason])).toEqual([
      ["big.js", "too-large"],
      ["declared.js", "too-large"],
      ["spa.js", "not-javascript"],
    ]);
  });
});
