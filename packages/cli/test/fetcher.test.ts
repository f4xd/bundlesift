import { describe, expect, test } from "vitest";
import { ScopedFetcher, parseHttpUrl, type ResourceRequest } from "../src/net/fetcher.ts";
import { parseScope } from "../src/scope/scope.ts";
import { FakeClock, FakeNetwork, redirect, SCOPE, script, status } from "./support.ts";

function setup(
  options: { retries?: number; maxRedirects?: number; maxBytes?: number; chance?: number; scope?: string } = {},
) {
  const clock = new FakeClock(options.chance ?? 0);
  const network = new FakeNetwork(clock);
  const fetcher = new ScopedFetcher({
    scope: parseScope(options.scope ?? SCOPE),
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

  test("a userinfo trick or an unusual IP notation does not change which host is checked", async () => {
    const { network, fetcher } = setup();
    network.on("https://192.0.2.1/a.js", "ok();");
    // 3221225985 is 192.0.2.1 as one number. It is in scope, and it is requested in its usual form.
    expect((await fetcher.get(input("https://3221225985/a.js")))?.finalUrl).toBe("https://192.0.2.1/a.js");
    // Here the host is evil.test and "www.example.com" is only a user name.
    expect(await fetcher.get(input("https://www.example.com@evil.test/a.js"))).toBeNull();
    expect(await fetcher.get(input("https://www.example.com%2f@evil.test/a.js"))).toBeNull();
    expect(network.hosts).toEqual(["192.0.2.1"]);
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

  test("a blank user agent means the default of the tool", async () => {
    for (const blank of ['""', '"   "']) {
      const { network, fetcher } = setup({ scope: scopeWith(`user_agent: ${blank}`) });
      network.on("https://www.example.com/a.js", "a();");
      expect((await fetcher.get(input("https://www.example.com/a.js")))?.body).toBe("a();");
      expect(network.requests[0]?.headers["user-agent"], blank).toBe("tool-default/0.0");
    }
  });

  test("a header of the programme replaces the one of the tool, whatever its case, and the later one wins", async () => {
    const { network, fetcher } = setup({
      scope: scopeWith(
        'user_agent: "from-user-agent/1"',
        'headers: { "user-agent": "from-headers/2", "ACCEPT": "text/plain", "X-A": "1", "x-a": "2", "constructor": "c" }',
      ),
    });
    network.on("https://www.example.com/a.js", "a();");
    expect((await fetcher.get(input("https://www.example.com/a.js")))?.body).toBe("a();");
    // No header is sent twice and none is merged into a list of values.
    expect(network.requests[0]?.headers).toEqual({
      "user-agent": "from-headers/2",
      accept: "text/plain",
      "x-a": "2",
      constructor: "c",
    });
  });

  test("a value that cannot be sent as it is written is never sent in another shape", async () => {
    const unsendable: Array<[lines: string[], sentence: string]> = [
      [['headers: { "X-Note": "first\\nsecond" }'], 'The value of "X-Note" has a control character'],
      [['headers: { "X-Note": "a\\r\\nX-Injected: 1" }'], 'The value of "X-Note" has a control character'],
      // A line break at the end would be dropped by the request function without a word.
      [['headers: { "X-Note": "handle\\n" }'], 'The value of "X-Note" has a control character'],
      [["headers:", "  X-Note: |", "    handle"], 'The value of "X-Note" has a control character'],
      [['headers: { "X-Note": "a\\0b" }'], 'The value of "X-Note" has a control character'],
      [['headers: { "X-Note": "a\\x01b" }'], 'The value of "X-Note" has a control character'],
      [['headers: { "X-Note": "a\\x7Fb" }'], 'The value of "X-Note" has a control character'],
      [['user_agent: "name/1\\r\\nX-Injected: 1"'], 'The value of "User-Agent" has a control character'],
      [['headers: { "X-Note": "\\u65E5\\u672C" }'], 'The value of "X-Note" is refused'],
      [['headers: { "__proto__": "x" }'], 'A header named "__proto__" cannot be sent.'],
    ];
    for (const [lines, sentence] of unsendable) {
      const { clock, network, fetcher } = setup({ scope: scopeWith(...lines) });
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

  test("a tab inside a value, and spaces around it, are fine", async () => {
    const { network, fetcher } = setup({ scope: scopeWith('headers: { "X-Note": " a\\tb ", "X-Empty": "" }') });
    network.on("https://www.example.com/a.js", "a();");
    expect((await fetcher.get(input("https://www.example.com/a.js")))?.body).toBe("a();");
    expect(network.requests[0]?.headers["x-note"]).toBe("a\tb");
    expect(network.requests[0]?.headers["x-empty"]).toBe("");
  });

  test("a request the HTTP client turns down over a header is not tried again, for that address or the next", async () => {
    const { clock, network, fetcher } = setup({ scope: scopeWith('headers: { "Keep-Alive": "timeout=5" }') });
    // What the request function of Node throws for a header it does not let a caller set.
    const refusal = (): Error =>
      Object.assign(new TypeError("fetch failed"), {
        cause: Object.assign(new Error("invalid keep-alive header"), { code: "UND_ERR_INVALID_ARG" }),
      });
    network.on("https://www.example.com/a.js", refusal).on("https://www.example.com/b.js", refusal);
    expect(await fetcher.get(input("https://www.example.com/a.js"))).toBeNull();
    expect(await fetcher.get(input("https://www.example.com/b.js"))).toBeNull();
    // One call reached the request function, which sent nothing. There was no second try and no second call.
    expect(network.urls).toEqual(["https://www.example.com/a.js"]);
    expect(fetcher.requestCount).toBe(0);
    expect(clock.sleeps.filter((sleep) => sleep >= 1000)).toEqual([]);
    expect(fetcher.report().failed.map((failure) => failure.detail)).toEqual([
      'Not requested: the request headers of programme "custom" cannot be sent. The HTTP client refuses them: invalid keep-alive header.',
      'Not requested: the request headers of programme "custom" cannot be sent. The HTTP client refuses them: invalid keep-alive header.',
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
