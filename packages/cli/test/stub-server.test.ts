import type { Report } from "@repo/core";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, afterEach, beforeAll, describe, expect, test } from "vitest";
import { clientRefusal } from "../src/net/fetcher.ts";
import { cleanUp, cli } from "./harness.ts";

/**
 * The same rules with real HTTP: two small servers on 127.0.0.1 and the real
 * request function. "127.0.0.1" is in scope and "localhost" is not, although
 * both lead to this machine, because scope is decided on the name and names
 * are never resolved.
 */
interface Stub {
  server: Server;
  port: number;
  requests: Array<{ url: string; headers: IncomingMessage["headers"] }>;
}

async function start(
  handler: (
    request: IncomingMessage,
    stub: Stub,
  ) => { status: number; headers?: Record<string, string>; body?: string },
): Promise<Stub> {
  const stub: Stub = { server: createServer(), port: 0, requests: [] };
  stub.server.on("request", (request, response) => {
    stub.requests.push({ url: request.url ?? "", headers: request.headers });
    const answer = handler(request, stub);
    response.writeHead(answer.status, answer.headers ?? {});
    response.end(answer.body ?? "");
  });
  await new Promise<void>((resolve) => stub.server.listen(0, "127.0.0.1", resolve));
  stub.port = (stub.server.address() as AddressInfo).port;
  return stub;
}

let inScope: Stub;
let outOfScope: Stub;

beforeAll(async () => {
  outOfScope = await start(() => ({
    status: 200,
    headers: { "content-type": "application/javascript" },
    body: "never();",
  }));
  inScope = await start((request, stub) => {
    const js = { "content-type": "application/javascript" };
    switch (request.url) {
      case "/app.js":
        return { status: 200, headers: js, body: 'fetch("/api/served");\n//# sourceMappingURL=app.js.map' };
      case "/app.js.map":
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            version: 3,
            sources: ["src/a.ts"],
            sourcesContent: ["export {};"],
            names: [],
            mappings: "",
          }),
        };
      case "/hop":
        return { status: 302, headers: { location: "/app.js" } };
      case "/leaves":
        return { status: 302, headers: { location: `http://localhost:${outOfScope.port}/evil.js` } };
      case "/as-number":
        return { status: 302, headers: { location: `http://2130706433:${stub.port}/app.js` } };
      case "/as-hex":
        return { status: 302, headers: { location: `//0x7f.0.0.1:${stub.port}/app.js` } };
      case "/busy":
        return stub.requests.filter((entry) => entry.url === "/busy").length === 1
          ? { status: 429, headers: { "retry-after": "1" } }
          : { status: 200, headers: js, body: 'fetch("/api/after-wait");' };
      default:
        return { status: 404, body: "no" };
    }
  });
});

afterAll(async () => {
  await Promise.all([inScope, outOfScope].map((stub) => new Promise((resolve) => stub.server.close(resolve))));
});

afterEach(cleanUp);

const SCOPE = [
  "version: 1",
  "programmes:",
  "  - name: local-stub",
  '    include: ["127.0.0.1"]',
  "    request:",
  '      user_agent: "stub-test/1.0"',
  '      headers: { "X-Research": "stub" }',
  "      rate_limit: { requests_per_second: 50, concurrency: 2 }",
].join("\n");

describe("against a local stub server, with real requests", () => {
  test("in-scope addresses are downloaded with the programme settings; the out-of-scope host is never contacted", async () => {
    const base = `http://127.0.0.1:${inScope.port}`;
    const urls = [
      `${base}/app.js`,
      `${base}/hop`,
      `${base}/leaves`,
      `http://localhost:${outOfScope.port}/direct.js`,
      `${base}/missing.js`,
    ];
    const run = await cli(["--scope", "scope.yaml", "--urls", "urls.txt", "-q"], {
      fetch: globalThis.fetch,
      files: { "scope.yaml": SCOPE, "urls.txt": urls.join("\n") },
    });
    expect(run.code).toBe(4);
    const report = JSON.parse(run.stdout) as Report;

    expect(outOfScope.requests).toEqual([]);
    expect(report.network?.seenNotTouched).toEqual([
      { url: `http://localhost:${outOfScope.port}/direct.js`, host: "localhost", via: "input", from: null },
      {
        url: `http://localhost:${outOfScope.port}/evil.js`,
        host: "localhost",
        via: "redirect",
        from: `${base}/leaves`,
      },
    ]);
    expect(
      report.network?.downloaded.map((item) => [
        item.url.replace(base, ""),
        item.finalUrl.replace(base, ""),
        item.role,
      ]),
    ).toEqual([
      ["/app.js", "/app.js", "script"],
      ["/app.js.map", "/app.js.map", "source-map"],
      ["/app.js.map", "/app.js.map", "source-map"],
      ["/hop", "/app.js", "script"],
    ]);
    expect(report.network?.failed.map((item) => [item.url.replace(base, ""), item.reason, item.status])).toEqual([
      ["/missing.js", "http-error", 404],
    ]);

    for (const request of inScope.requests) {
      expect(request.headers["user-agent"]).toBe("stub-test/1.0");
      expect(request.headers["x-research"]).toBe("stub");
      expect(request.headers["cookie"]).toBeUndefined();
      expect(request.headers["x-forwarded-for"]).toBeUndefined();
    }
    // Both scripts have the same content, so they are analysed once.
    expect(report.files).toHaveLength(1);
    expect(report.files[0]?.duplicates).toHaveLength(1);
    expect(report.findings.endpoints.map((endpoint) => endpoint.path)).toEqual(["/api/served"]);
    expect(report.findings.sourceMaps[0]?.map?.sourcesWithContent).toBe(1);
  });

  test("this machine in another notation is not requested, though a request would reach it", async () => {
    // 2130706433, 0x7f.0.0.1, 127.1 and 127.0.0.01 are 127.0.0.1 to the request function, and 127.0.0.1 is in
    // scope. A host is checked as it is written (rule 24), so each is seen and not touched.
    const before = inScope.requests.length;
    const port = inScope.port;
    const base = `http://127.0.0.1:${port}`;
    const odd = ["2130706433", "0x7f.0.0.1", "127.1", "127.0.0.01"];
    const urls = [...odd.map((host) => `http://${host}:${port}/app.js`), `${base}/as-number`, `${base}/as-hex`];
    const run = await cli(["--scope", "scope.yaml", ...urls, "-q"], {
      fetch: globalThis.fetch,
      files: { "scope.yaml": SCOPE },
    });
    const report = JSON.parse(run.stdout) as Report;
    expect(report.network?.downloaded).toEqual([]);
    expect(report.network?.failed).toEqual([]);
    expect(
      report.network?.seenNotTouched.map((item) => [item.via, item.url, item.host, item.from].join(" ")).sort(),
    ).toEqual(
      [
        ...odd.map((host) => `input http://${host}:${port}/app.js ${host} `),
        `redirect http://2130706433:${port}/app.js 2130706433 ${base}/as-number`,
        `redirect http://0x7f.0.0.1:${port}/app.js 0x7f.0.0.1 ${base}/as-hex`,
      ].sort(),
    );
    // The two addresses that redirect were requested, and nothing after them.
    expect(
      inScope.requests
        .slice(before)
        .map((request) => request.url)
        .sort(),
    ).toEqual(["/as-hex", "/as-number"]);
    expect(run.code).toBe(0);
    // In its plain form the same address is requested.
    const plain = await cli(["--scope", "scope.yaml", `${base}/app.js`, "--no-source-maps", "-q"], {
      fetch: globalThis.fetch,
      files: { "scope.yaml": SCOPE },
    });
    expect((JSON.parse(plain.stdout) as Report).network?.downloaded.map((item) => item.url)).toEqual([
      `${base}/app.js`,
    ]);
  });

  test("a header that the rules refuse stops the run before anything is sent", async () => {
    for (const [name, value] of [
      ["Keep-Alive", "timeout=5"],
      ["Upgrade", "websocket"],
      ["Expect", "100-continue"],
    ] as const) {
      const before = inScope.requests.length;
      const run = await cli(["--scope", "scope.yaml", `http://127.0.0.1:${inScope.port}/app.js`, "-q"], {
        fetch: globalThis.fetch,
        files: {
          "scope.yaml": SCOPE.replace('{ "X-Research": "stub" }', `{ "X-Research": "stub", "${name}": "${value}" }`),
        },
      });
      expect(run.code, name).toBe(3);
      expect(run.stderr, name).toContain(`"${name}" is refused because the HTTP client owns it`);
      expect(run.stdout, name).toBe("");
      expect(inScope.requests.length, name).toBe(before);
    }
  });

  test("a header that Node would overwrite means nothing is sent, and the report says why", async () => {
    // No rule refuses Sec-Fetch-Mode, so the file loads. The request function would send its own value.
    const before = inScope.requests.length;
    const base = `http://127.0.0.1:${inScope.port}`;
    const run = await cli(["--scope", "scope.yaml", `${base}/app.js`, `${base}/hop`, "-q"], {
      fetch: globalThis.fetch,
      files: {
        "scope.yaml": SCOPE.replace(
          '{ "X-Research": "stub" }',
          '{ "X-Research": "stub", "Sec-Fetch-Mode": "navigate" }',
        ),
      },
    });
    expect(inScope.requests.length).toBe(before);
    const failed = (JSON.parse(run.stdout) as Report).network?.failed ?? [];
    expect(failed.map((item) => [item.url.replace(base, ""), item.reason, item.detail])).toEqual(
      ["/app.js", "/hop"].map((path) => [
        path,
        "network-error",
        'Not requested: the request headers of programme "local-stub" cannot be sent. "Sec-Fetch-Mode" is a header the HTTP client sets, drops or refuses by itself.',
      ]),
    );
    expect(run.code).toBe(4);
  });

  test("when the real request function turns a request down over a header, that is recognised and nothing was sent", async () => {
    const url = `http://127.0.0.1:${inScope.port}/app.js`;
    for (const [name, value] of [
      ["Keep-Alive", "timeout=5"],
      ["Upgrade", "websocket"],
      ["Expect", "100-continue"],
    ] as const) {
      const before = inScope.requests.length;
      let failure: unknown = null;
      try {
        await (await fetch(url, { headers: { [name]: value } })).text();
      } catch (error) {
        failure = error;
      }
      if (failure === null) {
        // A version of Node that sends this header: then it arrives as it was given.
        expect(inScope.requests.at(-1)?.headers[name.toLowerCase()], name).toBe(value);
      } else {
        expect(clientRefusal(failure), name).toMatch(/header/);
        expect(inScope.requests.length, name).toBe(before);
      }
    }
  });

  test("the headers of the scope file arrive once each, and one of them can replace a header of the tool", async () => {
    const before = inScope.requests.length;
    const run = await cli(["--scope", "scope.yaml", `http://127.0.0.1:${inScope.port}/hop`, "-q"], {
      fetch: globalThis.fetch,
      files: {
        "scope.yaml": SCOPE.replace(
          '{ "X-Research": "stub" }',
          '{ "X-Research": "stub; team=red", "ACCEPT": "text/javascript", "constructor": "c" }',
        ),
      },
    });
    expect(run.code).toBe(0);
    const received = inScope.requests.slice(before);
    expect(received.map((request) => request.url)).toEqual(["/hop", "/app.js", "/app.js.map"]);
    for (const request of received) {
      expect(request.headers["user-agent"]).toBe("stub-test/1.0");
      expect(request.headers["x-research"]).toBe("stub; team=red");
      expect(request.headers["accept"]).toBe("text/javascript");
      expect(request.headers["constructor"]).toBe("c");
      expect(request.headers["host"]).toBe(`127.0.0.1:${inScope.port}`);
    }
  });

  test("a 429 with Retry-After is waited out for real and then retried once", async () => {
    const started = Date.now();
    const run = await cli(["--scope", "scope.yaml", `http://127.0.0.1:${inScope.port}/busy`, "-q"], {
      fetch: globalThis.fetch,
      clock: "system",
      files: { "scope.yaml": SCOPE },
    });
    expect(run.code).toBe(0);
    expect(Date.now() - started).toBeGreaterThanOrEqual(1000);
    expect(inScope.requests.filter((request) => request.url === "/busy")).toHaveLength(2);
    expect((JSON.parse(run.stdout) as Report).findings.endpoints.map((endpoint) => endpoint.path)).toEqual([
      "/api/after-wait",
    ]);
  });
});
