import type { Report } from "@repo/core";
import { afterEach, describe, expect, test } from "vitest";
import { cleanUp, cli } from "./harness.ts";
import { FakeClock, FakeNetwork, redirect, SCOPE, script, status } from "./support.ts";

afterEach(cleanUp);

const report = (text: string): Report => JSON.parse(text) as Report;

const MAP = JSON.stringify({
  version: 3,
  file: "app.js",
  sources: ["webpack:///./src/index.ts", "webpack:///../../../../etc/cron.d/job", "webpack:///./.git/config"],
  sourcesContent: ["export const a = 1;\n", "* * * * * root true\n", "[core]\n"],
  names: [],
  mappings: "",
});

describe("no scope file, no network", () => {
  test("an address without --scope is refused, with the reason, before anything is sent", async () => {
    const network = new FakeNetwork();
    const run = await cli(["https://www.example.com/app.js"], { network });
    expect(run.code).toBe(2);
    expect(run.stderr).toContain("only sends requests that a scope file allows");
    expect(run.stderr).toContain("--scope <file>");
    expect(run.stdout).toBe("");
    expect(network.requests).toEqual([]);
  });

  test("an address list without --scope is refused too, also next to local files", async () => {
    const network = new FakeNetwork();
    const run = await cli(["app.js", "--urls", "urls.txt"], {
      network,
      files: { "app.js": "a();", "urls.txt": "https://www.example.com/app.js\n" },
    });
    expect(run.code).toBe(2);
    expect(run.stdout).toBe("");
    expect(network.requests).toEqual([]);
  });

  test("a scope file that is invalid or missing stops the run with exit code 3", async () => {
    const network = new FakeNetwork();
    const invalid = await cli(["https://www.example.com/app.js", "--scope", "scope.yaml"], {
      network,
      files: { "scope.yaml": 'version: 1\nprogrammes:\n  - name: a\n    include: ["*"]\n    excludes: []\n' },
    });
    expect(invalid.code).toBe(3);
    expect(invalid.stderr).toContain("scope.yaml is not valid");
    expect(invalid.stderr).toContain('unknown key "excludes"');
    expect(invalid.stderr).toContain('"*" uses "*" in a place that is not allowed');
    const missing = await cli(["https://www.example.com/app.js", "--scope", "nowhere.yaml"], { network });
    expect(missing.code).toBe(3);
    expect(missing.stderr).toContain("cannot be read");
    expect(network.requests).toEqual([]);
  });

  test("a scope file that is too long or is not UTF-8 is refused, and one that is too long is not read", async () => {
    const network = new FakeNetwork();
    const fine = 'version: 1\nprogrammes:\n  - name: a\n    include: ["www.example.com"]\n';
    const long = await cli(["https://www.example.com/app.js", "--scope", "scope.yaml"], {
      network,
      files: { "scope.yaml": `${fine}# ${"x".repeat(1_200_000)}` },
    });
    expect(long.code).toBe(3);
    expect(long.stderr).toContain(
      `scope.yaml is not valid:\n  - The file is ${fine.length + 2 + 1_200_000} bytes long. A scope file has at most 1048576 bytes (1 MiB).`,
    );
    // A file in another encoding: the byte 0xFC is a letter in Latin-1 and nothing at all in UTF-8.
    const encode = (text: string): Uint8Array => new TextEncoder().encode(text);
    const latin1 = Uint8Array.from([
      ...encode('version: 1\nprogrammes:\n  - name: a\n    include: ["b'),
      0xfc,
      ...encode('cher.example"]\n'),
    ]);
    const other = await cli(["https://www.example.com/app.js", "--scope", "scope.yaml"], {
      network,
      files: { "scope.yaml": latin1 },
    });
    expect(other.code).toBe(3);
    expect(other.stderr).toContain("scope.yaml is not valid:\n  - The file is not UTF-8 text.");
    expect(network.requests).toEqual([]);
  });

  test("local files need no scope file, and one that is given is still checked", async () => {
    const fine = await cli(["app.js", "-q"], { files: { "app.js": "a();" } });
    expect(fine.code).toBe(0);
    const checked = await cli(["app.js", "--scope", "scope.yaml"], {
      files: { "app.js": "a();", "scope.yaml": "version: 9\n" },
    });
    expect(checked.code).toBe(3);
  });
});

describe("a run that uses the network", () => {
  function network(): FakeNetwork {
    return new FakeNetwork()
      .on("https://www.example.com/static/app.js", () =>
        script('fetch("/api/from-app"); const h = "https://api.example.com/v1";\n//# sourceMappingURL=app.js.map'),
      )
      .on(
        "https://www.example.com/static/app.js.map",
        () => new Response(MAP, { headers: { "content-type": "application/json" } }),
      )
      .on("https://www.example.com/moved.js", redirect("https://app.example.org/final.js"))
      .on("https://app.example.org/final.js", () =>
        script('fetch("/api/from-final");\n//# sourceMappingURL=https://cdn.example.net/maps/final.js.map'),
      )
      .on("https://www.example.com/leaves.js", redirect("https://status.example.com/leaves.js"))
      .on("https://www.example.com/gone.js", () => status(404));
  }

  const URLS = [
    "https://www.example.com/static/app.js",
    '{"url": "https://www.example.com/moved.js", "source": "crawl"}',
    "https://www.example.com/leaves.js",
    "https://www.example.com/gone.js",
    "https://cdn.example.net/vendor.js",
    "https://status.example.com/status.js",
    "https://www.example.com/static/app.js",
  ].join("\n");

  test("only in-scope hosts are requested; everything else is seen, not touched", async () => {
    const net = network();
    const run = await cli(["--scope", "scope.yaml", "--urls", "urls.txt"], {
      network: net,
      files: { "scope.yaml": SCOPE, "urls.txt": URLS },
    });
    // One address answered 404, so the run is complete but partial.
    expect(run.code).toBe(4);
    expect(net.hosts).toEqual(["app.example.org", "www.example.com"]);
    // The repeated address is requested once.
    expect(net.urls.filter((url) => url === "https://www.example.com/static/app.js")).toHaveLength(1);

    const parsed = report(run.stdout);
    expect(parsed.network?.programmes).toEqual(["alpha", "beta"]);
    expect(parsed.network?.downloaded.map((item) => [item.url, item.finalUrl, item.programme, item.role])).toEqual([
      ["https://www.example.com/moved.js", "https://app.example.org/final.js", "beta", "script"],
      ["https://www.example.com/static/app.js", "https://www.example.com/static/app.js", "alpha", "script"],
      ["https://www.example.com/static/app.js.map", "https://www.example.com/static/app.js.map", "alpha", "source-map"],
    ]);
    expect(parsed.network?.seenNotTouched).toEqual([
      {
        url: "https://cdn.example.net/maps/final.js.map",
        host: "cdn.example.net",
        via: "source-map",
        from: "https://app.example.org/final.js",
      },
      { url: "https://cdn.example.net/vendor.js", host: "cdn.example.net", via: "input", from: null },
      {
        url: "https://status.example.com/leaves.js",
        host: "status.example.com",
        via: "redirect",
        from: "https://www.example.com/leaves.js",
      },
      { url: "https://status.example.com/status.js", host: "status.example.com", via: "input", from: null },
    ]);
    expect(parsed.network?.failed.map((item) => [item.url, item.reason, item.status])).toEqual([
      ["https://www.example.com/gone.js", "http-error", 404],
    ]);
    expect(run.stderr).toContain("3 downloaded, 4 out of scope (seen, not touched), 1 failed");
  });

  test("downloaded scripts are analysed under the address that was asked for", async () => {
    const run = await cli(["--scope", "scope.yaml", "--urls", "urls.txt", "-q"], {
      network: network(),
      files: { "scope.yaml": SCOPE, "urls.txt": URLS },
    });
    const parsed = report(run.stdout);
    expect(parsed.files.map((file) => file.name)).toEqual([
      "https://www.example.com/moved.js",
      "https://www.example.com/static/app.js",
    ]);
    expect(parsed.findings.endpoints.map((endpoint) => endpoint.path)).toEqual(["/api/from-app", "/api/from-final"]);
    // The site comes from where each script was really served.
    expect(parsed.options.sites).toEqual(["example.com", "example.org"]);
    expect(parsed.findings.hosts.find((host) => host.host === "api.example.com")?.group).toBe("same-site");
  });

  test("a source map is loaded only when its own address is in scope", async () => {
    const run = await cli(["--scope", "scope.yaml", "--urls", "urls.txt", "-q"], {
      network: network(),
      files: { "scope.yaml": SCOPE, "urls.txt": URLS },
    });
    const maps = report(run.stdout).findings.sourceMaps;
    expect(maps.map((map) => [map.location.file, map.resolvedUrl, map.map?.sources ?? null])).toEqual([
      ["https://www.example.com/moved.js", "https://cdn.example.net/maps/final.js.map", null],
      ["https://www.example.com/static/app.js", "https://www.example.com/static/app.js.map", 3],
    ]);
  });

  test("--no-source-maps leaves the maps alone", async () => {
    const net = network();
    const run = await cli(
      ["--scope", "scope.yaml", "https://www.example.com/static/app.js", "--no-source-maps", "-q"],
      {
        network: net,
        files: { "scope.yaml": SCOPE },
      },
    );
    expect(run.code).toBe(0);
    expect(net.urls).toEqual(["https://www.example.com/static/app.js"]);
    expect(report(run.stdout).findings.sourceMaps[0]?.map).toBeNull();
  });

  test("--site replaces the site taken from the address", async () => {
    const run = await cli(
      ["--scope", "scope.yaml", "https://www.example.com/static/app.js", "--site", "example.net", "-q"],
      {
        network: network(),
        files: { "scope.yaml": SCOPE },
      },
    );
    const parsed = report(run.stdout);
    expect(parsed.options.sites).toEqual(["example.net"]);
    expect(parsed.findings.hosts.find((host) => host.host === "api.example.com")?.group).toBe("third-party");
  });

  test("a map announced by a response header", async () => {
    const net = new FakeNetwork()
      .on("https://www.example.com/h.js", () => script("a();", { SourceMap: "/maps/h.js.map" }))
      .on("https://www.example.com/maps/h.js.map", () => new Response(MAP));
    const run = await cli(["--scope", "scope.yaml", "https://www.example.com/h.js", "-q"], {
      network: net,
      files: { "scope.yaml": SCOPE },
    });
    const maps = report(run.stdout).findings.sourceMaps;
    expect(maps).toHaveLength(1);
    expect(maps[0]).toMatchObject({
      via: "header",
      reference: "/maps/h.js.map",
      resolvedUrl: "https://www.example.com/maps/h.js.map",
    });
    expect(maps[0]?.map?.sourcesWithContent).toBe(3);
  });

  test("a map whose address writes a host in another notation is not loaded", async () => {
    // 192.0.2.1 is in scope. A reference that writes it as one number or in hexadecimal is seen, not touched.
    const net = new FakeNetwork()
      .on("https://www.example.com/n.js", "a();\n//# sourceMappingURL=https://3221225985/maps/n.js.map")
      .on("https://www.example.com/x.js", () => script("b();", { SourceMap: "//0xc0.0.2.1/maps/x.js.map" }))
      .on("https://www.example.com/p.js", "c();\n//# sourceMappingURL=https://192.0.2.1/maps/p.js.map")
      .on("https://192.0.2.1/maps/n.js.map", () => new Response(MAP))
      .on("https://192.0.2.1/maps/x.js.map", () => new Response(MAP))
      .on("https://192.0.2.1/maps/p.js.map", () => new Response(MAP));
    const urls = ["n", "x", "p"].map((name) => `https://www.example.com/${name}.js`);
    const run = await cli(["--scope", "scope.yaml", ...urls, "-q"], { network: net, files: { "scope.yaml": SCOPE } });
    expect(run.code).toBe(0);
    expect(net.urls.filter((url) => url.endsWith(".map"))).toEqual(["https://192.0.2.1/maps/p.js.map"]);
    expect(report(run.stdout).network?.seenNotTouched).toEqual([
      {
        url: "https://0xc0.0.2.1/maps/x.js.map",
        host: "0xc0.0.2.1",
        via: "source-map",
        from: "https://www.example.com/x.js",
      },
      {
        url: "https://3221225985/maps/n.js.map",
        host: "3221225985",
        via: "source-map",
        from: "https://www.example.com/n.js",
      },
    ]);
  });

  test("a rate-limited host is backed off from and the run says so", async () => {
    const clock = new FakeClock();
    const net = new FakeNetwork(clock)
      .on("https://www.example.com/a.js", () => status(429, "", { "retry-after": "600" }))
      .on("https://www.example.com/b.js", "b();")
      .on("https://app.example.org/c.js", 'fetch("/api/c");');
    const run = await cli(
      [
        "--scope",
        "scope.yaml",
        "https://www.example.com/a.js",
        "https://www.example.com/b.js",
        "https://app.example.org/c.js",
        "--retries",
        "0",
      ],
      { network: net, clock, files: { "scope.yaml": SCOPE } },
    );
    expect(run.code).toBe(4);
    expect(run.stderr).toContain("Backing off from www.example.com");
    const parsed = report(run.stdout);
    expect(parsed.network?.failed.map((item) => item.reason).sort()).toEqual(["host-backed-off", "rate-limited"]);
    expect(parsed.files.map((file) => file.name)).toEqual(["https://app.example.org/c.js"]);
    expect(net.urls.filter((url) => url.includes("www.example.com"))).toEqual(["https://www.example.com/a.js"]);
  });

  test("the Markdown summary has the network section", async () => {
    const run = await cli(["--scope", "scope.yaml", "--urls", "urls.txt", "-q", "--format", "markdown"], {
      network: network(),
      files: { "scope.yaml": SCOPE, "urls.txt": URLS },
    });
    expect(run.stdout).toContain("## Network");
    expect(run.stdout).toContain("### Seen, not touched (out of scope) (4)");
    expect(run.stdout).toContain("### Downloaded (3)");
    expect(run.stdout).toContain("### Failed (1)");
  });
});

describe("rebuilding sources and writing beautified copies", () => {
  const inline = `data:application/json;base64,${Buffer.from(MAP).toString("base64")}`;

  test("sources are rebuilt inside the directory, whatever their names say", async () => {
    const run = await cli(["dist/app.js", "--sources-dir", "out/src", "-q"], {
      files: { "dist/app.js": `a();\n//# sourceMappingURL=${inline}` },
    });
    expect(run.code).toBe(0);
    expect(await run.list("out")).toEqual([
      "src/dist/app.js.sources/_.git/config",
      "src/dist/app.js.sources/etc/cron.d/job",
      "src/dist/app.js.sources/src/index.ts",
    ]);
    expect(await run.read("out/src/dist/app.js.sources/src/index.ts")).toBe("export const a = 1;\n");
    // Nothing was written outside the output directory.
    expect((await run.list(".")).filter((file) => !file.startsWith("out/") && file !== "dist/app.js")).toEqual([]);
  });

  test("a map next to a local script is used; a map somewhere else on the disk is not", async () => {
    const files = {
      "dist/app.js": "a();\n//# sourceMappingURL=app.js.map",
      "dist/app.js.map": MAP,
      "dist/sneaky.js": "b();\n//# sourceMappingURL=../private/other.map",
      "private/other.map": MAP,
    };
    const run = await cli(["dist", "--sources-dir", "rebuilt"], { files });
    expect(run.code).toBe(0);
    const parsed = report(run.stdout);
    expect(parsed.findings.sourceMaps.map((map) => [map.location.file, map.map !== null])).toEqual([
      ["dist/app.js", true],
      ["dist/sneaky.js", false],
    ]);
    expect((await run.list("rebuilt")).every((file) => file.startsWith("dist/app.js.sources/"))).toBe(true);
    expect(run.stderr).toContain("3 source files written");
  });

  test("a directory that is not empty is refused", async () => {
    const run = await cli(["app.js", "--sources-dir", "out"], { files: { "app.js": "a();", "out/keep.txt": "mine" } });
    expect(run.code).toBe(2);
    expect(run.stderr).toContain("out is not empty");
    expect(await run.read("out/keep.txt")).toBe("mine");
    const pretty = await cli(["app.js", "--beautify-dir", "out"], {
      files: { "app.js": "a();", "out/keep.txt": "mine" },
    });
    expect(pretty.code).toBe(2);
  });

  test("sources of downloaded scripts are rebuilt under the name of the host", async () => {
    const net = new FakeNetwork()
      .on("https://www.example.com/static/app.js", "a();\n//# sourceMappingURL=app.js.map")
      .on("https://www.example.com/static/app.js.map", () => new Response(MAP));
    const run = await cli(
      ["--scope", "scope.yaml", "https://www.example.com/static/app.js", "--sources-dir", "src", "-q"],
      {
        network: net,
        files: { "scope.yaml": SCOPE },
      },
    );
    expect(run.code).toBe(0);
    expect(await run.list("src")).toContain("www.example.com/static/app.js.sources/src/index.ts");
  });

  test("beautified copies of minified files", async () => {
    const minified = `var a=function(e){return fetch("/api/min/"+e)};${"a(1);".repeat(200)}`;
    const run = await cli(["min.js", "plain.js", "--beautify-dir", "pretty"], {
      files: { "min.js": minified, "plain.js": "function f() {\n  return 1;\n}\n" },
    });
    expect(run.code).toBe(0);
    expect(await run.list("pretty")).toEqual(["min.js"]);
    const copy = await run.read("pretty/min.js");
    expect(copy.split("\n").length).toBeGreaterThan(100);
    const endpoint = report(run.stdout).findings.endpoints[0];
    expect(copy.split("\n")[(endpoint?.location.beautifiedLine ?? 0) - 1]).toContain("/api/min/");
    expect(run.stderr).toContain("1 beautified copy written to pretty");
  });
});
