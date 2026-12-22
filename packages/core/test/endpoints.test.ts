import { describe, expect, test } from "vitest";
import { endpointSignatures, findEndpoint, parameterNames, run } from "./helpers.ts";

describe("requests made with the global request function", () => {
  test("a bare call is a GET", () => {
    const report = run('fetch("/api/users");');
    const endpoint = findEndpoint(report, "/api/users");
    expect(endpoint).toMatchObject({
      kind: "request",
      method: "GET",
      host: null,
      client: "fetch",
      confidence: "high",
      dynamic: false,
      detectedBy: "syntax",
    });
    expect(endpoint.location).toEqual({ file: "bundle.js", line: 1, column: 1 });
    expect(endpoint.context).toBe('fetch("/api/users");');
  });

  test("method and JSON body keys are read from the options", () => {
    const report = run('fetch("/api/login", { method: "post", body: JSON.stringify({ email: e, password: p }) });');
    const endpoint = findEndpoint(report, "/api/login", "POST");
    expect(parameterNames(endpoint)).toEqual(["body:email", "body:password"]);
  });

  test("options that cannot be read leave the method unknown", () => {
    const report = run('fetch("/api/x", opts);');
    expect(findEndpoint(report, "/api/x").method).toBeNull();
  });

  test("options held in a constant are followed", () => {
    const report = run('const o = { method: "PUT" }; fetch("/api/y", o);');
    expect(findEndpoint(report, "/api/y").method).toBe("PUT");
  });

  test("window.fetch, self.fetch and new Request count", () => {
    const signatures = endpointSignatures(
      'window.fetch("/api/a"); self.fetch("/api/b", { method: "DELETE" }); new Request("/api/c", { method: "PATCH" });',
    );
    expect(signatures).toEqual(["request GET /api/a", "request DELETE /api/b", "request PATCH /api/c"]);
  });

  test("an absolute address is split into host, path and query names", () => {
    const report = run('fetch("https://api.example.com/v2/items?limit=10&cursor=abc");');
    const endpoint = findEndpoint(report, "/v2/items");
    expect(endpoint.host).toBe("api.example.com");
    expect(parameterNames(endpoint)).toEqual(["query:cursor", "query:limit"]);
  });
});

describe("addresses that are built at run time", () => {
  test("template literals keep the names of what they interpolate", () => {
    const signatures = endpointSignatures("fetch(`/api/users/${user.id}/posts/${postId}`);");
    expect(signatures).toEqual(["request GET /api/users/{id}/posts/{postId}"]);
  });

  test("minified one-letter names become a neutral placeholder", () => {
    expect(endpointSignatures('fetch("/api/orders/"+e+"/items");')).toEqual(["request GET /api/orders/{param}/items"]);
  });

  test("the concat() form that transpilers emit is read like a template", () => {
    expect(endpointSignatures('fetch("/api/teams/".concat(teamId, "/members"));')).toEqual([
      "request GET /api/teams/{teamId}/members",
    ]);
  });

  test("a constant prefix is followed through scopes, and a parameter of the same name is not", () => {
    const source = [
      'var a = "/api/v3";',
      'function f(t) { return fetch(a + "/things/" + t.id); }',
      'function g(a) { return fetch(a + "/other"); }',
    ].join("\n");
    const signatures = endpointSignatures(source);
    expect(signatures).toContain("request GET /api/v3/things/{id}");
    expect(signatures).toContain("request GET {param}/other");
    expect(signatures).not.toContain("request GET /api/v3/other");
  });

  test("a variable that is assigned twice is not treated as a constant", () => {
    const signatures = endpointSignatures('var b = "/first"; b = "/second"; fetch(b + "/z");');
    expect(signatures).toContain("request GET {param}/z");
  });

  test("a variable that is declared empty and assigned once is followed", () => {
    expect(endpointSignatures('var base; base = "/api/once"; fetch(base + "/z");')).toContain(
      "request GET /api/once/z",
    );
  });

  test("members of a constant object are followed", () => {
    const source = 'const R = { users: "/api/users", login: "/api/login" }; fetch(R.login, { method: "POST" });';
    const signatures = endpointSignatures(source);
    expect(signatures).toContain("request POST /api/login");
    // The literal that was not used at a call site is still listed, as a plain path.
    expect(signatures).toContain("path - /api/users");
    expect(signatures).not.toContain("path - /api/login");
  });

  test("both branches of a conditional are reported", () => {
    const signatures = endpointSignatures('fetch(isAdmin ? "/api/admin/stats" : "/api/stats");');
    expect(signatures).toEqual(["request GET /api/admin/stats", "request GET /api/stats"]);
  });

  test("a fallback after || is used", () => {
    expect(endpointSignatures('fetch(cfg.url || "/api/default");')).toEqual(["request GET /api/default"]);
  });

  test("an address with nothing static in it is not reported", () => {
    expect(endpointSignatures("fetch(url); fetch(a + b);")).toEqual([]);
    expect(
      endpointSignatures('fetch("/" + id); const p = "/" + a + "/" + b; const q = ‵/${slug}‵;'.replaceAll("‵", "`")),
    ).toEqual([]);
  });

  test("join() on an array literal is read", () => {
    expect(endpointSignatures('fetch(["", "api", "v1", kind].join("/"));')).toEqual(["request GET /api/v1/{kind}"]);
  });

  test("very long concatenations are read without deep recursion", () => {
    const parts = ['"/long/"', ...Array.from({ length: 3000 }, () => '"a"')].join(" + ");
    const report = run(`fetch(${parts});`);
    expect(report.files[0]?.parse.mode).toBe("module");
    expect(report.findings.endpoints).toHaveLength(1);
    expect(report.findings.endpoints[0]?.path).toBe(`/long/${"a".repeat(3000)}`);
  });

  test("a concatenation too deep for the parser degrades instead of failing", () => {
    const parts = Array.from({ length: 60_000 }, (_, i) => `"/s${i}"`).join("+");
    const report = run(`var u = "https://deep.example.com/x"; fetch(${parts});`);
    // Whichever mode the parser managed, the report is produced and the plain string is still found.
    expect(report.findings.hosts.map((host) => host.host)).toContain("deep.example.com");
  });
});

describe("other clients", () => {
  test("XMLHttpRequest.open with a literal method", () => {
    const signatures = endpointSignatures(
      'var x = new XMLHttpRequest(); x.open("POST", "/api/upload"); x.open(m, u); window.open("/popup");',
    );
    expect(signatures).toContain("request POST /api/upload");
    expect(signatures.filter((signature) => signature.startsWith("request"))).toHaveLength(1);
  });

  test("axios-style calls: data, params and confidence", () => {
    const report = run('axios.post("/api/items", { name: n, price: p }, { params: { dryRun: 1 } });');
    const endpoint = findEndpoint(report, "/api/items", "POST");
    expect(endpoint.client).toBe("axios-style");
    expect(endpoint.confidence).toBe("high");
    expect(parameterNames(endpoint)).toEqual(["body:name", "body:price", "query:dryRun"]);
  });

  test("a verb call on an unknown receiver needs an address that starts like one", () => {
    const signatures = endpointSignatures('t.get("/api/profile"); t.get("profile"); t.get(key);');
    expect(signatures).toEqual(["request GET /api/profile"]);
    expect(run('t.get("/api/profile");').findings.endpoints[0]?.confidence).toBe("medium");
  });

  test("maps, caches and headers are not clients", () => {
    const source =
      'map.delete("/api/thing"); cache.put("/api/cached", r); headers.get("/x-custom"); store.get("/api/s");';
    expect(endpointSignatures(source).filter((signature) => signature.startsWith("request"))).toEqual([]);
  });

  test("a relative path is believed on a receiver that is a client by name", () => {
    const signatures = endpointSignatures(
      'api.get("users/" + id); this.http.get("/api/ng/items"); registry.get("users/x");',
    );
    expect(signatures).toContain("request GET users/{param}");
    expect(signatures).toContain("request GET /api/ng/items");
    expect(signatures).toHaveLength(2);
  });

  test("ky-style options: json and searchParams", () => {
    const report = run(
      'ky.post("https://api.example.com/v1/login", { json: { user: u, pass: p }, searchParams: { redirect: r } });',
    );
    const endpoint = findEndpoint(report, "/v1/login", "POST");
    expect(endpoint.client).toBe("ky-style");
    expect(endpoint.host).toBe("api.example.com");
    expect(parameterNames(endpoint)).toEqual(["body:pass", "body:user", "query:redirect"]);
  });

  test("wrappers shaped like the global request function", () => {
    const report = run(
      'request("/api/wrapped", { method: "PATCH", body: JSON.stringify({ a: 1 }) }); ky("/api/k", { method: "delete" });',
    );
    expect(findEndpoint(report, "/api/wrapped", "PATCH").client).toBe("fetch-style");
    expect(parameterNames(findEndpoint(report, "/api/wrapped"))).toEqual(["body:a"]);
    expect(findEndpoint(report, "/api/k", "DELETE").client).toBe("ky-style");
  });

  test("the request({ method, url }) shape, as an argument and as a returned object", () => {
    const source = [
      '$.ajax({ url: "/api/legacy", type: "POST", data: { q: 1 } });',
      'axios({ url: "/api/obj", method: "put", params: { id: 1 } });',
      'const endpoints = { remove: (postId) => ({ url: `/api/posts/${postId}`, method: "DELETE" }) };',
      'const link = { url: "/docs/guide", label: "Guide" };',
    ].join("\n");
    const report = run(source);
    expect(findEndpoint(report, "/api/legacy", "POST").client).toBe("request-object");
    expect(parameterNames(findEndpoint(report, "/api/legacy"))).toEqual(["body:q"]);
    expect(parameterNames(findEndpoint(report, "/api/obj", "PUT"))).toEqual(["query:id"]);
    expect(findEndpoint(report, "/api/posts/{postId}", "DELETE").kind).toBe("request");
    // An object with a url and no sign of being a request is only a path.
    expect(findEndpoint(report, "/docs/guide").kind).toBe("path");
  });

  test("beacons and server-sent event streams", () => {
    const signatures = endpointSignatures('navigator.sendBeacon("/api/telemetry", d); new EventSource("/api/stream");');
    expect(signatures).toEqual(["request GET /api/stream", "request POST /api/telemetry"]);
    const report = run('navigator.sendBeacon("/api/telemetry", d); new EventSource("/api/stream");');
    expect(findEndpoint(report, "/api/telemetry").client).toBe("beacon");
    expect(findEndpoint(report, "/api/stream").client).toBe("event-source");
  });

  test("base addresses of clients", () => {
    const signatures = endpointSignatures(
      'const c = axios.create({ baseURL: "https://api.example.com/v2" }); c.defaults.baseURL = "/backend";',
    );
    expect(signatures).toEqual(["base-url - /backend", "base-url - api.example.com/v2"]);
  });
});

describe("paths and routes that are not at a call site", () => {
  test("router tables", () => {
    const source =
      'const routes = [{ path: "/users/:id", component: U }, { path: "/settings", component: S }, "/blog/[slug]", "/files/*"];';
    expect(endpointSignatures(source)).toEqual([
      "route - /blog/[slug]",
      "route - /files/*",
      "route - /settings",
      "route - /users/:id",
    ]);
  });

  test("strings that start with a slash and are not paths are left out", () => {
    const source = [
      'const a = ["/static/logo.png", "/assets/app.css", "/", "/ ", "//comment", "/^abc$/", "a/b", "text/html"];',
      'const b = ["/./x", "/../y", "/2024/01/02", "/<div>", "/a b", "/chunk.4f2a.js"];',
      'const c = ["/*", "/**", "/**/", "/**/*", "/c", "/s", "/1"];',
    ].join("\n");
    expect(endpointSignatures(source)).toEqual([]);
  });

  test("a relative path is taken only when it starts like an API path", () => {
    const signatures = endpointSignatures('const a = ["api/v1/users", "v2/items/", "foo/bar", "application/json"];');
    expect(signatures).toEqual(["path - api/v1/users", "path - v2/items/"]);
  });

  test("a path behind a run-time base", () => {
    expect(endpointSignatures("const u = `${baseUrl}/reports/${reportId}/export`;")).toEqual([
      "path - {baseUrl}/reports/{reportId}/export",
    ]);
  });

  test("the query string is kept out of the path and its names are listed", () => {
    const report = run('fetch("/api/search?q=" + q + "&page=2");');
    const endpoint = findEndpoint(report, "/api/search");
    expect(parameterNames(endpoint)).toEqual(["query:page", "query:q"]);
    expect(report.findings.parameters.map((parameter) => parameter.name)).toEqual(["page", "q"]);
  });

  test("repeats are counted once, with their other locations", () => {
    const report = run('fetch("/api/twice");\nfetch("/api/twice");\nfetch("/api/twice");');
    const endpoint = findEndpoint(report, "/api/twice");
    expect(endpoint.occurrences).toBe(3);
    expect(endpoint.location.line).toBe(1);
    expect(endpoint.alsoAt.map((location) => location.line)).toEqual([2, 3]);
    expect(report.findings.endpoints).toHaveLength(1);
  });
});
