import { analyze } from "@repo/core";
import { describe, expect, test } from "vitest";
import { run } from "./helpers.ts";

function groups(source: string, site?: string): Record<string, string> {
  const report = run(source, site === undefined ? {} : { site });
  return Object.fromEntries(report.findings.hosts.map((host) => [host.host, host.group]));
}

const ADDRESSES = [
  'const a = "https://www.example.com/app";',
  'const b = "https://cdn.example.net/lib.js";',
  'const c = "http://10.1.2.3:8080/health";',
  'const d = "https://billing.internal/api";',
  'const e = "http://localhost:3000";',
  'const f = "http://backend:9000/rpc";',
  'const g = "https://printer.local/";',
  'const h = "https://wiki.corp/";',
  'const i = "http://192.168.1.20/";',
  'const j = "http://172.20.0.4/";',
  'const k = "http://169.254.169.254/latest/meta-data/";',
  'const l = "http://[::1]:8080/";',
  'const m = "https://[fd00::1]/";',
  'const n = "https://203.0.113.9/public";',
  'const o = "http://100.64.0.9/";',
].join("\n");

describe("grouping hosts", () => {
  test("same-site, third-party and internal-looking, given the site", () => {
    expect(groups(ADDRESSES, "example.com")).toEqual({
      "www.example.com": "same-site",
      "cdn.example.net": "third-party",
      "10.1.2.3": "internal",
      "billing.internal": "internal",
      localhost: "internal",
      backend: "internal",
      "printer.local": "internal",
      "wiki.corp": "internal",
      "192.168.1.20": "internal",
      "172.20.0.4": "internal",
      "169.254.169.254": "internal",
      "[::1]": "internal",
      "[fd00::1]": "internal",
      "203.0.113.9": "third-party",
      "100.64.0.9": "internal",
    });
  });

  test("the reason a host looks internal is recorded", () => {
    const report = run(ADDRESSES);
    const reasons = Object.fromEntries(report.findings.hosts.map((host) => [host.host, host.internalReason]));
    expect(reasons).toMatchObject({
      "10.1.2.3": "private-address",
      "billing.internal": "internal-suffix",
      localhost: "localhost",
      backend: "single-label",
      "printer.local": "internal-suffix",
      "wiki.corp": "internal-suffix",
      "169.254.169.254": "link-local-address",
      "[::1]": "loopback-address",
      "[fd00::1]": "private-address",
      "100.64.0.9": "shared-address",
      "www.example.com": null,
    });
  });

  test("without a site, public hosts are unclassified rather than guessed", () => {
    const result = groups(ADDRESSES);
    expect(result["www.example.com"]).toBe("unclassified");
    expect(result["cdn.example.net"]).toBe("unclassified");
    expect(result["10.1.2.3"]).toBe("internal");
    expect(run(ADDRESSES).summary.hosts).toEqual({ sameSite: 0, thirdParty: 0, internal: 12, unclassified: 3 });
  });

  test("a site can be given as an address, and second-level suffixes are understood", () => {
    const source = 'const a = "https://shop.example.co.uk/"; const b = "https://other.co.uk/";';
    const report = run(source, { site: "https://www.example.co.uk/some/page" });
    expect(report.options.sites).toEqual(["example.co.uk"]);
    expect(Object.fromEntries(report.findings.hosts.map((host) => [host.host, host.group]))).toEqual({
      "shop.example.co.uk": "same-site",
      "other.co.uk": "third-party",
    });
  });

  test("the address a file came from sets the site", () => {
    const report = run('const a = "https://api.example.org/v1";', {}, "app.js");
    expect(report.findings.hosts[0]?.group).toBe("unclassified");
    const withUrl = analyzeWithUrl(
      'const a = "https://api.example.org/v1";',
      "https://static.example.org/assets/app.js",
    );
    expect(withUrl).toBe("same-site");
  });
});

function analyzeWithUrl(source: string, url: string): string | undefined {
  return analyze([{ name: url, source, url }]).report.findings.hosts[0]?.group;
}

describe("finding addresses", () => {
  test("addresses inside longer strings, with trailing punctuation removed", () => {
    const source = [
      "const html = '<a href=\"https://docs.example.org/guide\">Guide</a>';",
      'const text = "See https://help.example.com/faq. Or (https://help.example.com/contact).";',
    ].join("\n");
    const urls = run(source).findings.urls.map((url) => url.url);
    expect(urls).toEqual([
      "https://docs.example.org/guide",
      "https://help.example.com/contact",
      "https://help.example.com/faq",
    ]);
  });

  test("schemes other than http, and schemes that are not network addresses", () => {
    const source = [
      'const a = "ftp://files.example.com/pub";',
      'const b = "mongodb://db.example.internal:27017/app";',
      'const c = "myapp://open/settings";',
      'const d = "webpack://app/./src/index.js";',
      'const e = "data:text/plain;base64,aHR0cHM6Ly9oaWRkZW4uZXhhbXBsZS5jb20v";',
    ].join("\n");
    const report = run(source);
    expect(report.findings.urls.map((url) => `${url.scheme} ${url.host}`)).toEqual([
      "ftp files.example.com",
      "mongodb db.example.internal",
    ]);
  });

  test("XML namespace addresses are identifiers and are left out", () => {
    const report = run('const ns = "http://www.w3.org/2000/svg"; const x = "http://www.w3.org/1999/xlink";');
    expect(report.findings.urls).toEqual([]);
    expect(report.findings.hosts).toEqual([]);
  });

  test("protocol-relative addresses", () => {
    const report = run(
      'const a = "//cdn.example.org/lib/x.js"; const b = "//not a url"; const c = "//# sourceMappingURL=x";',
    );
    expect(report.findings.urls.map((url) => [url.scheme, url.host, url.url])).toEqual([
      ["", "cdn.example.org", "//cdn.example.org/lib/x.js"],
    ]);
  });

  test("hosts with a run-time part", () => {
    const source = "const a = `https://${region}.api.example.com/v1`; const b = `https://${host}/x`;";
    const report = run(source, { site: "example.com" });
    expect(report.findings.urls.map((url) => [url.url, url.dynamic])).toEqual([
      ["https://{host}/x", true],
      ["https://{region}.api.example.com/v1", true],
    ]);
    // A host that is nothing but a placeholder names nothing, so it is not listed.
    expect(report.findings.hosts.map((host) => [host.host, host.group])).toEqual([
      ["{region}.api.example.com", "same-site"],
    ]);
  });

  test("a placeholder glued to a host is the path, not part of the host", () => {
    const source =
      'const a = "https://api.example.com" + path; const b = "http://localhost" + p; const c = "https://api-" + env + ".example.com/v1";';
    const report = run(source);
    expect(report.findings.hosts.map((host) => host.host)).toEqual([
      "api-{env}.example.com",
      "api.example.com",
      "localhost",
    ]);
    expect(report.findings.urls.map((url) => url.url)).toEqual([
      "http://localhost{param}",
      "https://api-{env}.example.com/v1",
      "https://api.example.com{path}",
    ]);
  });

  test("a host is listed once with every scheme it was seen with", () => {
    const report = run(
      'const a = "https://live.example.com/x"; const b = "wss://live.example.com/feed"; const c = "live.example.com";',
    );
    expect(report.findings.hosts).toHaveLength(1);
    expect(report.findings.hosts[0]).toMatchObject({
      host: "live.example.com",
      schemes: ["https", "wss"],
      occurrences: 3,
    });
  });
});

describe("bare host names", () => {
  test("a string that is nothing but a host is taken", () => {
    const source =
      'const hosts = ["api.example.com", "example.org", "assets.example.net:8443", "db.internal", "10.0.0.7", "192.168.0.1:8080", "staging.example.dev", "203.0.113.50:8443", "www.example.studio", "vpn.example.de", "api.example.com/v1/status"];';
    const hosts = run(source).findings.hosts.map((host) => host.host);
    expect(hosts).toEqual([
      "10.0.0.7",
      "192.168.0.1",
      "203.0.113.50",
      "api.example.com",
      "assets.example.net",
      "db.internal",
      "example.org",
      "staging.example.dev",
      "vpn.example.de",
      "www.example.studio",
    ]);
  });

  test("the name of the property can say that a string is a host", () => {
    const source =
      'const a = { cdnHost: "media.example.studio", authDomain: "sign-in.example.de", label: "media.example.studio.x", title: "sign-in.example.de" };';
    expect(run(source).findings.hosts.map((host) => host.host)).toEqual(["media.example.studio", "sign-in.example.de"]);
    expect(run('const t = ["countries.de", "media.example.studio"];').findings.hosts).toEqual([]);
  });

  test("property paths, file names and version numbers are not hosts", () => {
    const source =
      'const no = ["user.id", "this.name", "index.html", "app.module.ts", "1.2.3", "1.2.3.4", "198.51.100.7", "socket.io", "e.target.value", "foo.bar", "window.location", "Object.is", "moment.js", "a.b", "README.md", "v1.2.0", "com.example.app", "nav.home", "form.invalid", "errors.network", "status.online", "unit.test", "countries.de", "settings.private", "common.save",  "shop.example.photos", "form.email", "data.items.to"];';
    expect(run(source).findings.hosts).toEqual([]);
  });
});

describe("socket addresses", () => {
  test("literals and constructor arguments", () => {
    const source = [
      'const feed = "wss://live.example.com/feed";',
      'const s = new WebSocket((secure ? "wss://" : "ws://") + location.host + "/ws");',
      'const t = new WebSocket("ws://10.0.0.8:9001/debug");',
    ].join("\n");
    const sockets = run(source).findings.websockets.map((socket) => [
      socket.url,
      socket.source,
      socket.host,
      socket.group,
    ]);
    expect(sockets).toEqual([
      ["ws://10.0.0.8:9001/debug", "constructor", "10.0.0.8", "internal"],
      ["wss://live.example.com/feed", "literal", "live.example.com", "unclassified"],
      ["{param}{host}/ws", "constructor", null, null],
    ]);
  });
});
