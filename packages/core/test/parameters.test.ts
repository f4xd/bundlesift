import { describe, expect, test } from "vitest";
import { run } from "./helpers.ts";

function parameters(source: string): string[] {
  return run(source).findings.parameters.map(
    (parameter) => `${parameter.in}:${parameter.name} [${parameter.sources.join(",")}]`,
  );
}

describe("parameter names", () => {
  test("query strings in addresses and in pieces of addresses", () => {
    const source = [
      'const a = "/search?term=" + t + "&filter[status]=open";',
      'const b = "https://api.example.com/items?limit=10&offset=0#top";',
      'const c = "?utm_source=mail";',
      'const d = "&sort=";',
    ].join("\n");
    expect(parameters(source)).toEqual([
      "query:filter[status] [url]",
      "query:limit [url]",
      "query:offset [url]",
      "query:sort [url]",
      "query:term [url]",
      "query:utm_source [url]",
    ]);
  });

  test("a question mark in prose is not a query string", () => {
    expect(
      parameters(
        'const a = "Really delete?"; const b = "what?why=because of it"; const c = "a?b=c"; const d = "?Word";',
      ),
    ).toEqual([]);
  });

  test("URLSearchParams: constructor forms and the methods of an instance the code creates", () => {
    const source = [
      "const p = new URLSearchParams({ q: term, page: 1 });",
      'const s = new URLSearchParams("sort=asc&dir=up");',
      'const u = new URLSearchParams(); u.append("token", t); u.set("lang", l);',
      'const next = new URLSearchParams(location.search).get("next");',
      'const ref = new URL(location.href).searchParams.get("ref");',
    ].join("\n");
    expect(parameters(source)).toEqual([
      "query:dir [search-params]",
      "query:lang [search-params]",
      "query:next [search-params]",
      "query:page [search-params]",
      "query:q [search-params]",
      "query:ref [search-params]",
      "query:sort [search-params]",
      "query:token [search-params]",
    ]);
  });

  test("get, set and append on other objects are not parameters", () => {
    const source =
      'map.get("name"); params.append("x", y); headers.append("X-Trace", id); el.append("text"); cache.set("k", v);';
    expect(parameters(source)).toEqual([]);
  });

  test("JSON bodies, form data and form-encoded bodies", () => {
    const source = [
      'const fd = new FormData(); fd.append("avatar", file); fd.append("caption", c);',
      "x.send(JSON.stringify({ comment: c, rating: r }));",
      'fetch("/api/token", { method: "POST", body: new URLSearchParams({ grant_type: "x", code: c }) });',
      "const payload = { title: t, tags: g };",
      'fetch("/api/notes", { method: "POST", body: JSON.stringify(payload) });',
    ].join("\n");
    expect(parameters(source)).toEqual([
      "form:avatar [form-data]",
      "form:caption [form-data]",
      "form:code [search-params]",
      "body:comment [json-body]",
      "form:grant_type [search-params]",
      "body:rating [json-body]",
      "body:tags [json-body]",
      "body:title [json-body]",
    ]);
  });

  test("request options: params, searchParams, data and json", () => {
    const source = [
      'axios.get("/api/a", { params: { since: s, until: u } });',
      'ky.get("/api/b", { searchParams: { cursor: c } });',
      'axios.put("/api/c", { displayName: n });',
      'axios({ url: "/api/d", method: "post", data: { amount: a } });',
    ].join("\n");
    expect(parameters(source)).toEqual([
      "body:amount [json-body]",
      "query:cursor [request-options]",
      "body:displayName [json-body]",
      "query:since [request-options]",
      "query:until [request-options]",
    ]);
  });
});
