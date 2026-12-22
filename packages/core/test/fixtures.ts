import { fake } from "./helpers.ts";

/**
 * A synthetic bundle that touches every extractor. Written for the tests:
 * every host is a reserved example name and every credential is filler.
 */
export function everythingBundle(): string {
  return [
    'const API = "/api/v2";',
    'const settings = { apiUrl: "https://api.example.com/v1", authDomain: "auth.example.com", environment: "production", featureFlags: { newCheckout: !0, betaUi: !1 } };',
    "async function load(userId) {",
    '  const r = await fetch(API + "/users/" + userId + "?expand=roles", { method: "POST", body: JSON.stringify({ name, email }) });',
    "  return r.json();",
    "}",
    "axios.get(`${settings.apiUrl}/items/${itemId}`, { params: { page: 1, limit: 20 } });",
    'var x = new XMLHttpRequest(); x.open("DELETE", "/api/v2/sessions/" + sessionId);',
    "const q = gql`query GetUser($id: ID!) { user(id: $id) { name email } }`;",
    "el.innerHTML = data.html;",
    'window.addEventListener("message", function (e) { run(e.data); });',
    'location.href = new URLSearchParams(location.search).get("next");',
    'const ws = new WebSocket("wss://ws.example.com/socket");',
    'const internal = "http://10.0.0.5:8080/admin";',
    'const cdn = "https://cdn.example.net/lib.js";',
    'if (flags.isEnabled("dark-mode")) {}',
    'const bucket = "https://amzn-s3-demo-bucket.s3.eu-west-1.amazonaws.com/a";',
    `const s = { clientSecret: "${fake.clientSecret()}", deployKey: "${fake.githubToken()}" };`,
    "eval(code);",
    "//# sourceMappingURL=app.js.map",
  ].join("\n");
}

/** A deterministic pseudo-random generator, so that generated fixtures are the same on every run. */
export function generator(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 4294967296;
  };
}

const WORDS = [
  "user",
  "order",
  "invoice",
  "report",
  "session",
  "product",
  "cart",
  "team",
  "project",
  "file",
  "comment",
  "token",
];

/**
 * Builds a large one-line bundle in the style of a module bundler: a wrapper,
 * numbered modules, short mangled names, calls, objects and strings. All of it
 * is generated here; none of it comes from a real site.
 */
export function largeMinifiedBundle(targetBytes: number, seed: number = 1): string {
  const random = generator(seed);
  const pick = <T>(items: readonly T[]): T => items[Math.floor(random() * items.length)] as T;
  // Letters the module template does not already use for its own locals.
  const letter = (): string => "abfghjkmpqvwxyz"[Math.floor(random() * 15)] as string;
  const modules: string[] = [];
  let size = 0;
  for (let id = 0; size < targetBytes; id++) {
    const word = pick(WORDS);
    const other = pick(WORDS);
    const a = letter();
    const body = [
      `"use strict";n.r(t);var r=n(${id + 1}),o=n(${id + 2});`,
      `var i="/api/v${1 + (id % 3)}/${word}s",s={list:i,one:i+"/"+${a},${other}Count:${id % 97},enabled:!${id % 2}};`,
      `function u(${a}){return r.a.get(i+"/"+${a}.id+"/${other}s",{params:{page:${a}.page,limit:${20 + (id % 5)}}})}`,
      `function c(${a},e){return fetch("/api/v2/${word}/"+${a}+"/${other}",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({${word}Id:${a},note:e})})}`,
      `var l=function(${a}){var e=[];for(var t=0;t<${a}.length;t++){var d=${a}[t];d&&d.id?e.push({id:d.id,label:"${word} "+d.name,href:"/${word}s/"+d.id}):e.push(null)}return e};`,
      `t.default={name:"${word}-${id}",load:u,save:c,map:l,urls:s,docs:"https://docs.example.com/${word}/${other}#section-${id}",text:"${"Lorem ipsum dolor sit amet ".repeat(1 + (id % 4))}"};`,
    ].join("");
    const module = `${id}:function(e,t,n){${body}}`;
    modules.push(module);
    size += module.length + 1;
  }
  return `!function(e){var t={};function n(r){if(t[r])return t[r].exports;var o=t[r]={i:r,l:!1,exports:{}};return e[r].call(o.exports,o,o.exports,n),o.l=!0,o.exports}n.m=e,n.c=t,n(n.s=0)}({${modules.join(",")}});`;
}
