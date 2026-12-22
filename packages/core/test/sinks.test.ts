import { describe, expect, test } from "vitest";
import { run } from "./helpers.ts";

function hints(source: string): string[] {
  return run(source).findings.sinks.map((sink) => `${sink.kind} | ${sink.sink} | ${sink.confidence}`);
}

describe("HTML injection sinks", () => {
  test("values that are not fixed strings are flagged, fixed ones are not", () => {
    const source = [
      "el.innerHTML = data.html;",
      'el.innerHTML = "";',
      'el.innerHTML = "<b>fixed</b>";',
      "el.outerHTML = render(item);",
      "frame.srcdoc = userHtml;",
      "document.write(markup);",
      'document.write("<p>static</p>");',
      'node.insertAdjacentHTML("beforeend", row);',
      'node.insertAdjacentHTML("beforeend", "<hr>");',
    ].join("\n");
    expect(hints(source)).toEqual([
      "html-injection | innerHTML | medium",
      "html-injection | outerHTML | medium",
      "html-injection | srcdoc | medium",
      "html-injection | document.write | medium",
      "html-injection | insertAdjacentHTML | medium",
    ]);
  });

  test("a constant that resolves to a fixed string is not flagged", () => {
    expect(hints('const EMPTY = "<span></span>"; el.innerHTML = EMPTY; el.innerHTML = EMPTY + "<i></i>";')).toEqual([]);
  });

  test("a value that passes through a sanitiser is flagged lower, with a note", () => {
    const report = run("el.innerHTML = DOMPurify.sanitize(dirty);");
    expect(report.findings.sinks[0]).toMatchObject({ confidence: "low" });
    expect(report.findings.sinks[0]?.note).toContain("sanitize()");
  });

  test("framework forms", () => {
    const source = [
      'h("div", { dangerouslySetInnerHTML: { __html: props.body } });',
      'h("div", { dangerouslySetInnerHTML: { __html: "<br>" } });',
      'createElement("p", { domProps: { innerHTML: this.html } });',
      "this.sanitizer.bypassSecurityTrustHtml(value);",
      "$(target).html(response.fragment);",
      "const { innerHTML } = element;",
    ].join("\n");
    expect(hints(source)).toEqual([
      "html-injection | dangerouslySetInnerHTML | medium",
      "html-injection | innerHTML property | low",
      "html-injection | bypassSecurityTrustHtml | medium",
      "html-injection | .html() | low",
    ]);
  });
});

describe("dynamic code execution", () => {
  test("eval, the Function constructor and string timers", () => {
    const source = [
      "eval(code);",
      'eval("1 + 1");',
      'const f = new Function("a", "b", body);',
      'const g = Function("return this")();',
      'setTimeout("tick(" + n + ")", 100);',
      'setInterval("poll()", 500);',
      "setTimeout(callback, 100);",
      "setTimeout(() => tick(), 100);",
      "window.eval(expr);",
    ].join("\n");
    expect(hints(source)).toEqual([
      "code-execution | eval | medium",
      "code-execution | Function constructor | medium",
      "code-execution | setTimeout with a string | medium",
      "code-execution | setInterval with a string | low",
      "code-execution | eval | medium",
    ]);
  });
});

describe("message listeners", () => {
  test("a handler that never reads the origin", () => {
    const report = run('window.addEventListener("message", function (event) { handle(event.data); });');
    expect(report.findings.sinks).toHaveLength(1);
    expect(report.findings.sinks[0]).toMatchObject({
      kind: "message-listener",
      sink: 'addEventListener("message")',
      confidence: "medium",
      note: "The handler never reads event.origin. Check what it does with event.data.",
    });
  });

  test("a handler that compares the origin is not flagged", () => {
    const source = [
      'window.addEventListener("message", (e) => { if (e.origin !== "https://app.example.com") return; handle(e.data); });',
      'window.addEventListener("message", ({ origin, data }) => { if (allowed.has(origin)) handle(data); });',
      'window.addEventListener("message", (e) => { if (!ALLOWED.includes(e.origin)) return; handle(e.data); });',
    ].join("\n");
    expect(hints(source)).toEqual([]);
  });

  test("an origin check by substring or pattern is flagged as weak", () => {
    const source = [
      'window.addEventListener("message", (e) => { if (e.origin.indexOf("example.com") === -1) return; handle(e.data); });',
      'window.addEventListener("message", (e) => { if (!/example\\.com$/.test(e.origin)) return; handle(e.data); });',
      'window.addEventListener("message", (e) => { if (e.origin.endsWith(".example.com")) handle(e.data); });',
    ].join("\n");
    const sinks = run(source).findings.sinks;
    expect(sinks).toHaveLength(3);
    for (const sink of sinks) {
      expect(sink.confidence).toBe("low");
      expect(sink.note).toContain("substring or pattern match");
    }
  });

  test("a named handler is followed to its definition", () => {
    const source = [
      "function onMessage(e) { apply(e.data); }",
      "function onChecked(e) { if (e.origin === ORIGIN) apply(e.data); }",
      'window.addEventListener("message", onMessage);',
      'window.addEventListener("message", onChecked);',
      'window.addEventListener("message", this.handler.bind(this));',
    ].join("\n");
    const sinks = run(source).findings.sinks;
    expect(sinks.map((sink) => `${sink.location.line} ${sink.confidence}`)).toEqual(["3 medium", "5 low"]);
    expect(sinks[1]?.note).toContain("could not be followed");
  });

  test("workers, ports and sockets are not windows; onmessage on a window is", () => {
    const source = [
      'worker.addEventListener("message", (e) => use(e.data));',
      'port.addEventListener("message", (e) => use(e.data));',
      'socket.addEventListener("message", (e) => use(e.data));',
      "ws.onmessage = (e) => use(e.data);",
      "window.onmessage = (e) => use(e.data);",
      'el.addEventListener("click", (e) => use(e));',
    ].join("\n");
    expect(hints(source)).toEqual(["message-listener | onmessage | medium"]);
  });

  test("a listener on an unknown receiver is kept at low confidence", () => {
    expect(hints('t.addEventListener("message", (e) => use(e.data));')).toEqual([
      'message-listener | addEventListener("message") | low',
    ]);
  });
});

describe("navigation driven by the page address", () => {
  test("targets read from the address are flagged", () => {
    const source = [
      'location.href = new URLSearchParams(location.search).get("next");',
      "window.location = decodeURIComponent(location.hash.slice(1));",
      "location.assign(document.referrer);",
      'const target = new URL(location.href).searchParams.get("return");',
      "window.location.replace(target);",
      "window.open(params.redirectUrl);",
    ].join("\n");
    const sinks = run(source).findings.sinks;
    expect(sinks.map((sink) => `${sink.location.line} ${sink.sink} ${sink.confidence}`)).toEqual([
      "1 location.href medium",
      "2 location medium",
      "3 location.assign medium",
      "5 location.replace medium",
      "6 window.open low",
    ]);
    expect(sinks[0]?.note).toContain("the page query string");
    expect(sinks[2]?.note).toContain("document.referrer");
    expect(sinks[4]?.note).toContain("redirectUrl");
  });

  test("fixed targets and targets with no link to the address are not flagged", () => {
    const source = [
      'location.href = "/login";',
      'location.assign("/home?from=" + "app");',
      "window.location = buildUrl(order);",
      "location.replace(response.url);",
      'window.open("https://docs.example.com/");',
      'map.location = "x";',
    ].join("\n");
    expect(hints(source)).toEqual([]);
  });
});

describe("what a hint carries", () => {
  test("every hint has a location, an excerpt and a note on what to check", () => {
    const report = run("\n\n  el.innerHTML = data.html;");
    const sink = report.findings.sinks[0];
    expect(sink?.location).toEqual({ file: "bundle.js", line: 3, column: 6 });
    expect(sink?.context).toBe("el.innerHTML = data.html;");
    expect(sink?.note.length).toBeGreaterThan(20);
    expect(sink?.occurrences).toBe(1);
  });
});
