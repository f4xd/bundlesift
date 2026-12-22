import type { Part } from "../ast/eval.ts";
import type { Confidence, HttpClient } from "../types.ts";
import { CLIENT_REQUEST_FUNCTION, REQUEST_FUNCTION, SOCKET_CLASS } from "../util/names.ts";
import { findUrls, parseAddress, queryNames } from "./address.ts";
import { scanCloud } from "./cloud.ts";
import type { Collector } from "./collector.ts";
import { classifyHost } from "./hosts.ts";
import { recordUrl, scanString } from "./literals.ts";
import { scanSecretFormats } from "./secrets.ts";

const WINDOW = 100_000;
const OVERLAP = 2_000;
const MAX_STRING = 50_000;
const NOTE = "Found by text pattern because the file did not parse. ";

export interface PatternOptions {
  /** Also look for review hints. Off when a syntax tree, however partial, already supplied them. */
  sinks: boolean;
  /** Scan the raw text for addresses, cloud identifiers and secret formats. Off when a syntax tree read the strings. */
  rawText: boolean;
}

function unescape(body: string): string {
  if (!body.includes("\\")) return body;
  return body.replace(
    /\\(?:u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|(\r\n|[\s\S]))/g,
    (
      _all,
      braced: string | undefined,
      unicode: string | undefined,
      hex: string | undefined,
      other: string | undefined,
    ) => {
      const code = braced ?? unicode ?? hex;
      if (code !== undefined) {
        const point = Number.parseInt(code, 16);
        return point <= 0x10ffff ? String.fromCodePoint(point) : "";
      }
      switch (other) {
        case "n":
          return "\n";
        case "t":
          return "\t";
        case "r":
          return "\r";
        case "b":
          return "\b";
        case "f":
          return "\f";
        case "v":
          return "\v";
        case "0":
          return "\0";
        case "\n":
        case "\r":
        case "\r\n":
          return "";
        default:
          return other ?? "";
      }
    },
  );
}

/** Splits a template body into text and placeholders at each \${...}. */
function templateParts(body: string): Part[] {
  const parts: Part[] = [];
  let cursor = 0;
  for (;;) {
    const open = body.indexOf("${", cursor);
    if (open < 0) break;
    let depth = 1;
    let i = open + 2;
    while (i < body.length && depth > 0) {
      const char = body[i];
      if (char === "{") depth++;
      else if (char === "}") depth--;
      i++;
    }
    parts.push(unescape(body.slice(cursor, open)));
    const inner = body.slice(open + 2, i - 1).trim();
    const name = /^[A-Za-z_$][\w$.]*$/.test(inner) ? (inner.split(".").pop() ?? "param") : "param";
    parts.push({ hole: name.length >= 3 ? name : "param" });
    cursor = i;
  }
  parts.push(unescape(body.slice(cursor)));
  return parts.filter((part) => typeof part !== "string" || part.length > 0);
}

/** The property or variable a string is assigned to, read from the text before its opening quote. */
function keyBefore(source: string, quote: number): string | null {
  let i = quote - 1;
  while (i >= 0 && (source[i] === " " || source[i] === "\t")) i--;
  const sign = source[i];
  if (sign !== ":" && sign !== "=") return null;
  if (sign === "=" && i > 0 && "=!<>".includes(source[i - 1] ?? "")) return null;
  i--;
  while (i >= 0 && (source[i] === " " || source[i] === "\t")) i--;
  const closing = source[i];
  if (closing === '"' || closing === "'") {
    const open = source.lastIndexOf(closing, i - 1);
    if (open < 0 || i - open > 80) return null;
    const key = source.slice(open + 1, i);
    return /^[\w$.-]+$/.test(key) ? key : null;
  }
  const end = i + 1;
  while (i >= 0 && /[\w$]/.test(source[i] ?? "")) i--;
  const key = source.slice(i + 1, end);
  return key.length > 0 && key.length <= 80 ? key : null;
}

/**
 * Walks the text and hands every quoted string to the string detectors. It
 * does not understand regular expression literals, so a quote inside one can
 * throw it off for a while; that is the price of not parsing.
 */
function scanStrings(collector: Collector, source: string, rawTextCovered: boolean): void {
  const length = source.length;
  let i = 0;
  while (i < length) {
    const code = source.charCodeAt(i);
    if (code === 47) {
      const next = source.charCodeAt(i + 1);
      if (next === 47) {
        const end = source.indexOf("\n", i + 2);
        i = end < 0 ? length : end + 1;
        continue;
      }
      if (next === 42) {
        const end = source.indexOf("*/", i + 2);
        i = end < 0 ? length : end + 2;
        continue;
      }
      i++;
      continue;
    }
    if (code !== 34 && code !== 39 && code !== 96) {
      i++;
      continue;
    }
    const quote = i;
    let j = i + 1;
    let closed = false;
    while (j < length && j - quote <= MAX_STRING) {
      const inner = source.charCodeAt(j);
      if (inner === 92) {
        j += 2;
        continue;
      }
      if (inner === code) {
        closed = true;
        break;
      }
      // Quoted strings do not span lines; if this one seems to, the opening quote was not a string.
      if (code !== 96 && (inner === 10 || inner === 13)) break;
      j++;
    }
    if (!closed) {
      i = quote + 1;
      continue;
    }
    const body = source.slice(quote + 1, j);
    if (body.length >= 2) {
      const parts: Part[] = code === 96 ? templateParts(body) : [unescape(body)];
      scanString(collector, source, { parts }, quote, j + 1, {
        key: keyBefore(source, quote),
        callee: null,
        tag: null,
        addressTaken: false,
        rawTextCovered,
      });
    }
    i = j + 1;
  }
}

/** Addresses, cloud identifiers and secret formats straight from the text, wherever they sit. */
function scanRawText(collector: Collector, source: string): void {
  for (let offset = 0; offset < source.length; offset += WINDOW) {
    const end = Math.min(source.length, offset + WINDOW + OVERLAP);
    const window = source.slice(offset, end);
    for (const found of findUrls(window, 5000)) {
      // Matches that start in the overlap belong to the next window.
      if (found.index >= WINDOW && end < source.length) continue;
      recordUrl(collector, offset + found.index, found.raw, found.parsed);
    }
    scanCloud(collector, window, null, offset, true);
    const scan = scanSecretFormats(window);
    for (const hit of scan.secrets) {
      const start = offset + hit.index;
      collector.secret(start, start, start + hit.value.length, {
        rule: hit.rule,
        title: hit.title,
        confidence: hit.confidence,
        value: hit.value,
        display: hit.display,
        key: null,
        note: hit.note,
      });
    }
    for (const publicKey of scan.publicKeys) {
      collector.cloud(offset, {
        provider: publicKey.provider,
        kind: publicKey.kind,
        value: publicKey.value,
        resource: publicKey.resource,
        note: publicKey.note,
      });
    }
  }
}

const QUOTED = "([\"'`])([^\"'`\\n]{1,500})\\1";
const HTTP_METHOD = "GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS";

function holes(text: string): string {
  return text.replace(/\$\{[^{}]*\}/g, "{param}");
}

function scanCallSites(collector: Collector, source: string): void {
  const request = (
    start: number,
    text: string,
    method: string | null,
    client: HttpClient,
    confidence: Confidence,
  ): void => {
    const address = parseAddress(holes(text));
    if (address === null) return;
    const parameters = queryNames(address.query).map((name) => ({ name, in: "query" as const }));
    for (const parameter of parameters)
      collector.parameter(start, { name: parameter.name, in: "query", sources: ["url"] });
    collector.endpoint(start, {
      kind: "request",
      method,
      path: address.path,
      host: address.host,
      client,
      parameters,
      dynamic: address.dynamic,
      confidence,
    });
  };

  const direct = new RegExp(`(?<![\\w$.])${REQUEST_FUNCTION}\\s*\\(\\s*${QUOTED}`, "g");
  for (const match of source.matchAll(direct)) {
    const after = source.slice(match.index + match[0].length, match.index + match[0].length + 300);
    let method: string | null = null;
    if (/^\s*\)/.test(after)) {
      method = "GET";
    } else {
      const found = new RegExp(`\\bmethod\\s*:\\s*["'](${HTTP_METHOD})["']`, "i").exec(after.split(";")[0] ?? "");
      if (found !== null) method = (found[1] ?? "").toUpperCase();
    }
    request(match.index, match[2] ?? "", method, CLIENT_REQUEST_FUNCTION, "medium");
  }

  const opened = new RegExp(`\\.open\\s*\\(\\s*["'](${HTTP_METHOD})["']\\s*,\\s*${QUOTED.replace("\\1", "\\2")}`, "gi");
  for (const match of source.matchAll(opened)) {
    request(match.index + 1, match[3] ?? "", (match[1] ?? "").toUpperCase(), "xhr", "medium");
  }

  const verb = /\.(get|post|put|patch|delete)\s*\(\s*(["'`])((?:\/(?!\/)|https?:\/\/)[^"'`\n]{1,500})\2/g;
  for (const match of source.matchAll(verb)) {
    request(match.index + 1, match[3] ?? "", (match[1] ?? "").toUpperCase(), "axios-style", "low");
  }

  const socket = new RegExp(`\\bnew\\s+${SOCKET_CLASS}\\s*\\(\\s*${QUOTED}`, "g");
  for (const match of source.matchAll(socket)) {
    const text = holes(match[2] ?? "");
    const host = parseAddress(text)?.host ?? null;
    collector.websocket(match.index, {
      url: text,
      host,
      group: host === null ? null : classifyHost(host, collector.sites).group,
      source: "constructor",
      dynamic: text.includes("{"),
    });
  }
}

function scanSinks(collector: Collector, source: string): void {
  const html = "Check whether the value can carry markup that a user or another origin controls.";
  const code = "Check whether the code string can be influenced from outside.";
  for (const match of source.matchAll(/\.(innerHTML|outerHTML)\s*\+?=(?!=)/g)) {
    collector.sink(match.index + 1, {
      kind: "html-injection",
      sink: match[1] ?? "innerHTML",
      confidence: "low",
      note: NOTE + html,
    });
  }
  for (const match of source.matchAll(/\bdocument\.(write|writeln)\s*\(/g)) {
    collector.sink(match.index + "document.".length, {
      kind: "html-injection",
      sink: `document.${match[1] ?? "write"}`,
      confidence: "low",
      note: NOTE + html,
    });
  }
  for (const match of source.matchAll(/\.insertAdjacentHTML\s*\(/g)) {
    collector.sink(match.index + 1, {
      kind: "html-injection",
      sink: "insertAdjacentHTML",
      confidence: "low",
      note: NOTE + html,
    });
  }
  for (const match of source.matchAll(/\bdangerouslySetInnerHTML\b/g)) {
    collector.sink(match.index, {
      kind: "html-injection",
      sink: "dangerouslySetInnerHTML",
      confidence: "low",
      note: NOTE + html,
    });
  }
  for (const match of source.matchAll(/(?<![\w$.])eval\s*\(\s*(?![\s"'`)])/g)) {
    collector.sink(match.index, { kind: "code-execution", sink: "eval", confidence: "low", note: NOTE + code });
  }
  for (const match of source.matchAll(/\bnew\s+(Function)\s*\(/g)) {
    collector.sink(match.index + match[0].indexOf("Function"), {
      kind: "code-execution",
      sink: "Function constructor",
      confidence: "low",
      note: NOTE + code,
    });
  }
  for (const match of source.matchAll(/\b(addEventListener)\s*\(\s*["']message["']/g)) {
    collector.sink(match.index, {
      kind: "message-listener",
      sink: 'addEventListener("message")',
      confidence: "low",
      note: NOTE + "Check that the handler validates event.origin before it uses event.data.",
    });
  }
  for (const match of source.matchAll(
    /(?<![\w$])(?:(?:window|document|self|top|parent)\.)?location(\.href)?\s*=(?!=)\s*(?![\s"'`])/g,
  )) {
    const sink = match[1] !== undefined ? "location.href" : "location";
    const anchor = match.index + match[0].indexOf(match[1] !== undefined ? "href" : "location");
    collector.sink(anchor, {
      kind: "navigation",
      sink,
      confidence: "low",
      note: NOTE + "Check where the target comes from.",
    });
  }
  for (const match of source.matchAll(
    /(?<![\w$])(?:(?:window|document|self|top|parent)\.)?location\.(assign|replace)\s*\(\s*(?![\s"'`])/g,
  )) {
    const method = match[1] ?? "assign";
    collector.sink(match.index + match[0].indexOf(method), {
      kind: "navigation",
      sink: `location.${method}`,
      confidence: "low",
      note: NOTE + "Check where the target comes from.",
    });
  }
}

/**
 * Extraction without a syntax tree. Used alone when a file cannot be parsed at
 * all, and next to the tolerant parser to cover what its tree may have dropped.
 */
export function extractFromPatterns(collector: Collector, source: string, options: PatternOptions): void {
  const previous = collector.by;
  collector.by = "pattern";
  try {
    if (options.rawText) scanRawText(collector, source);
    scanStrings(collector, source, options.rawText);
    scanCallSites(collector, source);
    if (options.sinks) scanSinks(collector, source);
  } finally {
    collector.by = previous;
  }
}
