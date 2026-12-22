import { isComplete, render, staticTexts, type StaticString } from "../ast/eval.ts";
import type { Confidence, EndpointKind } from "../types.ts";
import {
  findUrls,
  isAssetPath,
  isNamespaceUrl,
  looksLikeApiPath,
  parseAfterScheme,
  pathShape,
  queryNames,
  queryOf,
  relativeApiPath,
  type ParsedUrl,
} from "./address.ts";
import { scanCloud, scanCloudKeyed } from "./cloud.ts";
import type { Collector } from "./collector.ts";
import { scanCompiledDocumentJson, scanGraphqlText } from "./graphql.ts";
import { classifyHost, isKnownTld, parseBareHost } from "./hosts.ts";
import { scanSecretAssignment, scanSecretFormats } from "./secrets.ts";

/** What the surrounding code says about a string. */
export interface StringContext {
  /** Property or variable the string is assigned to. */
  key: string | null;
  /** Function the string is an argument of. */
  callee: string | null;
  /** Tag of a tagged template. */
  tag: string | null;
  /** A call site already reported this string as a request address. */
  addressTaken: boolean;
  /**
   * Addresses, cloud identifiers and secret formats were already collected
   * from the raw text of the file, so this string must not report them again.
   */
  rawTextCovered?: boolean;
}

const MAX_SCAN = 200_000;
const MAX_URL = 2000;

/** Property names that hold client-side routes. */
const ROUTE_KEYS = new Set([
  "path",
  "to",
  "redirectTo",
  "route",
  "pathname",
  "href",
  "navigateTo",
  "redirect",
  "basename",
]);

const GRAPHQL_TAGS = new Set(["gql", "graphql"]);

export function recordUrl(collector: Collector, start: number, raw: string, url: ParsedUrl): void {
  if (isNamespaceUrl(url)) return;
  const classified = classifyHost(url.host, collector.sites);
  const text = raw.length > MAX_URL ? `${raw.slice(0, MAX_URL)}…` : raw;
  collector.url(start, {
    url: text,
    scheme: url.scheme,
    host: url.host,
    group: classified.group,
    dynamic: url.dynamic,
  });
  // A host that is one placeholder and nothing else names nothing.
  if (!/^\{[^{}]*\}$/.test(url.host)) {
    collector.host(start, {
      host: url.host,
      group: classified.group,
      internalReason: classified.internalReason,
      schemes: url.scheme === "" ? [] : [url.scheme],
    });
  }
  if (url.scheme === "ws" || url.scheme === "wss") {
    collector.websocket(start, {
      url: text,
      host: url.host,
      group: classified.group,
      source: "literal",
      dynamic: url.dynamic,
    });
  }
  for (const name of queryNames(url.query)) {
    collector.parameter(start, { name, in: "query", sources: ["url"] });
  }
}

function recordPath(collector: Collector, start: number, text: string, key: string | null): void {
  let path = text;
  const hash = path.indexOf("#");
  if (hash >= 0) path = path.slice(0, hash);
  const question = path.indexOf("?");
  if (question >= 0) path = path.slice(0, question);

  let shape = pathShape(path);
  let confidence: Confidence;
  if (shape !== null) {
    // "/" + id reads as "/{id}": a path with nothing fixed in it says nothing.
    if (shape.dynamic && !/[A-Za-z]/.test(path.replace(/\{[^{}]*\}/g, ""))) return;
    confidence = looksLikeApiPath(path) ? "medium" : shape.segments > 1 ? "medium" : "low";
  } else {
    // "{baseUrl}/users/{id}": a path behind a base that is only known at run time.
    const based = /^(\{[A-Za-z0-9_$.-]*\})(\/.*)$/.exec(path);
    if (based !== null) {
      shape = pathShape(based[2] ?? "");
      if (shape !== null && !/[A-Za-z]/.test((based[2] ?? "").replace(/\{[^{}]*\}/g, ""))) shape = null;
      confidence = "medium";
    } else {
      shape = relativeApiPath(path);
      confidence = "low";
    }
  }
  if (shape === null || isAssetPath(path)) return;
  const kind: EndpointKind = shape.route || (key !== null && ROUTE_KEYS.has(key)) ? "route" : "path";
  collector.endpoint(start, {
    kind,
    method: null,
    path,
    host: null,
    client: null,
    parameters: [],
    dynamic: shape.dynamic,
    confidence,
  });
}

/**
 * Runs every string-level detector over one string. The start and end offsets
 * bound the expression in the source.
 */
export function scanString(
  collector: Collector,
  source: string,
  value: StaticString,
  start: number,
  end: number,
  context: StringContext,
): void {
  const text = render(value);
  if (text.length < 2) return;
  // Embedded files carry nothing this pass reads; inline source maps are handled on their own.
  if (text.startsWith("data:")) return;
  const complete = isComplete(value);
  const covered = context.rawTextCovered === true;

  if (!covered && text.includes("://")) {
    for (const found of findUrls(text)) recordUrl(collector, start, found.raw, found.parsed);
  }
  if (text.length > MAX_SCAN) return;

  const trimmed = text.trim();
  if (trimmed.startsWith("//")) {
    const match = /^\/\/([A-Za-z0-9.-]+\.([A-Za-z]{2,}))(?::\d{1,5})?(?:[/?#][^\s]*)?$/.exec(trimmed);
    if (match !== null && isKnownTld(match[2] ?? "")) {
      const parsed = parseAfterScheme("", trimmed.slice(2));
      if (parsed !== null) recordUrl(collector, start, trimmed, parsed);
    }
  } else if (complete && !text.includes("://")) {
    const bare = parseBareHost(trimmed, context.key);
    if (bare !== null) {
      const classified = classifyHost(bare.host, collector.sites);
      collector.host(start, {
        host: bare.host,
        group: classified.group,
        internalReason: classified.internalReason,
        schemes: [],
      });
    } else if (!context.addressTaken) {
      recordPath(collector, start, trimmed, context.key);
    }
  } else if (!context.addressTaken && !text.includes("://")) {
    recordPath(collector, start, trimmed, context.key);
  }

  if (!context.addressTaken && !text.includes("://")) {
    const query = queryOf(trimmed);
    if (query !== null) {
      for (const name of queryNames(query)) collector.parameter(start, { name, in: "query", sources: ["url"] });
    }
  }

  if (covered) scanCloudKeyed(collector, text, complete ? context.key : null, start);
  else scanCloud(collector, text, complete ? context.key : null, start);

  let formatHit = false;
  for (const part of staticTexts(value)) {
    const scan = scanSecretFormats(part);
    if (covered) {
      formatHit = formatHit || scan.secrets.length > 0 || scan.publicKeys.length > 0;
      continue;
    }
    for (const hit of scan.secrets) {
      formatHit = true;
      collector.secret(start, ...spanOf(source, hit.value, start, end), {
        rule: hit.rule,
        title: hit.title,
        confidence: hit.confidence,
        value: hit.value,
        display: hit.display,
        key: context.key,
        note: hit.note,
      });
    }
    for (const publicKey of scan.publicKeys) {
      formatHit = true;
      collector.cloud(start, {
        provider: publicKey.provider,
        kind: publicKey.kind,
        value: publicKey.value,
        resource: publicKey.resource,
        note: publicKey.note,
      });
    }
  }
  if (complete && !formatHit) {
    const hit = scanSecretAssignment(text, context.key);
    if (hit !== null && !isPublicIdentifier(text)) {
      collector.secret(start, ...spanOf(source, hit.value, start, end), {
        rule: hit.rule,
        title: hit.title,
        confidence: hit.confidence,
        value: hit.value,
        display: hit.display,
        key: context.key,
        note: hit.note,
      });
    }
  }

  const known =
    (context.tag !== null && GRAPHQL_TAGS.has(context.tag)) ||
    (context.callee !== null && GRAPHQL_TAGS.has(context.callee));
  if (known || text.includes("{")) {
    const document = complete ? text : render(value, (name) => `${"$"}{${name}}`);
    scanGraphqlText(collector, document, known, start);
  }
  if (complete && text.startsWith("{")) {
    if (text.includes('"Document"')) scanCompiledDocumentJson(collector, text, start);
    else if (text.includes('"query"')) scanJsonBody(collector, text, start);
  }
}

/** A request body kept as JSON text: {"query":"query X { ... }","operationName":"X"}. */
function scanJsonBody(collector: Collector, text: string, start: number): void {
  if (text.length > MAX_SCAN) return;
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return;
  }
  if (typeof parsed !== "object" || parsed === null) return;
  const query = (parsed as { query?: unknown }).query;
  if (typeof query === "string") scanGraphqlText(collector, query, true, start);
}

/** Keys that look random and are public by design; the cloud rules report them. */
function isPublicIdentifier(text: string): boolean {
  return /^AIza[0-9A-Za-z_-]{35}$/.test(text) || /^pk_(?:live|test)_/.test(text) || /^da2-[a-z0-9]{26}$/.test(text);
}

/** Where the value sits inside the expression, so that an excerpt can mask exactly that. */
function spanOf(source: string, value: string, start: number, end: number): [number, number] {
  const at = source.indexOf(value, start);
  if (at >= 0 && at + value.length <= end) return [at, at + value.length];
  return [start, end];
}
