/** Reading addresses and paths out of text. No network, no resolution: this is string work only. */

export interface ParsedUrl {
  scheme: string;
  host: string;
  port: string | null;
  path: string;
  query: string;
  /** True when some part is a run-time placeholder. */
  dynamic: boolean;
}

/** Schemes that name something reachable over a network. Others (blob, data, webpack, app links) are ignored. */
export const NETWORK_SCHEMES = new Set([
  "http",
  "https",
  "ws",
  "wss",
  "ftp",
  "ftps",
  "sftp",
  "ssh",
  "git",
  "redis",
  "rediss",
  "mongodb",
  "mongodb+srv",
  "postgres",
  "postgresql",
  "mysql",
  "amqp",
  "amqps",
  "mqtt",
  "mqtts",
  "ldap",
  "ldaps",
  "smb",
  "nats",
]);

const HOLE = /\{[A-Za-z0-9_$.-]*\}/g;

function lowerOutsideHoles(text: string): string {
  let out = "";
  let last = 0;
  for (const match of text.matchAll(HOLE)) {
    out += text.slice(last, match.index).toLowerCase() + match[0];
    last = match.index + match[0].length;
  }
  return out + text.slice(last).toLowerCase();
}

/** Parses "scheme://authority/path?query#fragment". Returns null when there is no usable host. */
export function parseAbsoluteUrl(raw: string): ParsedUrl | null {
  const schemeEnd = raw.indexOf("://");
  if (schemeEnd <= 0) return null;
  const scheme = raw.slice(0, schemeEnd).toLowerCase();
  if (!/^[a-z][a-z0-9+.-]*$/.test(scheme)) return null;
  return parseAfterScheme(scheme, raw.slice(schemeEnd + 3));
}

/** Parses the part after "//", for protocol-relative addresses too. */
export function parseAfterScheme(scheme: string, rest: string): ParsedUrl | null {
  let end = rest.length;
  for (const mark of ["/", "?", "#"]) {
    const index = rest.indexOf(mark);
    if (index >= 0 && index < end) end = index;
  }
  let authority = rest.slice(0, end);
  let tail = rest.slice(end);
  const at = authority.lastIndexOf("@");
  if (at >= 0) authority = authority.slice(at + 1);
  // "https://api.example.com" + path reads as "https://api.example.com{path}": the placeholder is the path, not the host.
  const glued = /^(.*[A-Za-z0-9])(\{[A-Za-z0-9_$.-]*\})$/.exec(authority);
  if (glued !== null) {
    const before = (glued[1] ?? "").replace(HOLE, "");
    if (before.includes(".") || before.toLowerCase().startsWith("localhost")) {
      authority = glued[1] ?? "";
      tail = (glued[2] ?? "") + tail;
    }
  }

  let host: string;
  let port: string | null = null;
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    if (close < 0) return null;
    host = authority.slice(0, close + 1).toLowerCase();
    const after = authority.slice(close + 1);
    if (after.startsWith(":")) port = after.slice(1);
    if (!/^\[[0-9a-f:.]+\]$/.test(host)) return null;
  } else {
    const colon = authority.lastIndexOf(":");
    if (colon >= 0 && /^(?:\d{1,5}|\{[A-Za-z0-9_$.-]*\})$/.test(authority.slice(colon + 1))) {
      port = authority.slice(colon + 1);
      authority = authority.slice(0, colon);
    }
    host = lowerOutsideHoles(authority);
    if (host.endsWith(".")) host = host.slice(0, -1);
    if (!/^(?:[a-z0-9_-]|\{[A-Za-z0-9_$.-]*\}|\.)+$/.test(host)) return null;
    if (host.startsWith(".") || host.includes("..")) return null;
    // Something must be left once placeholders are taken out, unless the whole host is one placeholder.
    const fixed = host.replace(HOLE, "");
    if (fixed.length === 0 && !/^\{[A-Za-z0-9_$.-]*\}$/.test(host)) return null;
  }
  if (host.length === 0) return null;

  let path = tail;
  let query = "";
  const hash = path.indexOf("#");
  if (hash >= 0) path = path.slice(0, hash);
  const question = path.indexOf("?");
  if (question >= 0) {
    query = path.slice(question + 1);
    path = path.slice(0, question);
  }
  return { scheme, host, port, path, query, dynamic: rest.includes("{") };
}

const ADDRESS_IN_TEXT = /\b([a-z][a-z0-9+.-]{1,15}):\/\/[^\s"'<>\\`^|]+/gi;

function trimTrailing(raw: string): string {
  let text = raw;
  for (;;) {
    const last = text[text.length - 1];
    if (last === undefined) return text;
    if (".,;:!?'".includes(last)) {
      text = text.slice(0, -1);
    } else if (last === ")" && !text.includes("(")) {
      text = text.slice(0, -1);
    } else if (last === "]" && !text.includes("[")) {
      text = text.slice(0, -1);
    } else if (last === "}" && count(text, "{") < count(text, "}")) {
      text = text.slice(0, -1);
    } else {
      return text;
    }
  }
}

function count(text: string, char: string): number {
  let total = 0;
  for (let i = 0; i < text.length; i++) if (text[i] === char) total++;
  return total;
}

export interface FoundUrl {
  raw: string;
  parsed: ParsedUrl;
  /** Offset of the address in the text. */
  index: number;
}

/** Every absolute address with a network scheme in a piece of text. */
export function findUrls(text: string, limit: number = 200): FoundUrl[] {
  const out: FoundUrl[] = [];
  if (!text.includes("://")) return out;
  for (const match of text.matchAll(ADDRESS_IN_TEXT)) {
    const scheme = (match[1] ?? "").toLowerCase();
    if (!NETWORK_SCHEMES.has(scheme)) continue;
    const raw = trimTrailing(match[0]);
    const parsed = parseAbsoluteUrl(raw);
    if (parsed !== null) out.push({ raw, parsed, index: match.index });
    if (out.length >= limit) break;
  }
  return out;
}

/** Hosts that only name XML vocabularies. They are identifiers, not places anything connects to. */
const NAMESPACE_HOSTS = new Set([
  "www.w3.org",
  "schemas.xmlsoap.org",
  "schemas.microsoft.com",
  "schemas.openxmlformats.org",
  "purl.org",
  "xmlns.com",
  "ns.adobe.com",
]);

export function isNamespaceUrl(url: ParsedUrl): boolean {
  return url.scheme === "http" && NAMESPACE_HOSTS.has(url.host);
}

const PLAIN_SEGMENT = /^(?:[A-Za-z0-9_.~%@+,;=!$&'-]|\{[A-Za-z0-9_$.-]*\})+$/;
const ROUTE_SEGMENT = /^(?::[A-Za-z_]\w*[?*+]?|\*\*?|\[(?:\.\.\.)?[A-Za-z_]\w*\]|\(\.\*\))$/;

/** File types that are assets, not endpoints. */
const ASSET_EXTENSION =
  /\.(?:png|jpe?g|gif|svg|webp|avif|ico|bmp|tiff?|woff2?|ttf|eot|otf|css|scss|sass|less|mp3|mp4|webm|ogg|wav|mov|avi|m4a|js|mjs|cjs|jsx|ts|tsx|map|vue|wasm|html?|md|txt|swf)$/i;

export interface PathShape {
  /** Has router-style parameters such as :id or [id]. */
  route: boolean;
  dynamic: boolean;
  segments: number;
}

/**
 * Checks that text is a URL path: a leading slash and well-formed segments.
 * Strict on purpose, because any string that starts with a slash gets here.
 */
export function pathShape(path: string): PathShape | null {
  if (path.length < 2 || path.length > 2000 || !path.startsWith("/") || path.startsWith("//")) return null;
  const pieces = path.split("/");
  let route = false;
  let named = false;
  let segments = 0;
  for (let i = 1; i < pieces.length; i++) {
    const piece = pieces[i] as string;
    if (piece.length === 0) {
      // Only a trailing slash may leave an empty piece.
      if (i !== pieces.length - 1) return null;
      continue;
    }
    segments++;
    if (ROUTE_SEGMENT.test(piece)) {
      route = true;
      // A wildcard alone names nothing: "/*" and "/**/*" are comment marks and globs, not routes.
      if (/[A-Za-z]/.test(piece)) named = true;
      continue;
    }
    if (!PLAIN_SEGMENT.test(piece)) return null;
    if (piece === "." || piece === "..") return null;
    if (/[A-Za-z{]/.test(piece)) named = true;
  }
  if (segments === 0 || !named) return null;
  // "/c", "/s": one character says too little. These are mostly command switches.
  if (segments === 1 && path.replace(/\//g, "").length < 2) return null;
  return { route, dynamic: path.includes("{"), segments };
}

export function isAssetPath(path: string): boolean {
  return ASSET_EXTENSION.test(path);
}

const API_FIRST_SEGMENT = /^(?:api|apis|rest|v\d{1,2}|graphql|gql|ajax|rpc|services?|oauth2?|auth|wp-json)$/i;

/** A path written without its leading slash, accepted only when it starts like an API path: "api/v1/users". */
export function relativeApiPath(text: string): PathShape | null {
  const slash = text.indexOf("/");
  if (slash <= 0 || !API_FIRST_SEGMENT.test(text.slice(0, slash))) return null;
  return pathShape(`/${text}`);
}

export function looksLikeApiPath(path: string): boolean {
  return /(?:^|\/)(?:api|apis|rest|graphql|gql|ajax|rpc|oauth2?|auth|v\d{1,2}|wp-json)(?:\/|$)|\.json$/i.test(path);
}

export interface Address {
  host: string | null;
  path: string;
  query: string;
  dynamic: boolean;
}

/**
 * Reads the address argument of a request call. More lenient than the literal
 * check, because the call site already says the text is an address.
 */
export function parseAddress(text: string): Address | null {
  const trimmed = text.trim();
  if (trimmed.length === 0 || trimmed.length > 4000 || /\s/.test(trimmed)) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    const parsed = parseAbsoluteUrl(trimmed);
    if (parsed === null) return null;
    return {
      host: parsed.host,
      path: parsed.path === "" ? "/" : parsed.path,
      query: parsed.query,
      dynamic: parsed.dynamic,
    };
  }
  if (trimmed.startsWith("//")) {
    const parsed = parseAfterScheme("", trimmed.slice(2));
    if (parsed === null) return null;
    return {
      host: parsed.host,
      path: parsed.path === "" ? "/" : parsed.path,
      query: parsed.query,
      dynamic: parsed.dynamic,
    };
  }
  if (/^[a-z][a-z0-9+.-]*:/i.test(trimmed) && !trimmed.startsWith("{")) return null;
  let path = trimmed;
  let query = "";
  const hash = path.indexOf("#");
  if (hash >= 0) path = path.slice(0, hash);
  const question = path.indexOf("?");
  if (question >= 0) {
    query = path.slice(question + 1);
    path = path.slice(0, question);
  }
  // Needs something fixed to be worth reporting: "{url}" alone says nothing.
  const fixed = path.replace(HOLE, "");
  if (!/[A-Za-z0-9]/.test(fixed)) return null;
  if (/[<>"'`\\^|]/.test(path)) return null;
  return { host: null, path, query, dynamic: trimmed.includes("{") };
}

const PARAMETER_NAME = /^[A-Za-z_][\w.\-[\]]{0,63}$/;

/** Names in a query string. Values are ignored. */
export function queryNames(query: string): string[] {
  const names: string[] = [];
  for (const pair of query.split("&")) {
    const equals = pair.indexOf("=");
    const name = equals >= 0 ? pair.slice(0, equals) : pair;
    if (PARAMETER_NAME.test(name)) names.push(name);
  }
  return [...new Set(names)];
}

/** The query string inside text that reads like an address or a piece of one, such as "?page=" or "&sort=". */
export function queryOf(text: string): string | null {
  if (text.length > 4000 || /\s/.test(text)) return null;
  if (/^&[A-Za-z_][\w.\-[\]]*=/.test(text)) return text.slice(1).split("#")[0] ?? null;
  const question = text.indexOf("?");
  if (question < 0) return null;
  const before = text.slice(0, question);
  const after = text.slice(question + 1).split("#")[0] ?? "";
  const hasValue = /^[A-Za-z_][\w.\-[\]]*=/.test(after);
  // A name with no "=" only counts after a path; "?word" on its own is just a string that starts with a question mark.
  if (!hasValue && (before.length === 0 || !/^[A-Za-z_][\w.\-[\]]*(?:&|$)/.test(after))) return null;
  if (before.length > 0 && !/^(?:[a-z][a-z0-9+.-]*:)?[\w\-.~%:@{}/$+]*$/i.test(before)) return null;
  // "a?b" in prose or in a ternary printed as text is not a query string: ask for a path or address before the mark.
  if (before.length > 0 && !before.includes("/") && !before.endsWith("}")) return null;
  return after;
}
