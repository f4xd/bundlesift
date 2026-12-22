import type { SourceMapSummary } from "./types.ts";
import { base64ToText } from "./util/base64.ts";

export interface SourceMapReference {
  /** The address as written after sourceMappingURL=. */
  reference: string;
  /** Offset of the comment in the source. */
  start: number;
  inline: boolean;
}

const REFERENCE_IN_TEXT =
  /(?:\/\/[#@][ \t]*sourceMappingURL=([^\s'"`]+)[ \t]*$)|(?:\/\*[#@][ \t]*sourceMappingURL=([^\s*'"`]+)[ \t]*\*\/)/gm;
const REFERENCE_IN_COMMENT = /^[#@][ \t]*sourceMappingURL=(\S+)\s*$/;

/**
 * Finds source map references by text pattern. It needs no parse, so callers
 * can use it to decide what to load before the analysis starts.
 */
export function findSourceMapReferences(source: string): SourceMapReference[] {
  const out: SourceMapReference[] = [];
  if (!source.includes("sourceMappingURL=")) return out;
  for (const match of source.matchAll(REFERENCE_IN_TEXT)) {
    const reference = match[1] ?? match[2];
    if (reference === undefined) continue;
    out.push({ reference, start: match.index, inline: reference.startsWith("data:") });
  }
  return out;
}

/** Reads a reference out of one comment body, as the parser reports it (without the comment marks). */
export function referenceFromComment(text: string, start: number): SourceMapReference | null {
  const match = REFERENCE_IN_COMMENT.exec(text.trim());
  if (match === null || match[1] === undefined) return null;
  return { reference: match[1], start, inline: match[1].startsWith("data:") };
}

/** Shortens an inline map for display. */
export function displayReference(reference: string): string {
  if (!reference.startsWith("data:") || reference.length <= 80) return reference;
  const comma = reference.indexOf(",");
  const head = comma > 0 && comma < 80 ? reference.slice(0, comma + 1) : reference.slice(0, 40);
  return `${head}… (${reference.length} characters)`;
}

/** Decodes a data: address that holds a source map. Returns null when it is not one. */
export function decodeInlineSourceMap(reference: string): string | null {
  if (!reference.startsWith("data:")) return null;
  const comma = reference.indexOf(",");
  if (comma < 0) return null;
  const meta = reference.slice(5, comma).toLowerCase();
  const body = reference.slice(comma + 1);
  if (meta.endsWith(";base64")) return base64ToText(body);
  try {
    return decodeURIComponent(body);
  } catch {
    return null;
  }
}

export interface ParsedSourceMap {
  version: number | null;
  file: string | null;
  sourceRoot: string | null;
  /** Source names, with the source root already applied for sectioned maps. */
  sources: string[];
  /** Embedded content per source, in the same order. Null where the map has none. */
  sourcesContent: Array<string | null>;
  names: number;
}

export class SourceMapError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SourceMapError";
  }
}

const MAX_SOURCES = 200_000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readFlatMap(map: Record<string, unknown>, out: ParsedSourceMap, applyRoot: boolean): void {
  const sources = Array.isArray(map["sources"]) ? (map["sources"] as unknown[]) : [];
  const contents = Array.isArray(map["sourcesContent"]) ? (map["sourcesContent"] as unknown[]) : [];
  const root = typeof map["sourceRoot"] === "string" ? map["sourceRoot"] : "";
  for (let i = 0; i < sources.length; i++) {
    if (out.sources.length >= MAX_SOURCES) throw new SourceMapError(`The map lists more than ${MAX_SOURCES} sources.`);
    const raw = sources[i];
    let name = typeof raw === "string" ? raw : "";
    if (applyRoot && root.length > 0 && name.length > 0 && !/^(?:[a-z][a-z0-9+.-]*:|\/)/i.test(name)) {
      name = `${root.replace(/\/?$/, "/")}${name}`;
    }
    out.sources.push(name);
    const content = contents[i];
    out.sourcesContent.push(typeof content === "string" ? content : null);
  }
  if (Array.isArray(map["names"])) out.names += map["names"].length;
}

/** Parses the text of a source map (version 3, flat or sectioned). Throws SourceMapError when it is not one. */
export function parseSourceMap(text: string): ParsedSourceMap {
  // Some servers prefix JSON with )]}' to stop it being run as a script.
  const body = text.startsWith(")]}") ? text.slice(text.indexOf("\n") + 1) : text;
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    throw new SourceMapError("The source map is not valid JSON.");
  }
  if (!isRecord(parsed)) throw new SourceMapError("The source map is not a JSON object.");
  const out: ParsedSourceMap = {
    version: typeof parsed["version"] === "number" ? parsed["version"] : null,
    file: typeof parsed["file"] === "string" ? parsed["file"] : null,
    sourceRoot: typeof parsed["sourceRoot"] === "string" ? parsed["sourceRoot"] : null,
    sources: [],
    sourcesContent: [],
    names: 0,
  };
  if (Array.isArray(parsed["sections"])) {
    for (const section of parsed["sections"] as unknown[]) {
      if (isRecord(section) && isRecord(section["map"])) readFlatMap(section["map"], out, true);
    }
    return out;
  }
  if (!Array.isArray(parsed["sources"])) {
    throw new SourceMapError("The JSON has no sources list, so it is not a source map.");
  }
  readFlatMap(parsed, out, false);
  return out;
}

const MAX_SOURCE_NAMES = 100;

export function summarizeSourceMap(map: ParsedSourceMap): SourceMapSummary {
  const named = map.sources.filter((name) => name.length > 0);
  return {
    version: map.version,
    file: map.file,
    sourceRoot: map.sourceRoot,
    sources: map.sources.length,
    sourcesWithContent: map.sourcesContent.filter((content) => content !== null).length,
    names: map.names,
    sourceNames: named.slice(0, MAX_SOURCE_NAMES),
    sourceNamesTruncated: named.length > MAX_SOURCE_NAMES,
  };
}

const WINDOWS_RESERVED = /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i;
const UNSAFE_CHARACTERS = /[^\p{L}\p{N}._ @+=,()[\]{}~!$&'-]/gu;
const MAX_SEGMENT = 100;
const MAX_DEPTH = 32;
const MAX_PATH = 400;

function sanitizeSegment(segment: string): string {
  let out = segment.normalize("NFC").replace(UNSAFE_CHARACTERS, "_");
  out = out.replace(/^ +/, "_").replace(/[ .]+$/, "_");
  if (out.length > MAX_SEGMENT) out = out.slice(0, MAX_SEGMENT);
  if (out.length === 0) return "_";
  // No hidden files or directories: a rebuilt tree must not be able to carry .git, .npmrc and the like.
  if (out.startsWith(".")) out = `_${out}`;
  // HEAD next to objects/ and refs/ is what makes a directory a bare repository.
  if (WINDOWS_RESERVED.test(out) || out.toUpperCase() === "HEAD") out = `_${out}`;
  return out;
}

/**
 * Turns a source name from a map into a relative path that is safe to create
 * under an output directory. The result never starts with a slash, never
 * contains "..", a drive, a scheme, a control character or a hidden segment,
 * whatever the map says.
 */
export function sanitizeSourcePath(name: string, sourceRoot: string | null = null): string {
  let text = name;
  if (sourceRoot !== null && sourceRoot.length > 0 && !/^(?:[a-z][a-z0-9+.-]*:|[\\/])/i.test(name)) {
    text = `${sourceRoot}/${name}`;
  }
  text = text.replace(/\\/g, "/");
  // Drop the scheme and its slashes: "webpack:///./src/a.ts", "file:///home/u/a.ts", "C:/x/a.ts".
  text = text.replace(/^[a-z][a-z0-9+.-]*:\/*/i, "");
  const segments: string[] = [];
  for (const piece of text.split("/")) {
    if (piece === "" || piece === ".") continue;
    if (piece === "..") {
      // Never climb above the root of the tree.
      segments.pop();
      continue;
    }
    segments.push(sanitizeSegment(piece));
  }
  let kept = segments.length > MAX_DEPTH ? segments.slice(-MAX_DEPTH) : segments;
  while (kept.length > 1 && kept.join("/").length > MAX_PATH) kept = kept.slice(1);
  return kept.length === 0 ? "unnamed" : kept.join("/");
}

export interface RebuiltFile {
  /** Safe relative path, with forward slashes. */
  path: string;
  /** The source name as the map has it. */
  source: string;
  content: string;
}

export interface RebuildLimits {
  maxFiles?: number;
  maxTotalCharacters?: number;
}

export interface RebuildResult {
  files: RebuiltFile[];
  skipped: Array<{ source: string; reason: string }>;
}

function withSuffix(path: string, counter: number): string {
  const slash = path.lastIndexOf("/");
  const directory = path.slice(0, slash + 1);
  const file = path.slice(slash + 1);
  const dot = file.lastIndexOf(".");
  return dot > 0 ? `${directory}${file.slice(0, dot)}~${counter}${file.slice(dot)}` : `${directory}${file}~${counter}`;
}

/**
 * Rebuilds the original source tree from the sources a map embeds. It returns
 * the files; writing them is up to the caller. Paths are made safe here, and
 * two sources never end up on the same path, also on file systems that ignore
 * case.
 */
export function rebuildSourceTree(map: ParsedSourceMap, limits: RebuildLimits = {}): RebuildResult {
  const maxFiles = limits.maxFiles ?? 20_000;
  const maxTotal = limits.maxTotalCharacters ?? 512 * 1024 * 1024;
  const files: RebuiltFile[] = [];
  const skipped: RebuildResult["skipped"] = [];
  const usedFiles = new Set<string>();
  const usedDirectories = new Set<string>();
  let total = 0;

  // A directory this path needs already exists as a file.
  const blockedByFile = (path: string): boolean => {
    const lower = path.toLowerCase();
    let slash = lower.lastIndexOf("/");
    while (slash > 0) {
      if (usedFiles.has(lower.slice(0, slash))) return true;
      slash = lower.lastIndexOf("/", slash - 1);
    }
    return false;
  };
  const taken = (path: string): boolean => {
    const lower = path.toLowerCase();
    return usedFiles.has(lower) || usedDirectories.has(lower);
  };

  for (let i = 0; i < map.sources.length; i++) {
    const source = map.sources[i] ?? "";
    const content = map.sourcesContent[i] ?? null;
    if (content === null) {
      skipped.push({ source, reason: "no embedded content" });
      continue;
    }
    if (files.length >= maxFiles) {
      skipped.push({ source, reason: `more than ${maxFiles} files` });
      continue;
    }
    if (total + content.length > maxTotal) {
      skipped.push({ source, reason: "size limit reached" });
      continue;
    }
    let base = sanitizeSourcePath(source.length > 0 ? source : `source-${i}`, map.sourceRoot);
    if (blockedByFile(base)) base = `_conflicts/${i}/${base}`;
    let path = base;
    for (let counter = 2; taken(path); counter++) path = withSuffix(base, counter);
    const lower = path.toLowerCase();
    usedFiles.add(lower);
    let slash = lower.lastIndexOf("/");
    while (slash > 0) {
      usedDirectories.add(lower.slice(0, slash));
      slash = lower.lastIndexOf("/", slash - 1);
    }
    total += content.length;
    files.push({ path, source, content });
  }
  return { files, skipped };
}
