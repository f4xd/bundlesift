import { beautify, type Beautified } from "./beautify.ts";
import { Collector } from "./extract/collector.ts";
import { normaliseSite } from "./extract/hosts.ts";
import { extractFromPatterns } from "./extract/patterns.ts";
import { extractFromSyntax } from "./extract/syntax.ts";
import { parseSource, type ParseOutcome } from "./parse.ts";
import { assemble, type AnalysedFile } from "./report.ts";
import {
  decodeInlineSourceMap,
  displayReference,
  findSourceMapReferences,
  parseSourceMap,
  referenceFromComment,
  summarizeSourceMap,
  type SourceMapReference,
} from "./sourcemap.ts";
import type {
  AnalysisResult,
  AnalyzeOptions,
  BeautifiedFile,
  FileReport,
  InputFile,
  ParseIssue,
  ProgressStage,
  SourceMapSummary,
} from "./types.ts";
import { sha256Hex, utf8 } from "./util/sha256.ts";
import { compareText, formatBytes, LineIndex, uniqueSorted } from "./util/text.ts";

export const DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024;
export const DEFAULT_MAX_SYNTAX_BYTES = 24 * 1024 * 1024;
const DEFAULT_MAX_LOCATIONS = 5;

/** Thrown for input the engine refuses: too large, or not the shape it expects. The message is meant for users. */
export class AnalysisError extends Error {
  readonly code: "too-large" | "invalid-input";

  constructor(code: "too-large" | "invalid-input", message: string) {
    super(message);
    this.name = "AnalysisError";
    this.code = code;
  }
}

interface Prepared {
  input: InputFile;
  bytes: number;
  sha256: string;
  duplicates: string[];
}

function isSourceMapInput(input: InputFile): boolean {
  if (!/\.map$/i.test(input.name)) return false;
  const head = input.source.slice(0, 2000);
  return head.trimStart().startsWith("{") || head.startsWith(")]}");
}

function baseName(name: string): string {
  const clean = name.split(/[?#]/)[0] ?? name;
  return clean.slice(Math.max(clean.lastIndexOf("/"), clean.lastIndexOf("\\")) + 1);
}

function mapSummary(text: string): { map: SourceMapSummary | null; error: string | null } {
  try {
    return { map: summarizeSourceMap(parseSourceMap(text)), error: null };
  } catch (error) {
    return { map: null, error: error instanceof Error ? error.message : "The source map could not be read." };
  }
}

function resolveReference(reference: string, base: string | undefined): string | null {
  if (base === undefined || reference.startsWith("data:")) return null;
  try {
    return new URL(reference, base).href;
  } catch {
    return null;
  }
}

function looksMinified(source: string, lines: LineIndex): boolean {
  return source.length > 500 && source.length / lines.lineCount > 200;
}

/**
 * Analyses source text and returns a report. It reads the code and never runs
 * it. It uses no network and no platform API, so it behaves the same in Node,
 * in a browser and in a Web Worker. It is synchronous; onProgress is called
 * between stages.
 */
export function analyze(inputs: readonly InputFile[], options: AnalyzeOptions = {}): AnalysisResult {
  // Callers on the other side of a worker message are not held to the types, so check the shape.
  const untrusted: unknown = inputs;
  if (!Array.isArray(untrusted)) throw new AnalysisError("invalid-input", "The input must be a list of files.");
  for (const input of untrusted as readonly unknown[]) {
    const candidate = input as Partial<InputFile> | null;
    if (
      candidate === null ||
      typeof candidate !== "object" ||
      typeof candidate.name !== "string" ||
      typeof candidate.source !== "string"
    ) {
      throw new AnalysisError("invalid-input", "Each file needs a name and its source text.");
    }
  }

  const maxTotal = options.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;
  const maxSyntax = options.maxSyntaxBytes ?? DEFAULT_MAX_SYNTAX_BYTES;
  const tooLarge = (bytes: number): AnalysisError =>
    new AnalysisError(
      "too-large",
      `The input is ${formatBytes(bytes)} and the limit is ${formatBytes(maxTotal)}. Analyse fewer files at a time or raise the limit.`,
    );
  // A string is never shorter in bytes than in characters, so this check is cheap and never wrong.
  const characters = inputs.reduce((total, input) => total + input.source.length, 0);
  if (characters > maxTotal) throw tooLarge(characters);

  const progress = (stage: ProgressStage, done: number, total: number): void => {
    if (options.onProgress !== undefined) options.onProgress({ stage, done, total });
  };

  // Stable order whatever order the caller used.
  const ordered = [...inputs].sort((a, b) => compareText(a.name, b.name));
  const maps = ordered.filter(isSourceMapInput);
  const scripts = ordered.filter((input) => !maps.includes(input));

  // Hash and deduplicate.
  const prepared: Prepared[] = [];
  const bySha = new Map<string, Prepared>();
  let totalBytes = 0;
  scripts.forEach((input, index) => {
    progress("hash", index, scripts.length);
    const bytes = utf8(input.source);
    totalBytes += bytes.length;
    if (totalBytes > maxTotal) throw tooLarge(totalBytes);
    const sha256 = sha256Hex(bytes);
    const existing = bySha.get(sha256);
    if (existing !== undefined) {
      existing.duplicates.push(input.name);
      return;
    }
    const entry: Prepared = { input, bytes: bytes.length, sha256, duplicates: [] };
    bySha.set(sha256, entry);
    prepared.push(entry);
  });
  progress("hash", scripts.length, scripts.length);

  const sites = new Set<string>();
  const given = options.site === undefined ? [] : Array.isArray(options.site) ? options.site : [options.site];
  for (const site of given) {
    const normalised = typeof site === "string" ? normaliseSite(site) : null;
    if (normalised !== null) sites.add(normalised);
  }
  if (options.siteFromUrl !== false) {
    for (const input of scripts) {
      if (input.url === undefined) continue;
      const normalised = normaliseSite(input.url);
      if (normalised !== null) sites.add(normalised);
    }
  }

  const usedMaps = new Set<InputFile>();
  const analysed: AnalysedFile[] = [];
  const beautifiedFiles: BeautifiedFile[] = [];

  prepared.forEach((entry, index) => {
    const { input } = entry;
    const source = input.source;
    const lines = new LineIndex(source);
    const minified = looksMinified(source, lines);

    progress("parse", index, prepared.length);
    const oversized = entry.bytes > maxSyntax;
    let outcome: ParseOutcome = parseSource(source, {
      collectTokens: minified,
      patternOnly: oversized,
      patternOnlyReason: `The file is ${formatBytes(entry.bytes)}, above the ${formatBytes(maxSyntax)} limit for syntax analysis.`,
    });

    progress("beautify", index, prepared.length);
    let beautified: Beautified | null = null;
    if (outcome.tokens !== null) {
      try {
        beautified = beautify(source, outcome.tokens);
      } catch {
        beautified = null;
      }
    }

    progress("extract", index, prepared.length);
    let collector = new Collector(sites);
    const issues: ParseIssue[] = [...outcome.issues];
    if (outcome.program !== null) {
      try {
        extractFromSyntax(collector, source, outcome.program);
        if (outcome.mode === "tolerant") extractFromPatterns(collector, source, { sinks: false, rawText: false });
      } catch (error) {
        // Whatever went wrong in the walk, the text is still there to read.
        issues.push({
          stage: "syntax-walk",
          message:
            error instanceof RangeError
              ? "The syntax tree nests too deeply to walk."
              : `The syntax walk stopped: ${error instanceof Error ? error.message : String(error)}`,
          line: null,
          column: null,
        });
        collector = new Collector(sites);
        outcome = { mode: "pattern-only", program: null, issues, mapComments: outcome.mapComments, tokens: null };
        beautified = null;
      }
    }
    if (outcome.program === null) extractFromPatterns(collector, source, { sinks: true, rawText: true });

    // Source map references: from real comments when the file parsed, by pattern otherwise.
    collector.by = outcome.mode === "pattern-only" ? "pattern" : "syntax";
    let references: SourceMapReference[] = [];
    if (outcome.mode === "pattern-only") {
      references = findSourceMapReferences(source);
    } else {
      for (const comment of outcome.mapComments) {
        const reference = referenceFromComment(comment.text, comment.start);
        if (reference !== null) references.push(reference);
      }
    }
    let externalText: string | null = input.sourceMap ?? null;
    if (externalText === null) {
      const names = new Set(
        references.filter((reference) => !reference.inline).map((reference) => baseName(reference.reference)),
      );
      names.add(`${baseName(input.name)}.map`);
      const attached = maps.find((map) => !usedMaps.has(map) && names.has(baseName(map.name)));
      if (attached !== undefined) {
        usedMaps.add(attached);
        externalText = attached.source;
      }
    }
    let externalUsed = false;
    const lastExternal = references.findLast((reference) => !reference.inline);
    for (const reference of references) {
      let summary: { map: SourceMapSummary | null; error: string | null } = { map: null, error: null };
      if (reference.inline) {
        const text = decodeInlineSourceMap(reference.reference);
        summary =
          text === null ? { map: null, error: "The inline source map could not be decoded." } : mapSummary(text);
      } else if (reference === lastExternal && externalText !== null) {
        summary = mapSummary(externalText);
        externalUsed = true;
      }
      collector.sourceMap(reference.start, {
        reference: displayReference(reference.reference),
        via: "comment",
        inline: reference.inline,
        resolvedUrl: resolveReference(reference.reference, input.url),
        map: summary.map,
        mapError: summary.error,
      });
    }
    if (input.sourceMapHeader !== undefined && input.sourceMapHeader.length > 0) {
      const summary = !externalUsed && externalText !== null ? mapSummary(externalText) : { map: null, error: null };
      externalUsed = externalUsed || externalText !== null;
      collector.sourceMap(0, {
        reference: displayReference(input.sourceMapHeader),
        via: "header",
        inline: input.sourceMapHeader.startsWith("data:"),
        resolvedUrl: resolveReference(input.sourceMapHeader, input.url),
        map: summary.map,
        mapError: summary.error,
      });
    }
    if (!externalUsed && externalText !== null) {
      // A map was supplied for a file that does not point to one. Report it all the same.
      const summary = mapSummary(externalText);
      collector.sourceMap(0, {
        reference: `${baseName(input.name)}.map`,
        via: "supplied",
        inline: false,
        resolvedUrl: null,
        map: summary.map,
        mapError: summary.error,
      });
    }

    const report: FileReport = {
      name: input.name,
      sha256: entry.sha256,
      bytes: entry.bytes,
      lines: lines.lineCount,
      minified,
      beautified: beautified !== null,
      duplicates: uniqueSorted(entry.duplicates),
      parse: { mode: outcome.mode, issues },
    };
    analysed.push({ report, listed: true, source, lines, collector, beautified });
    if (options.includeBeautified === true && beautified !== null) {
      beautifiedFiles.push({ name: input.name, source: beautified.code });
    }
  });
  progress("extract", prepared.length, prepared.length);

  // Source maps given as inputs that no script claimed still get a line in the report.
  for (const map of maps) {
    if (usedMaps.has(map)) continue;
    const collector = new Collector(sites);
    const summary = mapSummary(map.source);
    collector.sourceMap(0, {
      reference: baseName(map.name),
      via: "supplied",
      inline: false,
      resolvedUrl: null,
      map: summary.map,
      mapError: summary.error,
    });
    analysed.push({
      // Not a script: it only lends its name to the finding above and is not listed among the analysed files.
      report: {
        name: map.name,
        sha256: "",
        bytes: 0,
        lines: 0,
        minified: false,
        beautified: false,
        duplicates: [],
        parse: { mode: "pattern-only", issues: [] },
      },
      listed: false,
      source: "",
      lines: new LineIndex(""),
      collector,
      beautified: null,
    });
  }
  analysed.sort((a, b) => compareText(a.report.name, b.report.name));

  progress("report", prepared.length, prepared.length);
  const report = assemble(analysed, {
    sites: uniqueSorted(sites),
    revealSecrets: options.revealSecrets === true,
    generatedAt: options.generatedAt,
    maxLocations: options.maxLocations ?? DEFAULT_MAX_LOCATIONS,
    inputs: inputs.length,
  });
  return { report, beautified: beautifiedFiles };
}
