export { analyze, AnalysisError, DEFAULT_MAX_SYNTAX_BYTES, DEFAULT_MAX_TOTAL_BYTES } from "./analyze.ts";
export { diffReports, isReport, type DiffOptions } from "./diff.ts";
export { renderDiffMarkdown, renderMarkdown, type MarkdownOptions } from "./markdown.ts";
export { SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION } from "./meta.ts";
export {
  decodeInlineSourceMap,
  findSourceMapReferences,
  parseSourceMap,
  rebuildSourceTree,
  sanitizeSourcePath,
  SourceMapError,
  summarizeSourceMap,
  type ParsedSourceMap,
  type RebuildLimits,
  type RebuildResult,
  type RebuiltFile,
  type SourceMapReference,
} from "./sourcemap.ts";
export { classifyHost, normaliseSite, registrableDomain } from "./extract/hosts.ts";
export { redact } from "./extract/secrets.ts";
export { sha256Hex, sha256HexOfText } from "./util/sha256.ts";
export type * from "./types.ts";
