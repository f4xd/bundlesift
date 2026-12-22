import { KEY_SEPARATOR } from "./extract/collector.ts";
import { SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION } from "./meta.ts";
import { normalisePlaceholders } from "./report.ts";
import type { DiffCategory, DiffFindings, DiffReport, DiffSide, FindingBase, FlagChange, Report } from "./types.ts";
import { compareText } from "./util/text.ts";

/** What makes two findings the same finding across two versions of a bundle. */
const IDENTITY: { [K in DiffCategory]: (finding: DiffFindings[K][number]) => string } = {
  // Placeholder names follow minified variable names, which change between builds; compare without them.
  endpoints: (finding) =>
    [
      finding.kind,
      finding.method ?? "",
      normalisePlaceholders(finding.host ?? ""),
      normalisePlaceholders(finding.path),
    ].join(KEY_SEPARATOR),
  hosts: (finding) => finding.host,
  flags: (finding) => finding.name,
  // The fingerprint stands in for the value, so redacted reports can be compared.
  secrets: (finding) => [finding.rule, finding.fingerprint].join(KEY_SEPARATOR),
  graphql: (finding) =>
    finding.name !== null ? finding.name : [finding.operationType, finding.document ?? ""].join(KEY_SEPARATOR),
  websockets: (finding) => normalisePlaceholders(finding.url),
  parameters: (finding) => [finding.in, finding.name].join(KEY_SEPARATOR),
  cloud: (finding) => [finding.provider, finding.kind, finding.value].join(KEY_SEPARATOR),
};

const CATEGORIES = Object.keys(IDENTITY) as DiffCategory[];

function side(report: Report): DiffSide {
  return {
    tool: { name: report.tool.name, version: report.tool.version },
    files: report.files.map((file) => ({ name: file.name, sha256: file.sha256 })),
  };
}

function split<T extends FindingBase>(
  oldItems: readonly T[],
  newItems: readonly T[],
  identity: (item: T) => string,
): { added: T[]; removed: T[]; unchanged: number } {
  const oldKeys = new Map<string, T>();
  for (const item of oldItems) if (!oldKeys.has(identity(item))) oldKeys.set(identity(item), item);
  const newKeys = new Map<string, T>();
  for (const item of newItems) if (!newKeys.has(identity(item))) newKeys.set(identity(item), item);
  const added: T[] = [];
  const removed: T[] = [];
  let unchanged = 0;
  for (const [key, item] of newKeys) {
    if (oldKeys.has(key)) unchanged++;
    else added.push(item);
  }
  for (const [key, item] of oldKeys) if (!newKeys.has(key)) removed.push(item);
  return { added, removed, unchanged };
}

export interface DiffOptions {
  generatedAt?: string;
}

/**
 * Compares two reports and says what is new and what is gone. Findings are
 * matched on what they are, not on where they sit, so moving code around
 * between builds does not show up as a change.
 */
export function diffReports(oldReport: Report, newReport: Report, options: DiffOptions = {}): DiffReport {
  const added = {} as DiffFindings;
  const removed = {} as DiffFindings;
  const summary = {} as DiffReport["summary"];
  let identical = true;

  const compare = <K extends DiffCategory>(category: K): void => {
    const result = split<DiffFindings[K][number]>(
      oldReport.findings[category],
      newReport.findings[category],
      IDENTITY[category],
    );
    (added[category] as Array<DiffFindings[K][number]>) = result.added;
    (removed[category] as Array<DiffFindings[K][number]>) = result.removed;
    summary[category] = { added: result.added.length, removed: result.removed.length, unchanged: result.unchanged };
    if (result.added.length > 0 || result.removed.length > 0) identical = false;
  };
  for (const category of CATEGORIES) compare(category);

  const oldFlags = new Map(oldReport.findings.flags.map((flag) => [flag.name, flag.value]));
  const flagChanges: FlagChange[] = [];
  for (const flag of newReport.findings.flags) {
    if (!oldFlags.has(flag.name)) continue;
    const before = oldFlags.get(flag.name) ?? null;
    if (before !== flag.value) flagChanges.push({ name: flag.name, old: before, new: flag.value });
  }
  flagChanges.sort((a, b) => compareText(a.name, b.name));
  if (flagChanges.length > 0) identical = false;

  const report: DiffReport = {
    schemaVersion: SCHEMA_VERSION,
    kind: "diff",
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    old: side(oldReport),
    new: side(newReport),
    identical,
    summary,
    added,
    removed,
    changed: { flags: flagChanges },
  };
  if (options.generatedAt !== undefined) {
    return {
      schemaVersion: report.schemaVersion,
      kind: report.kind,
      tool: report.tool,
      generatedAt: options.generatedAt,
      old: report.old,
      new: report.new,
      identical: report.identical,
      summary: report.summary,
      added: report.added,
      removed: report.removed,
      changed: report.changed,
    };
  }
  return report;
}

/** True when the value has the outline of an analysis report this version can read. */
export function isReport(value: unknown): value is Report {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Partial<Report>;
  return (
    candidate.kind === "analysis" &&
    typeof candidate.schemaVersion === "string" &&
    candidate.schemaVersion.split(".")[0] === SCHEMA_VERSION.split(".")[0] &&
    typeof candidate.findings === "object" &&
    candidate.findings !== null &&
    CATEGORIES.every((category) => Array.isArray((candidate.findings as Partial<DiffFindings>)[category])) &&
    Array.isArray(candidate.files)
  );
}
