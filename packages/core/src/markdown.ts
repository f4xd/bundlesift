import type { DiffCategory, DiffReport, FindingBase, FlagValue, Location, Report } from "./types.ts";
import { formatBytes } from "./util/text.ts";

export interface MarkdownOptions {
  /** Rows shown per section before the rest is summarised. */
  maxRows?: number;
}

const DEFAULT_ROWS = 100;

function cell(text: string): string {
  return text.replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/\s+/g, " ").trim();
}

function code(text: string): string {
  if (text.length === 0) return "";
  const flat = text.replace(/\s+/g, " ").replace(/\|/g, "\\|");
  if (!flat.includes("`")) return `\`${flat}\``;
  return `\`\` ${flat} \`\``;
}

function where(location: Location): string {
  const pretty = location.beautifiedLine !== undefined ? ` (beautified line ${location.beautifiedLine})` : "";
  return cell(`${location.file}:${location.line}:${location.column}${pretty}`);
}

function seen(finding: FindingBase): string {
  return finding.occurrences > 1 ? `${where(finding.location)}, ${finding.occurrences} times` : where(finding.location);
}

function flagValue(value: FlagValue): string {
  return value === null ? "" : code(String(value));
}

function table<T>(
  out: string[],
  title: string,
  items: readonly T[],
  headers: readonly string[],
  row: (item: T) => string[],
  maxRows: number,
): void {
  if (items.length === 0) return;
  out.push("", `## ${title} (${items.length})`, "");
  out.push(`| ${headers.join(" | ")} |`);
  out.push(`| ${headers.map(() => "---").join(" | ")} |`);
  for (const item of items.slice(0, maxRows)) out.push(`| ${row(item).join(" | ")} |`);
  if (items.length > maxRows) out.push("", `${items.length - maxRows} more in the JSON report.`);
}

/** A Markdown summary of a report. The JSON report stays the complete record. */
export function renderMarkdown(report: Report, options: MarkdownOptions = {}): string {
  const maxRows = options.maxRows ?? DEFAULT_ROWS;
  const { findings, summary } = report;
  const out: string[] = [];
  out.push(`# ${report.tool.name} report`, "");
  if (report.generatedAt !== undefined) out.push(`Generated ${report.generatedAt}.`, "");
  const parse = summary.parse;
  const parsed = [
    parse.module > 0 ? `${parse.module} as a module` : "",
    parse.script > 0 ? `${parse.script} as a script` : "",
    parse.tolerant > 0 ? `${parse.tolerant} with error recovery` : "",
    parse.patternOnly > 0 ? `${parse.patternOnly} by text patterns only` : "",
  ].filter((part) => part.length > 0);
  out.push(
    `${summary.files} ${summary.files === 1 ? "file" : "files"} analysed (${formatBytes(summary.bytes)})${
      parsed.length > 0 ? `, parsed ${parsed.join(", ")}` : ""
    }. Tool version ${report.tool.version}, report format ${report.schemaVersion}.`,
  );
  if (report.options.sites.length > 0)
    out.push("", `Sites for grouping hosts: ${report.options.sites.map(code).join(", ")}.`);
  out.push(
    "",
    "Secret candidates and review hints are pointers for a manual look, not confirmed issues. " +
      (report.options.revealSecrets ? "Secret values are shown in full." : "Secret values are redacted."),
  );

  table(
    out,
    "Files",
    report.files,
    ["File", "Size", "Lines", "Parsed as", "SHA-256"],
    (file) => [
      cell(file.name) + (file.duplicates.length > 0 ? ` (same content: ${cell(file.duplicates.join(", "))})` : ""),
      formatBytes(file.bytes),
      String(file.lines),
      file.parse.mode + (file.beautified ? ", beautified" : ""),
      code(file.sha256.slice(0, 16)),
    ],
    maxRows,
  );
  const degraded = report.files.filter((file) => file.parse.issues.length > 0);
  if (degraded.length > 0) {
    out.push("", "Parse notes:", "");
    for (const file of degraded) {
      for (const issue of file.parse.issues) {
        const at = issue.line !== null ? ` at ${issue.line}:${issue.column ?? 1}` : "";
        out.push(`- ${cell(file.name)}: ${issue.stage} parse failed${at}: ${cell(issue.message)}`);
      }
    }
  }

  table(
    out,
    "Endpoints",
    findings.endpoints,
    ["Method", "Path", "Host", "Kind", "Client", "Parameters", "Where"],
    (item) => [
      item.method ?? "",
      code(item.path),
      item.host === null ? "" : code(item.host),
      item.kind,
      item.client ?? "",
      cell(item.parameters.map((parameter) => `${parameter.name} (${parameter.in})`).join(", ")),
      seen(item),
    ],
    maxRows,
  );

  table(
    out,
    "GraphQL operations",
    findings.graphql,
    ["Type", "Name", "Variables", "Top-level fields", "Source", "Where"],
    (item) => [
      item.operationType,
      item.name === null ? "(anonymous)" : code(item.name),
      cell(item.variables.join(", ")),
      cell(item.fields.join(", ")),
      item.source + (item.persistedQueryHash !== null ? ", persisted" : ""),
      seen(item),
    ],
    maxRows,
  );

  table(
    out,
    "Hosts",
    findings.hosts,
    ["Host", "Group", "Why internal", "Schemes", "Where"],
    (item) => [code(item.host), item.group, item.internalReason ?? "", item.schemes.join(", "), seen(item)],
    maxRows,
  );

  table(
    out,
    "Addresses",
    findings.urls,
    ["Address", "Group", "Where"],
    (item) => [code(item.url), item.group, seen(item)],
    maxRows,
  );

  table(
    out,
    "Socket addresses",
    findings.websockets,
    ["Address", "Group", "Source", "Where"],
    (item) => [code(item.url), item.group ?? "", item.source, seen(item)],
    maxRows,
  );

  table(
    out,
    "Parameter names",
    findings.parameters,
    ["Name", "In", "Seen in", "Where"],
    (item) => [code(item.name), item.in, item.sources.join(", "), seen(item)],
    maxRows,
  );

  table(
    out,
    "Cloud resources",
    findings.cloud,
    ["Provider", "Kind", "Value", "Note", "Where"],
    (item) => [
      item.provider,
      item.kind,
      code(item.value.length > 80 ? `${item.value.slice(0, 77)}…` : item.value),
      cell(item.note ?? ""),
      seen(item),
    ],
    maxRows,
  );

  table(
    out,
    "Feature flags",
    findings.flags,
    ["Name", "Value", "Source", "Via", "Where"],
    (item) => [
      code(item.name),
      flagValue(item.value),
      item.source,
      item.via === null ? "" : code(item.via),
      seen(item),
    ],
    maxRows,
  );

  if (findings.config.length > 0) {
    out.push("", `## Configuration (${findings.config.length})`);
    for (const item of findings.config.slice(0, maxRows)) {
      out.push("", `### ${cell(item.name)} (${item.kind})`, "", `At ${where(item.location)}.`);
      if (item.entries.length > 0) {
        out.push("", "| Key | Value |", "| --- | --- |");
        for (const entry of item.entries) {
          out.push(`| ${code(entry.key)} | ${entry.dynamic ? "(set at run time)" : code(String(entry.value))} |`);
        }
        if (item.entriesTruncated) out.push("", "More entries in the source.");
      }
    }
    if (findings.config.length > maxRows) out.push("", `${findings.config.length - maxRows} more in the JSON report.`);
  }

  table(
    out,
    "Source maps",
    findings.sourceMaps,
    ["Reference", "Via", "Sources", "With content", "Where"],
    (item) => [
      code(item.reference),
      item.via + (item.inline ? ", inline" : ""),
      item.map === null ? (item.mapError !== null ? cell(item.mapError) : "map not loaded") : String(item.map.sources),
      item.map === null ? "" : String(item.map.sourcesWithContent),
      where(item.location),
    ],
    maxRows,
  );

  table(
    out,
    "Secret candidates",
    findings.secrets,
    ["Confidence", "Rule", "Value", "Assigned to", "Note", "Where"],
    (item) => [
      item.confidence,
      item.rule,
      `${code(item.value)} (${item.length} characters)`,
      item.key === null ? "" : code(item.key),
      cell(item.note ?? ""),
      seen(item),
    ],
    maxRows,
  );

  table(
    out,
    "Review hints",
    findings.sinks,
    ["Kind", "Sink", "Confidence", "What to check", "Where"],
    (item) => [item.kind, code(item.sink), item.confidence, cell(item.note), where(item.location)],
    maxRows,
  );

  const network = report.network;
  if (network !== undefined) {
    out.push("", "## Network", "", `Scope programmes: ${network.programmes.map(code).join(", ")}.`);
    const sub = <T>(
      title: string,
      items: readonly T[],
      headers: readonly string[],
      row: (item: T) => string[],
    ): void => {
      if (items.length === 0) return;
      out.push(
        "",
        `### ${title} (${items.length})`,
        "",
        `| ${headers.join(" | ")} |`,
        `| ${headers.map(() => "---").join(" | ")} |`,
      );
      for (const item of items.slice(0, maxRows)) out.push(`| ${row(item).join(" | ")} |`);
      if (items.length > maxRows) out.push("", `${items.length - maxRows} more in the JSON report.`);
    };
    sub("Downloaded", network.downloaded, ["Address", "Status", "Size", "Programme", "Role"], (item) => [
      code(item.url) + (item.finalUrl !== item.url ? ` → ${code(item.finalUrl)}` : ""),
      String(item.status),
      formatBytes(item.bytes),
      cell(item.programme),
      item.role,
    ]);
    sub("Seen, not touched (out of scope)", network.seenNotTouched, ["Address", "Host", "Seen as", "From"], (item) => [
      code(item.url),
      code(item.host),
      item.via,
      item.from === null ? "" : code(item.from),
    ]);
    sub("Failed", network.failed, ["Address", "Reason", "Status", "Detail"], (item) => [
      code(item.url),
      item.reason,
      item.status === null ? "" : String(item.status),
      cell(item.detail),
    ]);
  }

  return out.join("\n") + "\n";
}

const DIFF_TITLES: Record<DiffCategory, string> = {
  endpoints: "Endpoints",
  hosts: "Hosts",
  flags: "Feature flags",
  secrets: "Secret candidates",
  graphql: "GraphQL operations",
  websockets: "Socket addresses",
  parameters: "Parameter names",
  cloud: "Cloud resources",
};

function describe(category: DiffCategory, diff: DiffReport, sideName: "added" | "removed"): string[] {
  switch (category) {
    case "endpoints":
      return diff[sideName].endpoints.map(
        (item) => `${item.method ?? item.kind} ${code((item.host ?? "") + item.path)} at ${where(item.location)}`,
      );
    case "hosts":
      return diff[sideName].hosts.map((item) => `${code(item.host)} (${item.group}) at ${where(item.location)}`);
    case "flags":
      return diff[sideName].flags.map(
        (item) =>
          `${code(item.name)}${item.value === null ? "" : ` = ${flagValue(item.value)}`} at ${where(item.location)}`,
      );
    case "secrets":
      return diff[sideName].secrets.map(
        (item) => `${item.rule}, ${item.confidence} confidence, ${code(item.value)} at ${where(item.location)}`,
      );
    case "graphql":
      return diff[sideName].graphql.map(
        (item) =>
          `${item.operationType} ${item.name === null ? "(anonymous)" : code(item.name)} at ${where(item.location)}`,
      );
    case "websockets":
      return diff[sideName].websockets.map((item) => `${code(item.url)} at ${where(item.location)}`);
    case "parameters":
      return diff[sideName].parameters.map((item) => `${code(item.name)} (${item.in}) at ${where(item.location)}`);
    case "cloud":
      return diff[sideName].cloud.map(
        (item) =>
          `${item.provider} ${item.kind} ${code(item.value.length > 80 ? `${item.value.slice(0, 77)}…` : item.value)} at ${where(item.location)}`,
      );
  }
}

/** A Markdown summary of a comparison. */
export function renderDiffMarkdown(diff: DiffReport, options: MarkdownOptions = {}): string {
  const maxRows = options.maxRows ?? DEFAULT_ROWS;
  const out: string[] = [`# ${diff.tool.name} comparison`, ""];
  if (diff.generatedAt !== undefined) out.push(`Generated ${diff.generatedAt}.`, "");
  const names = (files: DiffReport["old"]["files"]): string =>
    files.length === 0 ? "(no files)" : files.map((file) => cell(file.name)).join(", ");
  out.push(`Old: ${names(diff.old.files)}`, "", `New: ${names(diff.new.files)}`, "");
  if (diff.identical) {
    out.push("No differences in the compared categories.");
    return out.join("\n") + "\n";
  }
  out.push("| Category | New | Gone | Unchanged |", "| --- | --- | --- | --- |");
  const categories = Object.keys(DIFF_TITLES) as DiffCategory[];
  for (const category of categories) {
    const counts = diff.summary[category];
    out.push(`| ${DIFF_TITLES[category]} | ${counts.added} | ${counts.removed} | ${counts.unchanged} |`);
  }
  for (const [sideName, title] of [
    ["added", "New"],
    ["removed", "Gone"],
  ] as const) {
    for (const category of categories) {
      const lines = describe(category, diff, sideName);
      if (lines.length === 0) continue;
      out.push("", `## ${title}: ${DIFF_TITLES[category].toLowerCase()} (${lines.length})`, "");
      for (const line of lines.slice(0, maxRows)) out.push(`- ${line}`);
      if (lines.length > maxRows) out.push(`- ${lines.length - maxRows} more in the JSON report.`);
    }
  }
  if (diff.changed.flags.length > 0) {
    out.push("", `## Changed: feature flags (${diff.changed.flags.length})`, "");
    for (const change of diff.changed.flags) {
      out.push(
        `- ${code(change.name)}: ${flagValue(change.old) || "(no value)"} → ${flagValue(change.new) || "(no value)"}`,
      );
    }
  }
  return out.join("\n") + "\n";
}
