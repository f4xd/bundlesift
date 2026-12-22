import type { Beautified } from "./beautify.ts";
import type { Collector, Data, Raw, RawFindings, SecretData } from "./extract/collector.ts";
import { KEY_SEPARATOR } from "./extract/collector.ts";
import { redact } from "./extract/secrets.ts";
import { SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION } from "./meta.ts";
import type {
  CloudFinding,
  ConfigFinding,
  Confidence,
  DetectedBy,
  EndpointFinding,
  FileReport,
  FindingBase,
  Findings,
  FlagFinding,
  GraphqlFinding,
  HostFinding,
  Location,
  ParameterFinding,
  Report,
  SecretFinding,
  SinkFinding,
  SourceMapFinding,
  Summary,
  UrlFinding,
  WebSocketFinding,
} from "./types.ts";
import { roundTo2, shannonEntropy } from "./util/entropy.ts";
import { sha256HexOfText } from "./util/sha256.ts";
import { compareText, excerpt, type LineIndex, uniqueSorted, type MaskSpan } from "./util/text.ts";

/** Everything the report needs to know about one analysed file. */
export interface AnalysedFile {
  report: FileReport;
  /** False for inputs that are not scripts (a source map given on its own). They are left out of the file list. */
  listed: boolean;
  source: string;
  lines: LineIndex;
  collector: Collector;
  beautified: Beautified | null;
}

export interface AssembleOptions {
  sites: string[];
  revealSecrets: boolean;
  generatedAt: string | undefined;
  maxLocations: number;
  inputs: number;
}

interface Occurrence {
  file: number;
  start: number;
  by: DetectedBy;
}

interface Group<T> {
  key: string;
  data: T;
  occurrences: Occurrence[];
}

const CONFIDENCE_RANK: Record<Confidence, number> = { high: 0, medium: 1, low: 2 };

function stronger(a: Confidence, b: Confidence): Confidence {
  return CONFIDENCE_RANK[a] <= CONFIDENCE_RANK[b] ? a : b;
}

/**
 * Groups raw findings by key across files. Files are visited in report order
 * and findings in source order, so the first occurrence is always the same one.
 */
function groupBy<T>(
  files: readonly AnalysedFile[],
  pick: (raw: RawFindings) => Raw<T>[],
  merge: (into: T, from: T) => void,
  perFile: boolean = false,
): Group<T>[] {
  const groups = new Map<string, Group<T>>();
  files.forEach((file, fileIndex) => {
    const raws = [...pick(file.collector.raw)].sort(
      (a, b) => a.start - b.start || (a.by === b.by ? 0 : a.by === "syntax" ? -1 : 1),
    );
    const seenHere = new Set<string>();
    for (const raw of raws) {
      const key = perFile ? `${fileIndex}${KEY_SEPARATOR}${raw.key}` : raw.key;
      // The tolerant parser and the pattern pass can both see the same string.
      const position = `${key}${KEY_SEPARATOR}${raw.start}`;
      if (seenHere.has(position)) continue;
      seenHere.add(position);
      const existing = groups.get(key);
      if (existing === undefined) {
        groups.set(key, {
          key,
          data: structuredCopy(raw.data),
          occurrences: [{ file: fileIndex, start: raw.start, by: raw.by }],
        });
      } else {
        merge(existing.data, raw.data);
        existing.occurrences.push({ file: fileIndex, start: raw.start, by: raw.by });
      }
    }
  });
  return [...groups.values()];
}

function structuredCopy<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function keepFirst(): void {
  // Same key means same data for most categories.
}

class Assembler {
  private readonly files: readonly AnalysedFile[];
  private readonly options: AssembleOptions;
  private readonly masks: MaskSpan[][];

  constructor(files: readonly AnalysedFile[], options: AssembleOptions) {
    this.files = files;
    this.options = options;
    this.masks = files.map((file) => (options.revealSecrets ? [] : buildMasks(file)));
  }

  locate(occurrence: Occurrence): Location {
    const file = this.files[occurrence.file] as AnalysedFile;
    const position = file.lines.locate(occurrence.start);
    const location: Location = { file: file.report.name, line: position.line, column: position.column };
    if (file.beautified !== null) location.beautifiedLine = file.beautified.lineOf(occurrence.start);
    return location;
  }

  base(occurrences: readonly Occurrence[]): FindingBase {
    const first = occurrences[0] as Occurrence;
    const file = this.files[first.file] as AnalysedFile;
    return {
      location: this.locate(first),
      context: excerpt(file.source, file.lines, first.start, this.masks[first.file] ?? []),
      occurrences: occurrences.length,
      alsoAt: occurrences.slice(1, 1 + this.options.maxLocations).map((occurrence) => this.locate(occurrence)),
      detectedBy: occurrences.some((occurrence) => occurrence.by === "syntax") ? "syntax" : "pattern",
    };
  }

  finish<T extends FindingBase>(groups: readonly Group<Data<T>>[]): T[] {
    return groups.map((group) => ({ ...this.base(group.occurrences), ...group.data }) as T);
  }
}

function buildMasks(file: AnalysedFile): MaskSpan[] {
  const spans = [...file.collector.secretSpans].sort((a, b) => a.start - b.start || b.end - a.end);
  const out: MaskSpan[] = [];
  let lastEnd = -1;
  for (const span of spans) {
    if (span.start < lastEnd) continue;
    out.push({ start: span.start, end: span.end, replacement: redact(span.value) });
    lastEnd = span.end;
  }
  return out;
}

/** A path with every placeholder reduced to {}. Two builds that only rename a variable give the same result. */
export function normalisePlaceholders(text: string): string {
  return text.replace(/\{[^{}]*\}/g, "{}");
}

function endpointIdentity(data: Data<EndpointFinding>): string {
  return [data.method ?? "", normalisePlaceholders(data.host ?? ""), normalisePlaceholders(data.path)].join(
    KEY_SEPARATOR,
  );
}

function mergeEndpoint(into: Data<EndpointFinding>, from: Data<EndpointFinding>): void {
  into.confidence = stronger(into.confidence, from.confidence);
  if (into.client === null) into.client = from.client;
  for (const parameter of from.parameters) {
    if (!into.parameters.some((known) => known.name === parameter.name && known.in === parameter.in)) {
      into.parameters.push(parameter);
    }
  }
}

function mergeGraphql(into: Data<GraphqlFinding>, from: Data<GraphqlFinding>): void {
  const rank = { document: 0, compiled: 1, "operation-name": 2 } as const;
  if (rank[from.source] < rank[into.source]) {
    const hash = into.persistedQueryHash ?? from.persistedQueryHash;
    const variables = from.variables.length > 0 ? from.variables : into.variables;
    Object.assign(into, structuredCopy(from));
    into.persistedQueryHash = hash;
    into.variables = variables;
    return;
  }
  if (into.operationType === "unknown") into.operationType = from.operationType;
  if (into.variables.length === 0) into.variables = [...from.variables];
  if (into.fields.length === 0) into.fields = [...from.fields];
  if (into.persistedQueryHash === null) into.persistedQueryHash = from.persistedQueryHash;
}

function sortBy<T>(items: T[], ...keys: Array<(item: T) => string | number>): T[] {
  return items.sort((a, b) => {
    for (const key of keys) {
      const left = key(a);
      const right = key(b);
      if (typeof left === "number" && typeof right === "number") {
        if (left !== right) return left - right;
      } else {
        const order = compareText(String(left), String(right));
        if (order !== 0) return order;
      }
    }
    return 0;
  });
}

function byLocation<T extends FindingBase>(item: T): string {
  return item.location.file;
}

/** Replaces secret values wherever else they show up in the findings. */
function sweep(findings: Findings, secrets: ReadonlyArray<{ value: string; shown: string }>): void {
  const targets = secrets.filter((secret) => secret.value.length >= 8).sort((a, b) => b.value.length - a.value.length);
  if (targets.length === 0) return;
  const clean = (text: string): string => {
    let out = text;
    for (const secret of targets) if (out.includes(secret.value)) out = out.split(secret.value).join(secret.shown);
    return out;
  };
  const categories: Array<FindingBase[]> = [
    findings.endpoints,
    findings.graphql,
    findings.urls,
    findings.hosts,
    findings.websockets,
    findings.parameters,
    findings.cloud,
    findings.flags,
    findings.config,
    findings.sourceMaps,
    findings.sinks,
  ];
  for (const category of categories) for (const finding of category) finding.context = clean(finding.context);
  for (const finding of findings.endpoints) {
    finding.path = clean(finding.path);
    if (finding.host !== null) finding.host = clean(finding.host);
  }
  for (const finding of findings.urls) finding.url = clean(finding.url);
  for (const finding of findings.websockets) finding.url = clean(finding.url);
  for (const finding of findings.graphql) if (finding.document !== null) finding.document = clean(finding.document);
  for (const finding of findings.flags) if (typeof finding.value === "string") finding.value = clean(finding.value);
  for (const finding of findings.config) {
    for (const entry of finding.entries) if (typeof entry.value === "string") entry.value = clean(entry.value);
  }
}

/** Builds the report from what the extractors collected. Output order depends only on content. */
export function assemble(files: readonly AnalysedFile[], options: AssembleOptions): Report {
  const assembler = new Assembler(files, options);

  // Endpoints: one entry per method, host and path. A plain path literal that a call site also uses is dropped.
  let endpointGroups = groupBy(files, (raw) => raw.endpoints, mergeEndpoint);
  const callSites = new Set<string>();
  const bySyntax = new Set<string>();
  for (const group of endpointGroups) {
    if (group.data.kind === "request" || group.data.kind === "base-url") {
      callSites.add(
        [normalisePlaceholders(group.data.host ?? ""), normalisePlaceholders(group.data.path)].join(KEY_SEPARATOR),
      );
    }
    if (group.occurrences.some((occurrence) => occurrence.by === "syntax")) {
      bySyntax.add([group.data.kind, endpointIdentity(group.data)].join(KEY_SEPARATOR));
    }
  }
  const routes = new Set(endpointGroups.filter((group) => group.data.kind === "route").map((group) => group.data.path));
  endpointGroups = endpointGroups.filter((group) => {
    const data = group.data;
    if (data.kind === "path") {
      if (routes.has(data.path)) return false;
      if (callSites.has(["", normalisePlaceholders(data.path)].join(KEY_SEPARATOR))) return false;
    }
    const patternOnly = group.occurrences.every((occurrence) => occurrence.by === "pattern");
    // The pattern pass names placeholders differently; keep the syntax version of the same endpoint.
    if (patternOnly && bySyntax.has([data.kind, endpointIdentity(data)].join(KEY_SEPARATOR))) return false;
    return true;
  });
  const endpoints = sortBy(
    assembler.finish<EndpointFinding>(endpointGroups),
    (item) => item.path,
    (item) => item.method ?? "",
    (item) => item.host ?? "",
    (item) => item.kind,
  );
  for (const endpoint of endpoints)
    sortBy(
      endpoint.parameters,
      (parameter) => parameter.in,
      (parameter) => parameter.name,
    );

  const graphql = sortBy(
    assembler.finish<GraphqlFinding>(groupBy(files, (raw) => raw.graphql, mergeGraphql)),
    (item) => item.name ?? "",
    (item) => item.operationType,
    (item) => item.document ?? "",
  );

  const urls = sortBy(assembler.finish<UrlFinding>(groupBy(files, (raw) => raw.urls, keepFirst)), (item) => item.url);

  const hosts = sortBy(
    assembler.finish<HostFinding>(
      groupBy(
        files,
        (raw) => raw.hosts,
        (into, from) => {
          into.schemes = uniqueSorted([...into.schemes, ...from.schemes]);
        },
      ),
    ),
    (item) => item.host,
  );

  const websockets = sortBy(
    assembler.finish<WebSocketFinding>(
      groupBy(
        files,
        (raw) => raw.websockets,
        (into, from) => {
          if (from.source === "constructor") into.source = "constructor";
        },
      ),
    ),
    (item) => item.url,
  );

  const parameters = sortBy(
    assembler.finish<ParameterFinding>(
      groupBy(
        files,
        (raw) => raw.parameters,
        (into, from) => {
          into.sources = uniqueSorted([...into.sources, ...from.sources]) as ParameterFinding["sources"];
        },
      ),
    ),
    (item) => item.name,
    (item) => item.in,
  );

  const cloud = sortBy(
    assembler.finish<CloudFinding>(groupBy(files, (raw) => raw.cloud, keepFirst)),
    (item) => item.provider,
    (item) => item.kind,
    (item) => item.value,
  );

  const flags = sortBy(
    assembler.finish<FlagFinding>(
      groupBy(
        files,
        (raw) => raw.flags,
        (into, from) => {
          if (into.value === null) into.value = from.value;
        },
      ),
    ),
    (item) => item.name,
  );

  const config = sortBy(
    assembler.finish<ConfigFinding>(groupBy(files, (raw) => raw.config, keepFirst)),
    (item) => item.kind,
    (item) => item.name,
    byLocation,
    (item) => item.location.line,
    (item) => item.location.column,
  );

  const sourceMaps = sortBy(
    assembler.finish<SourceMapFinding>(groupBy(files, (raw) => raw.sourceMaps, keepFirst, true)),
    byLocation,
    (item) => item.location.line,
    (item) => item.location.column,
    (item) => item.via,
  );

  const sinks = sortBy(
    assembler.finish<SinkFinding>(groupBy(files, (raw) => raw.sinks, keepFirst, true)),
    byLocation,
    (item) => item.location.line,
    (item) => item.location.column,
    (item) => item.sink,
  );

  const secretGroups = groupBy<SecretData>(
    files,
    (raw) => raw.secrets,
    (into, from) => {
      into.confidence = stronger(into.confidence, from.confidence);
      if (into.key === null) into.key = from.key;
    },
  );
  const shownSecrets: Array<{ value: string; shown: string }> = [];
  const secrets = sortBy(
    secretGroups.map((group): SecretFinding => {
      const data = group.data;
      const shown = options.revealSecrets ? data.value : (data.display ?? redact(data.value));
      shownSecrets.push({ value: data.value, shown });
      return {
        ...assembler.base(group.occurrences),
        rule: data.rule,
        title: data.title,
        confidence: data.confidence,
        value: shown,
        redacted: !options.revealSecrets,
        length: data.value.length,
        fingerprint: sha256HexOfText(data.value).slice(0, 12),
        entropy: roundTo2(shannonEntropy(data.value)),
        key: data.key,
        note: data.note,
      };
    }),
    (item) => CONFIDENCE_RANK[item.confidence],
    (item) => item.rule,
    (item) => item.fingerprint,
  );

  const findings: Findings = {
    endpoints,
    graphql,
    urls,
    hosts,
    websockets,
    parameters,
    cloud,
    flags,
    config,
    sourceMaps,
    secrets,
    sinks,
  };
  if (!options.revealSecrets) sweep(findings, shownSecrets);

  const listed = files.filter((file) => file.listed).map((file) => file.report);
  const summary: Summary = {
    inputs: options.inputs,
    files: listed.length,
    bytes: listed.reduce((total, file) => total + file.bytes, 0),
    parse: {
      module: listed.filter((file) => file.parse.mode === "module").length,
      script: listed.filter((file) => file.parse.mode === "script").length,
      tolerant: listed.filter((file) => file.parse.mode === "tolerant").length,
      patternOnly: listed.filter((file) => file.parse.mode === "pattern-only").length,
    },
    findings: {
      endpoints: endpoints.length,
      graphql: graphql.length,
      urls: urls.length,
      hosts: hosts.length,
      websockets: websockets.length,
      parameters: parameters.length,
      cloud: cloud.length,
      flags: flags.length,
      config: config.length,
      sourceMaps: sourceMaps.length,
      secrets: secrets.length,
      sinks: sinks.length,
    },
    hosts: {
      sameSite: hosts.filter((host) => host.group === "same-site").length,
      thirdParty: hosts.filter((host) => host.group === "third-party").length,
      internal: hosts.filter((host) => host.group === "internal").length,
      unclassified: hosts.filter((host) => host.group === "unclassified").length,
    },
    secrets: {
      high: secrets.filter((secret) => secret.confidence === "high").length,
      medium: secrets.filter((secret) => secret.confidence === "medium").length,
      low: secrets.filter((secret) => secret.confidence === "low").length,
    },
  };

  const report: Report = {
    schemaVersion: SCHEMA_VERSION,
    kind: "analysis",
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    options: { sites: options.sites, revealSecrets: options.revealSecrets },
    files: listed,
    summary,
    findings,
  };
  if (options.generatedAt !== undefined) {
    // Keep generatedAt next to the tool block, where a reader looks for it.
    return {
      schemaVersion: report.schemaVersion,
      kind: report.kind,
      tool: report.tool,
      generatedAt: options.generatedAt,
      options: report.options,
      files: report.files,
      summary: report.summary,
      findings: report.findings,
    };
  }
  return report;
}
