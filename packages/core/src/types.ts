/**
 * The report format. This file has no imports on purpose: the browser build
 * copies these declarations into its single type file.
 */

/** Version of the report format. The part before the dot changes only for breaking changes. */
export type SchemaVersion = "1.0";

/** Where a finding sits in an input. */
export interface Location {
  /** Input name: a path, a URL or the name the caller gave. */
  file: string;
  /** 1-based line in the input as given. */
  line: number;
  /** 1-based column in UTF-16 code units, in the input as given. */
  column: number;
  /** 1-based line in the beautified copy. Present only for files the tool beautified. */
  beautifiedLine?: number;
}

/** How a finding was found: from the syntax tree, or from text patterns when a file did not parse. */
export type DetectedBy = "syntax" | "pattern";

export type Confidence = "high" | "medium" | "low";

/** Fields every finding carries. */
export interface FindingBase {
  /** First occurrence, in file name order and then source order. */
  location: Location;
  /** Short excerpt around the first occurrence. Secret candidates are masked in it unless revealed. */
  context: string;
  /** How many times the same finding was seen across all inputs. */
  occurrences: number;
  /** Further occurrences, capped. */
  alsoAt: Location[];
  detectedBy: DetectedBy;
}

export type EndpointKind = "request" | "route" | "path" | "base-url";

export type HttpClient =
  "fetch" | "fetch-style" | "xhr" | "axios-style" | "ky-style" | "request-object" | "beacon" | "event-source";

export type ParameterPlace = "query" | "body" | "form";

export interface EndpointParameter {
  name: string;
  in: ParameterPlace;
}

export interface EndpointFinding extends FindingBase {
  /** request: seen at an HTTP call site. route: a router-style pattern. path: any other path-like string. base-url: a client base address. */
  kind: EndpointKind;
  /** Upper-case HTTP method, or null when the code does not show one. */
  method: string | null;
  /** Path with {placeholders} for the parts that are not static. No query string. */
  path: string;
  /** Host when the address was absolute. May contain placeholders. */
  host: string | null;
  client: HttpClient | null;
  /** Parameter names seen at this call site. */
  parameters: EndpointParameter[];
  /** True when the path or host has placeholders. */
  dynamic: boolean;
  confidence: Confidence;
}

export type GraphqlOperationType = "query" | "mutation" | "subscription" | "fragment" | "unknown";

export interface GraphqlFinding extends FindingBase {
  operationType: GraphqlOperationType;
  name: string | null;
  variables: string[];
  /** Top-level fields of the operation. */
  fields: string[];
  /** The document with whitespace collapsed, or null when only a name was seen. */
  document: string | null;
  documentTruncated: boolean;
  /** document: a GraphQL string. compiled: a compiled document object. operation-name: an operationName property. */
  source: "document" | "compiled" | "operation-name";
  persistedQueryHash: string | null;
}

/** unclassified: a public-looking host when no site was given to compare with. */
export type HostGroup = "same-site" | "third-party" | "internal" | "unclassified";

export type InternalReason =
  | "localhost"
  | "loopback-address"
  | "private-address"
  | "link-local-address"
  | "shared-address"
  | "internal-suffix"
  | "single-label";

export interface UrlFinding extends FindingBase {
  /** The address as written, with {placeholders} for parts that are not static. */
  url: string;
  /** Scheme without the colon; empty for protocol-relative addresses. */
  scheme: string;
  host: string;
  group: HostGroup;
  dynamic: boolean;
}

export interface HostFinding extends FindingBase {
  host: string;
  group: HostGroup;
  /** Why the host looks internal, or null. */
  internalReason: InternalReason | null;
  /** Schemes seen with this host. Empty when it only appeared as a bare name. */
  schemes: string[];
}

export interface WebSocketFinding extends FindingBase {
  url: string;
  host: string | null;
  group: HostGroup | null;
  /** literal: a ws:// or wss:// string. constructor: the argument of a socket constructor. */
  source: "literal" | "constructor";
  dynamic: boolean;
}

export type ParameterSource = "url" | "search-params" | "json-body" | "form-data" | "request-options";

export interface ParameterFinding extends FindingBase {
  name: string;
  in: ParameterPlace;
  sources: ParameterSource[];
}

export interface CloudFinding extends FindingBase {
  /** For example aws, gcp, azure, firebase, supabase. */
  provider: string;
  /** For example s3-bucket, identity-pool, tenant, api-key. */
  kind: string;
  /** The identifier as found. */
  value: string;
  /** The resource name taken from the identifier, when there is one. */
  resource: string | null;
  note: string | null;
}

export type FlagValue = boolean | string | number | null;

export interface FlagFinding extends FindingBase {
  name: string;
  /** The literal value or default visible in the code, or null. */
  value: FlagValue;
  /** call: a flag lookup call. object: a flags object. env: an environment-style key. */
  source: "call" | "object" | "env";
  /** The function or container name. */
  via: string | null;
}

export type ConfigKind = "env-object" | "global-config" | "config-object" | "env-reference";

export interface ConfigEntry {
  key: string;
  /** Literal value. Null with dynamic set when the value is computed at run time. */
  value: string | number | boolean | null;
  dynamic: boolean;
}

export interface ConfigFinding extends FindingBase {
  kind: ConfigKind;
  name: string;
  entries: ConfigEntry[];
  entriesTruncated: boolean;
}

export interface SourceMapSummary {
  version: number | null;
  file: string | null;
  sourceRoot: string | null;
  sources: number;
  sourcesWithContent: number;
  names: number;
  /** Source names, capped. */
  sourceNames: string[];
  sourceNamesTruncated: boolean;
}

export interface SourceMapFinding extends FindingBase {
  /** The reference as written. Long data: addresses are shortened. */
  reference: string;
  /** comment: a sourceMappingURL comment. header: announced outside the file. supplied: a map given with no reference to it. */
  via: "comment" | "header" | "supplied";
  inline: boolean;
  /** The reference resolved against the address of the file, when the caller gave one. */
  resolvedUrl: string | null;
  /** Summary of the map when its text was available (inline or supplied by the caller). */
  map: SourceMapSummary | null;
  /** Why an available map could not be read. */
  mapError: string | null;
}

export interface SecretFinding extends FindingBase {
  rule: string;
  title: string;
  confidence: Confidence;
  /** First and last characters only, unless the caller asked to reveal values. */
  value: string;
  redacted: boolean;
  length: number;
  /** Start of the SHA-256 of the value. Lets two reports be compared without the value. */
  fingerprint: string;
  /** Shannon entropy in bits per character, two decimals. */
  entropy: number;
  /** The property or variable the value was assigned to, when the code shows one. */
  key: string | null;
  note: string | null;
}

export type SinkKind = "html-injection" | "code-execution" | "message-listener" | "navigation";

/** A place worth reading by hand. Not a vulnerability report. */
export interface SinkFinding extends FindingBase {
  kind: SinkKind;
  sink: string;
  confidence: Confidence;
  /** What to check. */
  note: string;
}

export interface Findings {
  endpoints: EndpointFinding[];
  graphql: GraphqlFinding[];
  urls: UrlFinding[];
  hosts: HostFinding[];
  websockets: WebSocketFinding[];
  parameters: ParameterFinding[];
  cloud: CloudFinding[];
  flags: FlagFinding[];
  config: ConfigFinding[];
  sourceMaps: SourceMapFinding[];
  secrets: SecretFinding[];
  sinks: SinkFinding[];
}

export type FindingCategory = keyof Findings;

/** module, script: parsed normally. tolerant: parsed with error recovery. pattern-only: not parsed, text patterns only. */
export type ParseMode = "module" | "script" | "tolerant" | "pattern-only";

export interface ParseIssue {
  stage: "module" | "script" | "tolerant" | "syntax-walk" | "size";
  message: string;
  line: number | null;
  column: number | null;
}

export interface FileReport {
  name: string;
  sha256: string;
  bytes: number;
  lines: number;
  minified: boolean;
  /** True when the tool made a beautified copy and findings carry beautifiedLine. */
  beautified: boolean;
  /** Other inputs with the same content. They were analysed once, under this name. */
  duplicates: string[];
  parse: {
    mode: ParseMode;
    /** Why the stricter modes were not used. Empty when the first attempt worked. */
    issues: ParseIssue[];
  };
}

export interface Summary {
  /** Inputs given, duplicates included. */
  inputs: number;
  /** Distinct files analysed. */
  files: number;
  bytes: number;
  parse: { module: number; script: number; tolerant: number; patternOnly: number };
  findings: Record<FindingCategory, number>;
  hosts: { sameSite: number; thirdParty: number; internal: number; unclassified: number };
  secrets: { high: number; medium: number; low: number };
}

/** How the tool came across an address. */
export type RequestVia = "input" | "redirect" | "source-map";

export interface DownloadedResource {
  url: string;
  finalUrl: string;
  status: number;
  bytes: number;
  /** The programme in the scope file that owns the host. */
  programme: string;
  /** The hops that were followed, in order. */
  redirects: string[];
  role: "script" | "source-map";
}

/** An address that was seen and deliberately not requested. */
export interface UntouchedUrl {
  url: string;
  host: string;
  via: RequestVia;
  /** The address that led here, for redirects and source maps. */
  from: string | null;
}

export type RequestFailureReason =
  | "invalid-url"
  | "http-error"
  | "network-error"
  | "timeout"
  | "too-large"
  | "not-javascript"
  | "too-many-redirects"
  | "blocked"
  | "rate-limited"
  | "host-backed-off";

export interface FailedRequest {
  url: string;
  reason: RequestFailureReason;
  status: number | null;
  detail: string;
  via: RequestVia;
}

/** Present only when the command line tool used the network. */
export interface NetworkReport {
  /** Programme names from the scope file, in file order. */
  programmes: string[];
  downloaded: DownloadedResource[];
  /** Out of scope: seen, not touched. */
  seenNotTouched: UntouchedUrl[];
  failed: FailedRequest[];
}

export interface ToolInfo {
  name: string;
  version: string;
}

export interface Report {
  schemaVersion: SchemaVersion;
  kind: "analysis";
  tool: ToolInfo;
  /** ISO 8601 time. Present only when the caller asked for it. */
  generatedAt?: string;
  options: {
    /** Sites used to tell same-site hosts from third-party ones. */
    sites: string[];
    revealSecrets: boolean;
  };
  files: FileReport[];
  summary: Summary;
  findings: Findings;
  network?: NetworkReport;
}

export interface DiffSide {
  tool: ToolInfo;
  files: Array<{ name: string; sha256: string }>;
}

export interface DiffFindings {
  endpoints: EndpointFinding[];
  hosts: HostFinding[];
  flags: FlagFinding[];
  secrets: SecretFinding[];
  graphql: GraphqlFinding[];
  websockets: WebSocketFinding[];
  parameters: ParameterFinding[];
  cloud: CloudFinding[];
}

export type DiffCategory = keyof DiffFindings;

export interface FlagChange {
  name: string;
  old: FlagValue;
  new: FlagValue;
}

export interface DiffReport {
  schemaVersion: SchemaVersion;
  kind: "diff";
  tool: ToolInfo;
  generatedAt?: string;
  old: DiffSide;
  new: DiffSide;
  /** True when nothing was added, removed or changed in the compared categories. */
  identical: boolean;
  summary: Record<DiffCategory, { added: number; removed: number; unchanged: number }>;
  /** In the new version and not in the old one. Entries come from the new report. */
  added: DiffFindings;
  /** In the old version and not in the new one. Entries come from the old report. */
  removed: DiffFindings;
  changed: {
    /** Flags present on both sides whose visible value differs. */
    flags: FlagChange[];
  };
}

/** One input to analyse. */
export interface InputFile {
  name: string;
  source: string;
  /** The address the file came from. Used to resolve source map references and to derive a site. */
  url?: string;
  /** Text of the external source map for this file, when the caller has it. */
  sourceMap?: string;
  /** A source map address announced outside the file, for example by a response header. */
  sourceMapHeader?: string;
}

export type ProgressStage = "hash" | "parse" | "beautify" | "extract" | "report";

export interface Progress {
  stage: ProgressStage;
  /** Files finished for this stage. */
  done: number;
  total: number;
}

export interface AnalyzeOptions {
  /** Site or sites the bundle belongs to, for example "example.com". Hosts under them are grouped as same-site. */
  site?: string | string[];
  /**
   * Also treat the site of each file's own address as same-site. On by default;
   * turn it off when the files come from a host that is not the site, such as a CDN.
   */
  siteFromUrl?: boolean;
  /** Show secret candidates in full. Off by default. */
  revealSecrets?: boolean;
  /** Put this time in the report as generatedAt. The engine never reads the clock itself. */
  generatedAt?: string;
  /** Refuse inputs larger than this many bytes in total. */
  maxTotalBytes?: number;
  /** Files larger than this many bytes are not parsed; text patterns only. */
  maxSyntaxBytes?: number;
  /** How many further locations to keep per finding. */
  maxLocations?: number;
  /** Return the beautified copies next to the report. */
  includeBeautified?: boolean;
  onProgress?: (progress: Progress) => void;
}

export interface BeautifiedFile {
  name: string;
  source: string;
}

export interface AnalysisResult {
  report: Report;
  /** Filled only when includeBeautified is set. */
  beautified: BeautifiedFile[];
}
