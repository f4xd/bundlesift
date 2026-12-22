import type {
  CloudFinding,
  ConfigFinding,
  DetectedBy,
  EndpointFinding,
  FindingBase,
  FlagFinding,
  GraphqlFinding,
  HostFinding,
  ParameterFinding,
  SecretFinding,
  SinkFinding,
  SourceMapFinding,
  UrlFinding,
  WebSocketFinding,
} from "../types.ts";

/** The fields of a finding that the extractors fill in. The rest is added when the report is put together. */
export type Data<T extends FindingBase> = Omit<T, keyof FindingBase>;

export interface Raw<T> {
  /** Findings with the same key are the same finding seen again. */
  key: string;
  start: number;
  by: DetectedBy;
  data: T;
}

/** A secret candidate before redaction. */
export interface SecretData {
  rule: string;
  title: string;
  confidence: SecretFinding["confidence"];
  /** The value in full. It is redacted when the report is put together. */
  value: string;
  /** What to show instead of the default redaction, for rules where part of the value is not secret. */
  display: string | null;
  key: string | null;
  note: string | null;
}

export interface RawFindings {
  endpoints: Raw<Data<EndpointFinding>>[];
  graphql: Raw<Data<GraphqlFinding>>[];
  urls: Raw<Data<UrlFinding>>[];
  hosts: Raw<Data<HostFinding>>[];
  websockets: Raw<Data<WebSocketFinding>>[];
  parameters: Raw<Data<ParameterFinding>>[];
  cloud: Raw<Data<CloudFinding>>[];
  flags: Raw<Data<FlagFinding>>[];
  config: Raw<Data<ConfigFinding>>[];
  sourceMaps: Raw<Data<SourceMapFinding>>[];
  secrets: Raw<SecretData>[];
  sinks: Raw<Data<SinkFinding>>[];
}

/** Joins key parts with a character that cannot appear in source text values by accident. */
export const KEY_SEPARATOR = "\x00";

export interface SecretSpan {
  start: number;
  end: number;
  value: string;
}

/** Collects what the extractors find in one file. */
export class Collector {
  /** How the current extractor works. The pattern fallback switches this. */
  by: DetectedBy = "syntax";
  readonly sites: ReadonlySet<string>;
  readonly raw: RawFindings = {
    endpoints: [],
    graphql: [],
    urls: [],
    hosts: [],
    websockets: [],
    parameters: [],
    cloud: [],
    flags: [],
    config: [],
    sourceMaps: [],
    secrets: [],
    sinks: [],
  };
  /** Source ranges that hold secret candidates, for masking excerpts. Offsets are in the input as given. */
  readonly secretSpans: SecretSpan[] = [];

  constructor(sites: ReadonlySet<string>) {
    this.sites = sites;
  }

  endpoint(start: number, data: Data<EndpointFinding>): void {
    const key = [data.kind, data.method ?? "", data.host ?? "", data.path].join(KEY_SEPARATOR);
    this.raw.endpoints.push({ key, start, by: this.by, data });
  }

  graphql(start: number, data: Data<GraphqlFinding>): void {
    const key =
      data.name !== null
        ? ["n", data.name].join(KEY_SEPARATOR)
        : ["a", data.operationType, data.document ?? ""].join(KEY_SEPARATOR);
    this.raw.graphql.push({ key, start, by: this.by, data });
  }

  url(start: number, data: Data<UrlFinding>): void {
    this.raw.urls.push({ key: data.url, start, by: this.by, data });
  }

  host(start: number, data: Data<HostFinding>): void {
    this.raw.hosts.push({ key: data.host, start, by: this.by, data });
  }

  websocket(start: number, data: Data<WebSocketFinding>): void {
    this.raw.websockets.push({ key: data.url, start, by: this.by, data });
  }

  parameter(start: number, data: Data<ParameterFinding>): void {
    this.raw.parameters.push({ key: [data.in, data.name].join(KEY_SEPARATOR), start, by: this.by, data });
  }

  cloud(start: number, data: Data<CloudFinding>): void {
    const key = [data.provider, data.kind, data.value].join(KEY_SEPARATOR);
    this.raw.cloud.push({ key, start, by: this.by, data });
  }

  flag(start: number, data: Data<FlagFinding>): void {
    this.raw.flags.push({ key: data.name, start, by: this.by, data });
  }

  config(start: number, data: Data<ConfigFinding>): void {
    const body = data.kind === "env-reference" ? "" : JSON.stringify(data.entries);
    const key = [data.kind, data.name, body].join(KEY_SEPARATOR);
    this.raw.config.push({ key, start, by: this.by, data });
  }

  sourceMap(start: number, data: Data<SourceMapFinding>): void {
    const key = [data.via, data.reference].join(KEY_SEPARATOR);
    this.raw.sourceMaps.push({ key, start, by: this.by, data });
  }

  /**
   * Records a secret candidate. spanStart and spanEnd bound the source text
   * that holds the value, so that excerpts can mask it.
   */
  secret(start: number, spanStart: number, spanEnd: number, data: SecretData): void {
    const key = [data.rule, data.value].join(KEY_SEPARATOR);
    this.raw.secrets.push({ key, start, by: this.by, data });
    this.secretSpans.push({ start: spanStart, end: spanEnd, value: data.value });
  }

  sink(start: number, data: Data<SinkFinding>): void {
    const key = [String(start), data.sink].join(KEY_SEPARATOR);
    this.raw.sinks.push({ key, start, by: this.by, data });
  }
}
