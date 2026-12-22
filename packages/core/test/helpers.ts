import {
  analyze,
  type AnalyzeOptions,
  type EndpointFinding,
  type FindingBase,
  type FindingCategory,
  type Report,
} from "@repo/core";

/** Analyses one synthetic source and returns the report. */
export function run(source: string, options: AnalyzeOptions = {}, name: string = "bundle.js"): Report {
  return analyze([{ name, source }], options).report;
}

/** Every finding of a report with its category, for checks that apply to all of them. */
export function allFindings(report: Report): Array<{ category: FindingCategory; finding: FindingBase }> {
  const out: Array<{ category: FindingCategory; finding: FindingBase }> = [];
  for (const category of Object.keys(report.findings) as FindingCategory[]) {
    for (const finding of report.findings[category]) out.push({ category, finding });
  }
  return out;
}

/** "request POST api.example.com/v1/x" style signature, for compact assertions. */
export function signature(endpoint: EndpointFinding): string {
  return `${endpoint.kind} ${endpoint.method ?? "-"} ${endpoint.host ?? ""}${endpoint.path}`;
}

export function endpointSignatures(source: string, options: AnalyzeOptions = {}): string[] {
  return run(source, options).findings.endpoints.map(signature);
}

export function findEndpoint(report: Report, path: string, method: string | null = null): EndpointFinding {
  const found = report.findings.endpoints.find(
    (endpoint) => endpoint.path === path && (method === null || endpoint.method === method),
  );
  if (found === undefined) {
    throw new Error(
      `No endpoint ${method ?? ""} ${path}. Found: ${report.findings.endpoints.map(signature).join("; ")}`,
    );
  }
  return found;
}

export function parameterNames(endpoint: EndpointFinding): string[] {
  return endpoint.parameters.map((parameter) => `${parameter.in}:${parameter.name}`).sort();
}

/**
 * Builds values that have the shape of real credentials without ever putting
 * one in this repository as a single string: the pieces only meet at run time.
 * Every value is filler and belongs to no service.
 */
export const fake = {
  awsAccessKeyId: (): string => ["AKIA", "Q7ZT", "MB4W", "XN2L", "H6CD"].join(""),
  awsDocumentedExample: (): string => ["AKIA", "IOSFODNN7", "EXAMPLE"].join(""),
  githubToken: (): string => ["gh", "p_", "a1B2c3D4e5F6g7H8i9J0", "k1L2m3N4o5P6q7R8"].join(""),
  gitlabToken: (): string => ["gl", "pat-", "x9Y8w7V6u5", "T4s3R2q1P0"].join(""),
  slackToken: (): string => ["xo", "xb-", "2401234567", "-", "2409876543", "-", "aBcDeFgHiJkLmNoPqRsTuVwX"].join(""),
  slackWebhook: (): string =>
    ["https://hooks.slack", ".com/services/", "T00000000", "/", "B00000000", "/", "abcdefghijklmnopqrstuvwx"].join(""),
  stripeLive: (): string => ["sk", "_live_", "4eC39HqLyjWDarjtT1zdp7dc"].join(""),
  stripeTest: (): string => ["sk", "_test_", "4eC39HqLyjWDarjtT1zdp7dc"].join(""),
  sendgrid: (): string =>
    ["SG", ".", "aBcDeFgHiJkLmNoPqRsTuV", ".", "wXyZ0123456789aBcDeFgHiJkLmNoPqRsTuVwXyZ012"].join(""),
  npmToken: (): string => ["np", "m_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"].join(""),
  googleApiKey: (): string => ["AI", "za", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"].join(""),
  stripePublishable: (): string => ["pk", "_live_", "51AbCdEfGhIjKlMnOpQrStUv"].join(""),
  privateKey: (): string =>
    [
      "-----BEGIN ",
      "PRIVATE KEY-----",
      "\\nTUlJRXZRSUJBREFOQmdrcWhraUc5dzBCQVFFRkFBU0NCS2N3Z2dTakFnRUFBb0lCQVFD\\n",
      "-----END ",
      "PRIVATE KEY-----",
    ].join(""),
  /** A random-looking value for a property with a secret-looking name. */
  clientSecret: (): string => ["Zx9Qv7Lm2Kp4", "Rt6Wy8Ab3Cd5", "Ef1Gh0Ij"].join(""),
  /** The same, short enough to be a low-confidence candidate. */
  shortKey: (): string => ["k3y-9f8e", "7d6c5b4a"].join(""),
  /** An address with a user name and a password in it. */
  credentialAddress: (scheme: string, user: string, password: string, rest: string): string =>
    [scheme, "://", user, ":", password, "@", rest].join(""),
  /** A JSON Web Token with the given payload and a filler signature. */
  jwt: (payload: Record<string, unknown>, header: Record<string, unknown> = { alg: "HS256", typ: "JWT" }): string => {
    const encode = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64url");
    return [encode(header), encode(payload), "c2lnbmF0dXJlLWZpbGxlci1ub3QtcmVhbA"].join(".");
  },
};
