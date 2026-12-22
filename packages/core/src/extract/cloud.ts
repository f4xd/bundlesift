import { propertyValue, staticKeyName, type Node } from "../ast/walk.ts";
import type { CloudFinding } from "../types.ts";
import type { Collector, Data } from "./collector.ts";

interface CloudRule {
  provider: string;
  kind: string;
  pattern: RegExp;
  /** Capture group that holds the resource name. */
  resource?: number;
  note?: string;
}

const BUCKET = "[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]";
const REGION = "[a-z]{2}(?:-gov)?-[a-z]{1,20}-\\d";
const GUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

const PUBLIC_KEY_NOTE = "Public by design in browser code. What it is allowed to do cannot be seen from the bundle.";

/**
 * Identifiers of hosted resources. Each rule names the service a pattern
 * belongs to. Every repetition in these patterns has an upper bound (a DNS
 * label is at most 63 characters), so that no input can make a rule slow.
 */
const RULES: CloudRule[] = [
  {
    provider: "aws",
    kind: "s3-bucket",
    pattern: new RegExp(`\\b(${BUCKET})\\.s3(?:[.-](?:dualstack\\.)?${REGION})?\\.amazonaws\\.com(?:\\.cn)?`, "g"),
    resource: 1,
  },
  {
    provider: "aws",
    kind: "s3-bucket",
    // Path style: the host starts with s3. Without that check the tail of a bucket host would match too.
    pattern: new RegExp(`(?<![.\\w-])s3(?:[.-]${REGION})?\\.amazonaws\\.com(?:\\.cn)?/(${BUCKET})`, "g"),
    resource: 1,
  },
  { provider: "aws", kind: "s3-bucket", pattern: new RegExp(`\\bs3://(${BUCKET})`, "g"), resource: 1 },
  {
    provider: "aws",
    kind: "s3-website",
    pattern: new RegExp(`\\b(${BUCKET})\\.s3-website[.-]${REGION}\\.amazonaws\\.com`, "g"),
    resource: 1,
  },
  { provider: "aws", kind: "cloudfront-distribution", pattern: /\b([a-z0-9]{13,14})\.cloudfront\.net\b/g, resource: 1 },
  {
    provider: "aws",
    kind: "api-gateway",
    pattern: /\b([a-z0-9]{10})\.execute-api\.[a-z0-9-]{1,63}\.amazonaws\.com\b/g,
    resource: 1,
  },
  {
    provider: "aws",
    kind: "appsync-api",
    pattern: /\b([a-z0-9]{26})\.appsync-api\.[a-z0-9-]{1,63}\.amazonaws\.com\b/g,
    resource: 1,
  },
  { provider: "aws", kind: "appsync-api-key", pattern: /\bda2-[a-z0-9]{26}\b/g, note: PUBLIC_KEY_NOTE },
  {
    provider: "aws",
    kind: "lambda-url",
    pattern: /\b([a-z0-9]{32})\.lambda-url\.[a-z0-9-]{1,63}\.on\.aws\b/g,
    resource: 1,
  },
  {
    provider: "aws",
    kind: "cognito-identity-pool",
    pattern: new RegExp(`\\b${REGION}:${GUID}\\b`, "g"),
  },
  { provider: "aws", kind: "cognito-user-pool", pattern: new RegExp(`\\b${REGION}_[A-Za-z0-9]{9}\\b`, "g") },
  {
    provider: "aws",
    kind: "cognito-domain",
    pattern: /\b([a-z0-9-]{1,63})\.auth\.[a-z0-9-]{1,63}\.amazoncognito\.com\b/g,
    resource: 1,
  },
  {
    provider: "gcp",
    kind: "storage-bucket",
    pattern: /\bstorage\.(?:googleapis|cloud\.google)\.com\/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])/g,
    resource: 1,
  },
  {
    provider: "gcp",
    kind: "storage-bucket",
    pattern: /\b([a-z0-9][a-z0-9_-]{1,61}[a-z0-9])\.storage\.googleapis\.com\b/g,
    resource: 1,
  },
  { provider: "gcp", kind: "storage-bucket", pattern: /\bgs:\/\/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])/g, resource: 1 },
  { provider: "gcp", kind: "cloud-function", pattern: /\b([a-z0-9-]{1,63})\.cloudfunctions\.net\b/g, resource: 1 },
  {
    provider: "gcp",
    kind: "cloud-run-service",
    pattern: /\b([a-z0-9-]{1,63})\.(?:[a-z0-9-]{1,63}\.)?run\.app\b/g,
    resource: 1,
  },
  {
    provider: "gcp",
    kind: "oauth-client-id",
    pattern: /\b(\d{6,30}-[a-z0-9]{32})\.apps\.googleusercontent\.com\b/g,
    resource: 1,
  },
  { provider: "gcp", kind: "api-key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g, note: PUBLIC_KEY_NOTE },
  { provider: "firebase", kind: "realtime-database", pattern: /\b([a-z0-9-]{1,63})\.firebaseio\.com\b/g, resource: 1 },
  {
    provider: "firebase",
    kind: "realtime-database",
    pattern: /\b([a-z0-9-]{1,63})\.[a-z0-9-]{1,63}\.firebasedatabase\.app\b/g,
    resource: 1,
  },
  { provider: "firebase", kind: "auth-domain", pattern: /\b([a-z0-9-]{1,63})\.firebaseapp\.com\b/g, resource: 1 },
  { provider: "firebase", kind: "hosting-site", pattern: /\b([a-z0-9-]{1,63})\.web\.app\b/g, resource: 1 },
  {
    provider: "firebase",
    kind: "storage-bucket",
    pattern: /\b([a-z0-9-]{1,63})\.(?:appspot\.com|firebasestorage\.app)\b/g,
    resource: 1,
  },
  { provider: "firebase", kind: "app-id", pattern: /\b1:\d{6,30}:(?:web|android|ios):[0-9a-f]{10,64}\b/g },
  {
    provider: "azure",
    kind: "storage-account",
    pattern:
      /\b([a-z0-9]{3,24})\.(?:blob|file|queue|table|dfs|web)\.core\.windows\.net(?:\/[a-z0-9$][a-z0-9-]{1,62})?/g,
    resource: 1,
  },
  { provider: "azure", kind: "app-service", pattern: /\b([a-z0-9-]{1,63})\.azurewebsites\.net\b/g, resource: 1 },
  { provider: "azure", kind: "api-management", pattern: /\b([a-z0-9-]{1,63})\.azure-api\.net\b/g, resource: 1 },
  {
    provider: "azure",
    kind: "static-web-app",
    pattern: /\b([a-z0-9-]{1,63})\.(?:\d+\.)?azurestaticapps\.net\b/g,
    resource: 1,
  },
  {
    provider: "azure",
    kind: "tenant",
    pattern: new RegExp(`\\blogin\\.microsoftonline\\.com/(${GUID}|[a-z0-9-]{1,63}\\.onmicrosoft\\.com)`, "gi"),
    resource: 1,
  },
  { provider: "azure", kind: "b2c-tenant", pattern: /\b([a-z0-9-]{1,63})\.b2clogin\.com\b/g, resource: 1 },
  { provider: "supabase", kind: "project", pattern: /\b([a-z0-9]{20})\.supabase\.(?:co|in)\b/g, resource: 1 },
  { provider: "auth0", kind: "tenant", pattern: /\b([a-z0-9-]{1,63})\.(?:[a-z]{2}\.)?auth0\.com\b/g, resource: 1 },
  {
    provider: "okta",
    kind: "organisation",
    pattern: /\b([a-z0-9-]{1,63})\.(?:okta|oktapreview|okta-emea)\.com\b/g,
    resource: 1,
  },
  {
    provider: "digitalocean",
    kind: "space",
    pattern: /\b([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.[a-z]{3}\d\.(?:cdn\.)?digitaloceanspaces\.com\b/g,
    resource: 1,
  },
  {
    provider: "cloudflare",
    kind: "r2-bucket",
    pattern: /\b[0-9a-f]{32}\.r2\.cloudflarestorage\.com(?:\/([a-z0-9][a-z0-9-]{1,61}[a-z0-9]))?/g,
    resource: 1,
  },
  { provider: "cloudflare", kind: "r2-public-bucket", pattern: /\bpub-[0-9a-f]{32}\.r2\.dev\b/g },
  { provider: "cloudflare", kind: "pages-project", pattern: /\b([a-z0-9-]{1,63})\.pages\.dev\b/g, resource: 1 },
  {
    provider: "cloudflare",
    kind: "worker",
    pattern: /\b([a-z0-9-]{1,63})\.[a-z0-9-]{1,63}\.workers\.dev\b/g,
    resource: 1,
  },
  {
    provider: "sentry",
    kind: "dsn",
    pattern: /\bhttps?:\/\/[0-9a-f]{32}@[a-z0-9.-]{1,253}\/\d{1,20}\b/g,
    note: PUBLIC_KEY_NOTE,
  },
  {
    provider: "stripe",
    kind: "publishable-key",
    pattern: /\bpk_(?:live|test)_[0-9A-Za-z]{16,300}\b/g,
    note: PUBLIC_KEY_NOTE,
  },
  {
    provider: "mapbox",
    kind: "public-token",
    pattern: /\bpk\.eyJ[0-9A-Za-z_-]{20,2000}\.[0-9A-Za-z_-]{10,300}/g,
    note: PUBLIC_KEY_NOTE,
  },
  {
    provider: "algolia",
    kind: "application",
    pattern: /\b([A-Za-z0-9]{10})(?:-dsn|-\d)?\.algolia(?:net)?\.(?:net|com)\b/g,
    resource: 1,
  },
  { provider: "heroku", kind: "app", pattern: /\b([a-z0-9-]{1,63})\.herokuapp\.com\b/g, resource: 1 },
  { provider: "vercel", kind: "deployment", pattern: /\b([a-z0-9-]{1,63})\.vercel\.app\b/g, resource: 1 },
  { provider: "netlify", kind: "site", pattern: /\b([a-z0-9-]{1,63})\.netlify\.app\b/g, resource: 1 },
];

/** One cheap test before the rule set runs. Most strings in a bundle fail it. */
const PREFILTER = new RegExp(
  [
    "amazonaws",
    "cloudfront\\.net",
    "amazoncognito",
    "on\\.aws",
    "googleapis",
    "cloud\\.google",
    "googleusercontent",
    "cloudfunctions",
    "run\\.app",
    "AIza",
    "firebase",
    "appspot",
    "web\\.app",
    "windows\\.net",
    "azure",
    "microsoftonline",
    "b2clogin",
    "supabase",
    "auth0",
    "okta",
    "digitaloceanspaces",
    "r2\\.",
    "pages\\.dev",
    "workers\\.dev",
    "pk_",
    "pk\\.eyJ",
    "algolia",
    "herokuapp",
    "vercel\\.app",
    "netlify\\.app",
    "s3://",
    "gs://",
    "da2-",
    "@[a-z0-9.-]{1,253}/\\d",
    `${REGION}[:_]`,
    "1:\\d{6,}:",
  ].join("|"),
);

interface KeyedRule {
  key: RegExp;
  value: RegExp;
  provider: string;
  kind: string;
}

/** Identifiers that only mean something next to the property they are assigned to. */
const KEYED_RULES: KeyedRule[] = [
  {
    key: /^(?:aws_user_pools_web_client_id|userPoolWebClientId|userPoolClientId|cognitoClientId)$/i,
    value: /^[a-z0-9]{20,32}$/,
    provider: "aws",
    kind: "cognito-app-client-id",
  },
  {
    key: /^(?:tenantId|tenant_id|aadTenantId|directoryId)$/i,
    value: new RegExp(`^${GUID}$`, "i"),
    provider: "azure",
    kind: "tenant",
  },
  {
    key: /^(?:aws_user_files_s3_bucket|s3Bucket|s3_bucket|s3BucketName)$/i,
    value: new RegExp(`^${BUCKET}$`),
    provider: "aws",
    kind: "s3-bucket",
  },
];

/**
 * Looks for cloud resource identifiers in a string. With exact set, the text is
 * raw source that begins at the given offset and each match is recorded where
 * it sits; otherwise every match is recorded at the start of the string.
 */
export function scanCloud(
  collector: Collector,
  text: string,
  key: string | null,
  start: number,
  exact: boolean = false,
): void {
  if (text.length >= 8 && text.length <= 200_000 && PREFILTER.test(text)) {
    for (const rule of RULES) {
      for (const match of text.matchAll(rule.pattern)) {
        const value = match[0];
        const resource = rule.resource !== undefined ? (match[rule.resource] ?? null) : null;
        if (rule.kind === "s3-bucket" && resource !== null && /^s3[.-]/.test(resource)) continue;
        add(
          collector,
          exact ? start + match.index : start,
          rule.provider,
          rule.kind,
          value,
          resource,
          rule.note ?? null,
        );
      }
    }
  }
  scanCloudKeyed(collector, text, key, start);
}

/** The rules that depend on the property a value is assigned to. */
export function scanCloudKeyed(collector: Collector, text: string, key: string | null, start: number): void {
  if (key === null || text.length > 100) return;
  for (const rule of KEYED_RULES) {
    if (rule.key.test(key) && rule.value.test(text)) add(collector, start, rule.provider, rule.kind, text, text, null);
  }
}

function add(
  collector: Collector,
  start: number,
  provider: string,
  kind: string,
  value: string,
  resource: string | null,
  note: string | null,
): void {
  const data: Data<CloudFinding> = { provider, kind, value, resource, note };
  collector.cloud(start, data);
}

const FIREBASE_KEYS = ["authDomain", "projectId", "storageBucket", "messagingSenderId", "appId", "databaseURL"];

/** A backend-as-a-service client configuration: an object with apiKey and the usual companions. */
export function scanCloudObject(collector: Collector, node: Node): void {
  if (node.type !== "ObjectExpression" || node.properties.length < 3) return;
  let hasApiKey = false;
  const present: string[] = [];
  for (const property of node.properties) {
    if (property.type !== "Property") continue;
    const name = staticKeyName(property.key, property.computed);
    if (name === "apiKey") hasApiKey = true;
    else if (name !== null && FIREBASE_KEYS.includes(name)) present.push(name);
  }
  if (!hasApiKey || present.length < 2) return;
  const literal = (name: string): string | null => {
    const value = propertyValue(node, name);
    return value !== null && value.type === "Literal" && typeof value.value === "string" ? value.value : null;
  };
  const project = literal("projectId") ?? literal("authDomain") ?? literal("storageBucket");
  if (project === null) return;
  add(
    collector,
    node.start,
    "firebase",
    "client-config",
    project,
    literal("projectId"),
    `Client configuration object with apiKey, ${present.sort().join(", ")}.`,
  );
}
