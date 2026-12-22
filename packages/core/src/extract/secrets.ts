import type { Confidence } from "../types.ts";
import { base64ToText, decodeJwt } from "../util/base64.ts";
import { charClasses, shannonEntropy } from "../util/entropy.ts";

export interface SecretHit {
  /** Offset of the value in the scanned text. */
  index: number;
  rule: string;
  title: string;
  confidence: Confidence;
  value: string;
  display: string | null;
  note: string | null;
}

/** A value that looks like a credential but is public by design. It is reported with the cloud identifiers. */
export interface PublicKeyHit {
  provider: string;
  kind: string;
  value: string;
  resource: string | null;
  note: string;
}

export interface SecretScan {
  secrets: SecretHit[];
  publicKeys: PublicKeyHit[];
}

interface ProviderRule {
  id: string;
  title: string;
  pattern: RegExp;
  /** Capture group with the value. The whole match when absent. */
  group?: number;
  confidence: Confidence;
  note?: string;
}

/**
 * Formats that are specific enough to trust on their own. Each needs a fixed
 * prefix or shape, which is what keeps the noise low. Every repetition has an
 * upper bound, so that no input can make a rule slow.
 */
const PROVIDER_RULES: ProviderRule[] = [
  {
    id: "aws-access-key-id",
    title: "AWS access key ID",
    pattern: /\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b/g,
    confidence: "high",
  },
  { id: "github-token", title: "GitHub token", pattern: /\b(gh[pousr]_[A-Za-z0-9]{36,255})\b/g, confidence: "high" },
  {
    id: "github-token",
    title: "GitHub fine-grained token",
    pattern: /\b(github_pat_[A-Za-z0-9_]{22,255})\b/g,
    confidence: "high",
  },
  {
    id: "gitlab-token",
    title: "GitLab personal access token",
    pattern: /\b(glpat-[A-Za-z0-9_-]{20,300})/g,
    confidence: "high",
  },
  { id: "slack-token", title: "Slack token", pattern: /\b(xox[abeprs]-[A-Za-z0-9-]{10,300})/g, confidence: "high" },
  {
    id: "slack-webhook",
    title: "Slack incoming webhook",
    pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{1,40}\/B[A-Z0-9]{1,40}\/[A-Za-z0-9]{1,100}/g,
    confidence: "high",
  },
  {
    id: "stripe-secret-key",
    title: "Stripe live secret key",
    pattern: /\b((?:sk|rk)_live_[0-9A-Za-z]{16,300})\b/g,
    confidence: "high",
  },
  {
    id: "stripe-test-secret-key",
    title: "Stripe test secret key",
    pattern: /\b((?:sk|rk)_test_[0-9A-Za-z]{16,300})\b/g,
    confidence: "medium",
    note: "Test mode key.",
  },
  {
    id: "sendgrid-api-key",
    title: "SendGrid API key",
    pattern: /\b(SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{16,64})/g,
    confidence: "high",
  },
  { id: "twilio-api-key", title: "Twilio API key SID", pattern: /\b(SK[0-9a-f]{32})\b/g, confidence: "medium" },
  { id: "mailgun-api-key", title: "Mailgun API key", pattern: /\b(key-[0-9a-f]{32})\b/g, confidence: "medium" },
  {
    id: "mailchimp-api-key",
    title: "Mailchimp API key",
    pattern: /\b([0-9a-f]{32}-us\d{1,2})\b/g,
    confidence: "medium",
  },
  {
    id: "openai-api-key",
    title: "OpenAI API key",
    pattern: /\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,200}T3BlbkFJ[A-Za-z0-9_-]{20,200})/g,
    confidence: "high",
  },
  {
    id: "anthropic-api-key",
    title: "Anthropic API key",
    pattern: /\b(sk-ant-[A-Za-z0-9_-]{20,300})/g,
    confidence: "high",
  },
  { id: "npm-token", title: "npm access token", pattern: /\b(npm_[A-Za-z0-9]{36})\b/g, confidence: "high" },
  {
    id: "google-oauth-client-secret",
    title: "Google OAuth client secret",
    pattern: /\b(GOCSPX-[A-Za-z0-9_-]{28})/g,
    confidence: "high",
  },
  {
    id: "discord-webhook",
    title: "Discord webhook",
    pattern: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d{1,30}\/[A-Za-z0-9_-]{1,200}/g,
    confidence: "medium",
  },
  {
    id: "telegram-bot-token",
    title: "Telegram bot token",
    pattern: /\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b/g,
    confidence: "medium",
  },
  {
    id: "mapbox-secret-token",
    title: "Mapbox secret token",
    pattern: /\b(sk\.eyJ[0-9A-Za-z_-]{20,2000}\.[0-9A-Za-z_-]{10,300})/g,
    confidence: "high",
  },
];

// The body is bounded: a key block is a few kilobytes at most, and an open-ended search would be slow on hostile input.
const PRIVATE_KEY =
  /-----BEGIN (?:[A-Z]{1,20} )?PRIVATE KEY(?: BLOCK)?-----(?:[\s\S]{0,8000}?-----END (?:[A-Z]{1,20} )?PRIVATE KEY(?: BLOCK)?-----)?/g;
const JWT = /\beyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,16000}\.[A-Za-z0-9_-]{4,2000}/g;
const ADDRESS_CREDENTIALS =
  /\b([a-z][a-z0-9+.-]{1,15}):\/\/([^\s/:@"'<>{}]{1,256}):([^\s/@"'<>{}]{1,256})@[^\s/"'<>]{1,256}/gi;

const PREFILTER =
  /AKIA|ASIA|ABIA|ACCA|gh[pousr]_|github_pat_|glpat-|xox[abeprs]-|hooks\.slack\.com|[sr]k_(?:live|test)_|SG\.|SK[0-9a-f]{8}|key-[0-9a-f]{8}|-us\d|sk-|npm_|GOCSPX-|\/api\/webhooks\/|:AA[A-Za-z0-9_-]{8}|sk\.eyJ|-----BEGIN|eyJ|:\/\/[^\s/]*:[^\s/]*@/;

const PLACEHOLDER_HINT = /example|sample|dummy|fake|placeholder|not[-_]?real|changeme/i;

/** Names that say a value is meant to be kept secret. */
const SECRET_NAME =
  /secret|passw(?:or)?d|pwd|token|api[_-]?key|private[_-]?key|access[_-]?key|auth[_-]?key|credential|signing[_-]?key|encryption[_-]?key|master[_-]?key|app[_-]?key/i;

/** Names that contain one of the words above and are still not secrets. */
const NOT_SECRET_NAME =
  /public|publishable|placeholder|label|title|message|msg|error|text|description|hint|help|type|field|input|param|header|url|uri|path|endpoint|route|expir|ttl|length|regex|pattern|selector|prefix|suffix|format|storage|cache|cookie|event|action|schema|icon|key[_-]?(?:name|id|code|press|down|up|board|frame|word)|token[_-]?(?:type|name|key|expir|prefix|param|field|symbol|address|contract|decimals|list|id)|password[_-]?(?:reset|confirm|strength|min|max|policy|hint|label|required|mismatch|rule|valid|change|forgot|recover|visible|show|hide|toggle)/i;

const PLACEHOLDER_VALUE =
  /^(?:x+|\*+|\.+|-+|_+|0+|change[-_]?me|your[-_a-z0-9]*|my[-_a-z0-9]*|example[-_a-z0-9]*|sample[-_a-z0-9]*|test(?:ing)?[-_a-z0-9]*|dummy|fake|foo(?:bar)?|todo|tbd|null|undefined|true|false|none|n\/a|pass(?:word)?\d*|passw0rd|pwd|secret|token|api[-_]?key|insert[-_a-z0-9]*|replace[-_a-z0-9]*|<[^>]*>|\[[^\]]*\]|%[^%]*%|\$\{?[A-Za-z_]+\}?)$/i;

/** Words joined by case or separators: a name, not a secret. */
const IDENTIFIER_LIKE = /^(?:[a-z]+(?:[A-Z][a-z]*)*|[A-Za-z]+(?:[_.:-][A-Za-z]+)*)$/;

const NOT_SECRET_CONTEXT =
  /^(?:integrity|hash|sha\d*|checksum|digest|nonce|uuid|guid|etag|version|rev|revision|build|buildid|commit|chunk|chunks|src|href|path|d|content|data|classname|class|style|viewbox|id|key|ref|name|type|alt|title|label)$/i;

const SEQUENCE = /abcdefghij|ABCDEFGHIJ|0123456789|qwertyuiop/;

function describeJwt(token: string): { hit: Omit<SecretHit, "index"> | null; publicKey: PublicKeyHit | null } | null {
  const decoded = decodeJwt(token);
  if (decoded === null) return null;
  const { header, payload } = decoded;
  if (typeof header["alg"] !== "string" && typeof header["typ"] !== "string") return null;
  const role = payload["role"];
  const fromSupabase = payload["iss"] === "supabase" || typeof payload["ref"] === "string";
  if (fromSupabase && role === "anon") {
    return {
      hit: null,
      publicKey: {
        provider: "supabase",
        kind: "anon-key",
        value: token,
        resource: typeof payload["ref"] === "string" ? payload["ref"] : null,
        note: "Anonymous key: public by design. What it can reach depends on row level security, which the bundle does not show.",
      },
    };
  }
  if (fromSupabase && role === "service_role") {
    return {
      hit: {
        rule: "supabase-service-role-key",
        title: "Supabase service role key",
        confidence: "high",
        value: token,
        display: null,
        note: "The payload says role service_role, which bypasses row level security.",
      },
      publicKey: null,
    };
  }
  const claims = Object.keys(payload).sort().join(", ");
  const algorithm = typeof header["alg"] === "string" ? header["alg"] : "unknown";
  return {
    hit: {
      rule: "json-web-token",
      title: "JSON Web Token",
      confidence: "medium",
      value: token,
      display: null,
      note: `Algorithm ${algorithm}. Claims: ${claims.length > 0 ? claims : "none"}.`,
    },
    publicKey: null,
  };
}

/** Rules that recognise a value by its own shape. They run on any text, including the static parts of a template. */
export function scanSecretFormats(text: string): SecretScan {
  const out: SecretScan = { secrets: [], publicKeys: [] };
  if (text.length < 12 || text.length > 200_000 || !PREFILTER.test(text)) return out;

  for (const rule of PROVIDER_RULES) {
    for (const match of text.matchAll(rule.pattern)) {
      const value = (rule.group !== undefined ? match[rule.group] : match[1]) ?? match[0];
      const placeholder = PLACEHOLDER_HINT.test(value);
      out.secrets.push({
        index: match.index + Math.max(0, match[0].indexOf(value)),
        rule: rule.id,
        title: rule.title,
        confidence: placeholder ? "low" : rule.confidence,
        value,
        display: null,
        note: placeholder ? "The value looks like a documentation or test value." : (rule.note ?? null),
      });
    }
  }

  for (const match of text.matchAll(PRIVATE_KEY)) {
    const value = match[0];
    const firstLine = /-----BEGIN [A-Z ]+-----/.exec(value)?.[0] ?? "-----BEGIN PRIVATE KEY-----";
    const placeholder = PLACEHOLDER_HINT.test(value);
    out.secrets.push({
      index: match.index,
      rule: "private-key",
      title: "Private key block",
      confidence: placeholder ? "medium" : "high",
      value,
      display: `${firstLine}…`,
      note: placeholder ? "The body looks like a documentation or test value." : null,
    });
  }

  for (const match of text.matchAll(JWT)) {
    const token = match[0];
    // Secret tokens of some services are also three base64 parts; those have their own rule.
    if (out.secrets.some((hit) => hit.value.includes(token))) continue;
    const described = describeJwt(token);
    if (described === null) continue;
    if (described.hit !== null) out.secrets.push({ ...described.hit, index: match.index });
    if (described.publicKey !== null) out.publicKeys.push(described.publicKey);
  }

  for (const match of text.matchAll(ADDRESS_CREDENTIALS)) {
    const user = match[2] ?? "";
    const password = match[3] ?? "";
    if (password.length < 3 || PLACEHOLDER_VALUE.test(password) || /^\d+$/.test(password)) continue;
    out.secrets.push({
      index: match.index + match[0].indexOf(":", (match[1] ?? "").length + 3) - user.length,
      rule: "credentials-in-address",
      title: "User name and password in an address",
      confidence: "medium",
      value: `${user}:${password}`,
      display: null,
      note: `Scheme ${(match[1] ?? "").toLowerCase()}.`,
    });
  }

  return out;
}

function passwordLike(name: string): boolean {
  return /passw(?:or)?d|pwd/i.test(name);
}

/**
 * Rules that need the whole value and, mostly, the name it is assigned to.
 * They run only on complete strings.
 */
export function scanSecretAssignment(value: string, key: string | null): SecretHit | null {
  if (value.length < 6 || value.length > 256 || /\s/.test(value)) {
    return key !== null && /^authorization$/i.test(key) ? authorization(value) : null;
  }
  if (key !== null && /^authorization$/i.test(key)) return authorization(value);
  if (/^(?:[a-z][a-z0-9+.-]*:)?\/\//i.test(value) || value.startsWith("/") || value.includes("{")) return null;
  if (PLACEHOLDER_VALUE.test(value) || IDENTIFIER_LIKE.test(value)) return null;
  if (/^(.)\1+$/.test(value)) return null;

  const entropy = shannonEntropy(value);
  const classes = charClasses(value);

  if (key !== null && SECRET_NAME.test(key) && !NOT_SECRET_NAME.test(key)) {
    if (key.toLowerCase() === value.toLowerCase()) return null;
    if (passwordLike(key)) {
      if (value.length < 6 || classes.count < 2) return null;
      return {
        index: 0,
        rule: "hardcoded-password",
        title: "Password assigned in code",
        confidence: value.length >= 10 && entropy >= 3 ? "medium" : "low",
        value,
        display: null,
        note: PLACEHOLDER_HINT.test(value) ? "The value looks like a documentation or test value." : null,
      };
    }
    // A generated key of this length nearly always has a digit in it; a name or a phrase does not.
    if (value.length < 16 || classes.count < 2 || entropy < 3 || !classes.digit) return null;
    const placeholder = PLACEHOLDER_HINT.test(value);
    return {
      index: 0,
      rule: "secret-assignment",
      title: "Value assigned to a secret-looking name",
      confidence: placeholder ? "low" : value.length >= 24 && entropy >= 4 ? "medium" : "low",
      value,
      display: null,
      note: placeholder ? "The value looks like a documentation or test value." : null,
    };
  }

  // No telling name: entropy alone, with strict limits.
  if (value.length < 32 || value.length > 128) return null;
  if (!/^[A-Za-z0-9+/_=-]+$/.test(value)) return null;
  if (!(classes.lower && classes.upper && classes.digit)) return null;
  // A name that says the value is public is taken at its word.
  if (key !== null && (NOT_SECRET_CONTEXT.test(key) || /public|publishable/i.test(key))) return null;
  if (/^sha(?:1|256|384|512)-/i.test(value) || SEQUENCE.test(value)) return null;
  if ((value.match(/\//g)?.length ?? 0) >= 3) return null;
  if (isWordy(value)) return null;
  if (entropy < 4.5) return null;
  return {
    index: 0,
    rule: "high-entropy-string",
    title: "High-entropy string",
    confidence: "low",
    value,
    display: null,
    note: "No recognised format. Often a build hash or an identifier.",
  };
}

/** Words joined by underscores or hyphens, such as a message key with a number at the end. */
function isWordy(value: string): boolean {
  const pieces = value.split(/[_-]+/).filter((piece) => piece.length > 0);
  if (pieces.length < 4) return false;
  const words = pieces.filter((piece) => /^[A-Za-z]{2,}$/.test(piece)).length;
  return words * 10 >= pieces.length * 6;
}

function authorization(value: string): SecretHit | null {
  const match = /^(Bearer|Basic|Token|ApiKey)\s+([A-Za-z0-9._~+/=-]{12,})$/i.exec(value.trim());
  if (match === null) return null;
  const scheme = match[1] ?? "";
  const token = match[2] ?? "";
  if (PLACEHOLDER_VALUE.test(token) || IDENTIFIER_LIKE.test(token)) return null;
  let note: string = `Scheme ${scheme}.`;
  if (scheme.toLowerCase() === "basic") {
    const decoded = base64ToText(token);
    if (decoded !== null && /^[^:\s]+:.+$/.test(decoded)) note = "Scheme Basic. Decodes to a user name and password.";
  }
  return {
    index: value.indexOf(token),
    rule: "authorization-header",
    title: "Authorization header value in code",
    confidence: "medium",
    value: token,
    display: null,
    note,
  };
}

/** First and last characters only. Short values are hidden in full. */
export function redact(value: string): string {
  const keep = value.length >= 20 ? 4 : value.length >= 12 ? 2 : 0;
  if (keep === 0) return "…";
  return `${value.slice(0, keep)}…${value.slice(-keep)}`;
}
