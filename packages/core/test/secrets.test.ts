import { renderMarkdown } from "@repo/core";
import { describe, expect, test } from "vitest";
import { fake, run } from "./helpers.ts";

function rules(source: string): string[] {
  return run(source)
    .findings.secrets.map((secret) => `${secret.rule} ${secret.confidence}`)
    .sort();
}

describe("formats that are recognised on their own", () => {
  test("provider tokens", () => {
    const source = [
      `const a = "${fake.awsAccessKeyId()}";`,
      `const b = "${fake.githubToken()}";`,
      `const c = "${fake.gitlabToken()}";`,
      `const d = "${fake.slackToken()}";`,
      `const e = "${fake.slackWebhook()}";`,
      `const f = "${fake.stripeLive()}";`,
      `const g = "${fake.stripeTest()}";`,
      `const h = "${fake.sendgrid()}";`,
      `const i = "${fake.npmToken()}";`,
      `const j = "${fake.privateKey()}";`,
    ].join("\n");
    expect(rules(source)).toEqual([
      "aws-access-key-id high",
      "github-token high",
      "gitlab-token high",
      "npm-token high",
      "private-key high",
      "sendgrid-api-key high",
      "slack-token high",
      "slack-webhook high",
      "stripe-secret-key high",
      "stripe-test-secret-key medium",
    ]);
  });

  test("a documented example value is kept, at low confidence, with a note", () => {
    const secret = run(`const k = "${fake.awsDocumentedExample()}";`).findings.secrets[0];
    expect(secret).toMatchObject({ rule: "aws-access-key-id", confidence: "low" });
    expect(secret?.note).toContain("documentation or test value");
  });

  test("a value split over a static concatenation is still found", () => {
    const [head, tail] = [fake.githubToken().slice(0, 10), fake.githubToken().slice(10)];
    expect(rules(`const t = "${head}" + "${tail}";`)).toEqual(["github-token high"]);
  });

  test("JSON Web Tokens are decoded, not verified", () => {
    const token = fake.jwt({ sub: "user-1", role: "member" });
    const secret = run(`const t = "${token}";`).findings.secrets[0];
    expect(secret).toMatchObject({
      rule: "json-web-token",
      confidence: "medium",
      note: "Algorithm HS256. Claims: role, sub.",
    });
    expect(rules('const n = "eyJub3QtanNvbg.eyJub3QtanNvbg.c2lnbmF0dXJl";')).toEqual([]);
  });

  test("user name and password in an address", () => {
    const source = [
      `const a = "${fake.credentialAddress("postgres", "app_user", "S3curePassw0rd", "db.example.internal:5432/app")}";`,
      `const b = "${fake.credentialAddress("https", "user", "password", "www.example.com/")}";`,
      `const c = "${fake.credentialAddress("https", "user", "pass", "www.example.com/")}";`,
      "const d = `https://${user}:${pass}@www.example.com/`;",
    ].join("\n");
    const secrets = run(source).findings.secrets;
    expect(secrets.map((secret) => secret.rule)).toEqual(["credentials-in-address"]);
    expect(secrets[0]?.value).toBe("app_…w0rd");
    expect(secrets[0]?.note).toBe("Scheme postgres.");
  });

  test("a literal Authorization header", () => {
    const source = [
      'const a = { headers: { Authorization: "Bearer abcdefghijklmnop1234567890QRSTUV" } };',
      'const b = { headers: { Authorization: "Bearer " + token } };',
      'const c = { headers: { authorization: "Basic dXNlcjpodW50ZXIyLXh5eg==" } };',
    ].join("\n");
    const secrets = run(source).findings.secrets;
    expect(secrets.map((secret) => `${secret.rule}: ${secret.note ?? ""}`).sort()).toEqual([
      "authorization-header: Scheme Basic. Decodes to a user name and password.",
      "authorization-header: Scheme Bearer.",
    ]);
  });
});

describe("values assigned to secret-looking names", () => {
  test("secrets and passwords", () => {
    const source = `const s = { clientSecret: "${fake.clientSecret()}", password: "Tr0ub4dor&3xyz", apiKey: "${fake.shortKey()}" };`;
    const secrets = run(source).findings.secrets;
    expect(secrets.map((secret) => `${secret.rule} ${secret.confidence} ${secret.key ?? ""}`).sort()).toEqual([
      "hardcoded-password medium password",
      "secret-assignment low apiKey",
      "secret-assignment medium clientSecret",
    ]);
  });

  test("placeholders, names and labels are not candidates", () => {
    const source = [
      'const a = { apiKey: "YOUR_API_KEY", token: "changeme", secret: "<secret>", password: "password", pwd: "********" };',
      'const b = { accessToken: "accessToken", authToken: "refresh_token", tokenType: "Bearer", apiKeyHeader: "X-Api-Key" };',
      'const c = { passwordPlaceholder: "Enter your password1", passwordLabel: "Pa55word-label", secretKeyName: "kms-key-2024-primary" };',
      'const d = { publicKey: "abc123DEF456ghi789JKL012mno345PQ", apiKey: process.env.API_KEY, token: "" };',
      'const e = { privateKeyPath: "/etc/keys/app-2024.pem", tokenUrl: "https://auth.example.com/oauth/token2" };',
    ].join("\n");
    expect(rules(source)).toEqual([]);
  });
});

describe("entropy on its own", () => {
  test("a long random string with no telling name is a low-confidence candidate", () => {
    const secret = run('const blob = "k9Xp2LmQ7vRt4WzA8sNd3FgH6jKc1ByU5eTo0MiPxYn";').findings.secrets[0];
    expect(secret).toMatchObject({ rule: "high-entropy-string", confidence: "low", key: "blob" });
    expect(secret?.entropy).toBeGreaterThan(4.5);
  });

  test("hashes, identifiers, alphabets and embedded data are not candidates", () => {
    const source = [
      `const a = "${"3f".repeat(32)}";`,
      'const b = "123e4567-e89b-12d3-a456-426614174000";',
      'const c = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";',
      'const d = { integrity: "sha384-k9Xp2LmQ7vRt4WzA8sNd3FgH6jKc1ByU5eTo0MiPxYnAb12Cd34Ef56Gh78Ij90" };',
      'const e = "getDerivedStateFromPropsAndComponentDidCatchHandler";',
      'const f = "static/media/Icons9/Glyph4/Sprite2/Atlas7x";',
      `const g = "${"Qk1GAAAAAAAAADYAAAAoAAAA".repeat(8)}";`,
      'const h = { hash: "k9Xp2LmQ7vRt4WzA8sNd3FgH6jKc1ByU5eTo0MiPxYn" };',
      'const i = "This_expression_is_not_callable_because_it_is_a_get_accessor_Did_you_mean_to_use_it_without_6234";',
      'const j = { nextToken: "?NonExpressionParenKeyword", lastToken: "?InterpolationInTemplate" };',
    ].join("\n");
    expect(rules(source)).toEqual([]);
  });
});

describe("redaction", () => {
  const token = fake.githubToken();
  const live = fake.stripeLive();
  const source = [
    `fetch("/api/pay", { headers: { "X-Key": "${live}" } });`,
    `const hook = "https://api.example.com/hook?token=${token}";`,
    `window.__CONFIG__ = { apiUrl: "https://api.example.com", environment: "prod", apiSecret: "${live}" };`,
  ].join("\n");

  test("by default only the ends of a value are shown, everywhere in the report", () => {
    const report = run(source);
    const text = JSON.stringify(report);
    expect(text).not.toContain(token);
    expect(text).not.toContain(live);
    expect(text).not.toContain(token.slice(4, 30));
    const github = report.findings.secrets.find((secret) => secret.rule === "github-token");
    expect(github).toMatchObject({ value: "ghp_…q7R8", redacted: true, length: 40 });
    // The endpoint on the same line shows the redacted form in its excerpt.
    expect(report.findings.endpoints[0]?.context).toContain("sk_l…p7dc");
    // The address that carries a token is listed with the token redacted.
    expect(report.findings.urls.map((url) => url.url)).toContain("https://api.example.com/hook?token=ghp_…q7R8");
    // And so is the configuration entry.
    const entry = report.findings.config[0]?.entries.find((item) => item.key === "apiSecret");
    expect(entry?.value).toBe("sk_l…p7dc");
    expect(renderMarkdown(report)).not.toContain(live);
  });

  test("values are shown in full only when asked", () => {
    const report = run(source, { revealSecrets: true });
    expect(report.options.revealSecrets).toBe(true);
    const github = report.findings.secrets.find((secret) => secret.rule === "github-token");
    expect(github).toMatchObject({ value: token, redacted: false });
    expect(github?.context).toContain(token);
  });

  test("the same value is one finding, and its fingerprint does not depend on redaction", () => {
    const twice = `const a = "${token}";\nconst b = "${token}";`;
    const hidden = run(twice).findings.secrets;
    const shown = run(twice, { revealSecrets: true }).findings.secrets;
    expect(hidden).toHaveLength(1);
    expect(hidden[0]?.occurrences).toBe(2);
    expect(hidden[0]?.fingerprint).toMatch(/^[0-9a-f]{12}$/);
    expect(hidden[0]?.fingerprint).toBe(shown[0]?.fingerprint);
  });

  test("short values are hidden completely and a key block shows only its first line", () => {
    const report = run(`const a = { password: "Ab1!xy" }; const k = "${fake.privateKey()}";`);
    const byRule = Object.fromEntries(report.findings.secrets.map((secret) => [secret.rule, secret.value]));
    expect(byRule["hardcoded-password"]).toBe("…");
    expect(byRule["private-key"]).toBe("-----BEGIN PRIVATE KEY-----…");
  });
});
