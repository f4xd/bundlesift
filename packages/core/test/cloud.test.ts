import { describe, expect, test } from "vitest";
import { fake, run } from "./helpers.ts";

function cloud(source: string): string[] {
  return run(source)
    .findings.cloud.map((item) => `${item.provider} ${item.kind} ${item.resource ?? "-"}`)
    .sort();
}

describe("cloud resource identifiers", () => {
  test("object storage buckets in their address forms", () => {
    const source = [
      'const a = "https://amzn-s3-demo-bucket.s3.eu-west-1.amazonaws.com/uploads/a.bin";',
      'const b = "https://s3.amazonaws.com/amzn-s3-demo-bucket-two/key";',
      'const c = "s3://amzn-s3-demo-bucket-three/prefix";',
      'const d = "https://storage.googleapis.com/example-assets-bucket/img.bin";',
      'const e = "gs://example-backup-bucket/x";',
      'const f = "https://examplestorage.blob.core.windows.net/public";',
      'const g = "https://example-space.fra1.digitaloceanspaces.com/a";',
    ].join("\n");
    expect(cloud(source)).toEqual([
      "aws s3-bucket amzn-s3-demo-bucket",
      "aws s3-bucket amzn-s3-demo-bucket-three",
      "aws s3-bucket amzn-s3-demo-bucket-two",
      "azure storage-account examplestorage",
      "digitalocean space example-space",
      "gcp storage-bucket example-assets-bucket",
      "gcp storage-bucket example-backup-bucket",
    ]);
  });

  test("backend-as-a-service projects and public keys", () => {
    const source = [
      'const a = "https://example-project-1234.firebaseio.com";',
      'const b = "example-project-1234.appspot.com";',
      'const c = "1:123456789012:web:abcdef1234567890";',
      'const d = "https://abcdefghijklmnopqrst.supabase.co";',
      `const e = "${fake.googleApiKey()}";`,
      `const f = "${fake.stripePublishable()}";`,
      'const g = "https://0123456789abcdef0123456789abcdef@o123.ingest.example.org/42";',
    ].join("\n");
    const report = run(source);
    expect(report.findings.cloud.map((item) => `${item.provider} ${item.kind}`)).toEqual([
      "firebase app-id",
      "firebase realtime-database",
      "firebase storage-bucket",
      "gcp api-key",
      "sentry dsn",
      "stripe publishable-key",
      "supabase project",
    ]);
    // Public by design: listed here, with a note, and not as secret candidates.
    expect(report.findings.secrets).toEqual([]);
    expect(report.findings.cloud.find((item) => item.kind === "api-key")?.note).toContain("Public by design");
    expect(report.findings.cloud.find((item) => item.kind === "api-key")?.value).toBe(fake.googleApiKey());
  });

  test("identity pools, tenants and API front doors", () => {
    const source = [
      'const a = "us-east-1:12345678-1234-1234-1234-123456789abc";',
      'const b = "eu-west-1_AbCdEf123";',
      'const c = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2/v2.0/authorize";',
      'const d = "https://example-tenant.eu.auth0.com/authorize";',
      'const e = "https://a1b2c3d4e5.execute-api.us-east-1.amazonaws.com/prod";',
      'const f = "https://d1a2b3c4d5e6f7.cloudfront.net/x";',
      'const g = "https://example-app.auth.eu-west-1.amazoncognito.com/login";',
    ].join("\n");
    expect(cloud(source)).toEqual([
      "auth0 tenant example-tenant",
      "aws api-gateway a1b2c3d4e5",
      "aws cloudfront-distribution d1a2b3c4d5e6f7",
      "aws cognito-domain example-app",
      "aws cognito-identity-pool -",
      "aws cognito-user-pool -",
      "azure tenant 11111111-2222-3333-4444-555555555555",
    ]);
  });

  test("identifiers that only mean something next to their property name", () => {
    const source =
      'const auth = { userPoolWebClientId: "abcdefghij0123456789abcdef", tenantId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", other: "abcdefghij0123456789abcdef" };';
    expect(cloud(source)).toEqual([
      "aws cognito-app-client-id abcdefghij0123456789abcdef",
      "azure tenant aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    ]);
  });

  test("a client configuration object is reported as a whole", () => {
    const source = `const firebaseConfig = { apiKey: "${fake.googleApiKey()}", authDomain: "example-project-1234.firebaseapp.com", projectId: "example-project-1234", storageBucket: "example-project-1234.appspot.com", messagingSenderId: "123456789012", appId: "1:123456789012:web:abcdef1234567890" };`;
    const report = run(source);
    const config = report.findings.cloud.find((item) => item.kind === "client-config");
    expect(config).toMatchObject({
      provider: "firebase",
      value: "example-project-1234",
      resource: "example-project-1234",
    });
    expect(config?.note).toContain("appId, authDomain, messagingSenderId, projectId, storageBucket");
  });

  test("an anonymous key is a public key; a service role key is a secret candidate", () => {
    const anon = fake.jwt({
      iss: "supabase",
      ref: "abcdefghijklmnopqrst",
      role: "anon",
      iat: 1700000000,
      exp: 2000000000,
    });
    const service = fake.jwt({
      iss: "supabase",
      ref: "abcdefghijklmnopqrst",
      role: "service_role",
      iat: 1700000000,
      exp: 2000000000,
    });
    const report = run(`const a = "${anon}"; const b = "${service}";`);
    expect(report.findings.cloud.map((item) => `${item.provider} ${item.kind} ${item.resource ?? "-"}`)).toEqual([
      "supabase anon-key abcdefghijklmnopqrst",
    ]);
    expect(report.findings.secrets.map((secret) => `${secret.rule} ${secret.confidence}`)).toEqual([
      "supabase-service-role-key high",
    ]);
  });

  test("ordinary strings are not cloud identifiers", () => {
    const source =
      'const a = ["eu-west-1", "version 1:2:3", "https://www.example.com/s3/guide", "pk_test", "my_bucket_name", "us-east-1 region"];';
    expect(cloud(source)).toEqual([]);
  });
});
