import { analyze } from "@repo/core";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { describe, expect, test } from "vitest";
import { SAMPLE_OPTIONS } from "../src/index.ts";

const sample = readFileSync(new URL("../sample/sample-bundle.js", import.meta.url), "utf8");
const report = analyze([{ name: "sample-bundle.js", source: sample }], SAMPLE_OPTIONS).report;
const { findings } = report;

const kinds = <T>(items: readonly T[], pick: (item: T) => string | null): string[] =>
  [...new Set(items.map(pick).filter((value): value is string => value !== null))].sort();

describe("the sample bundle exercises every extractor", () => {
  test("it parses cleanly", () => {
    expect(report.files[0]?.parse).toEqual({ mode: "module", issues: [] });
  });

  test("every category has findings", () => {
    for (const [category, count] of Object.entries(report.summary.findings)) expect(count, category).toBeGreaterThan(0);
  });

  test("endpoints: every kind of call site, base addresses and routes", () => {
    expect(kinds(findings.endpoints, (item) => item.kind)).toEqual(["base-url", "request", "route"]);
    expect(kinds(findings.endpoints, (item) => item.client)).toEqual([
      "axios-style",
      "beacon",
      "event-source",
      "fetch",
      "ky-style",
      "request-object",
      "xhr",
    ]);
    expect(kinds(findings.endpoints, (item) => item.method)).toEqual(["DELETE", "GET", "POST", "PUT"]);
    expect(findings.endpoints.some((item) => item.dynamic)).toBe(true);
  });

  test("GraphQL: documents, a compiled document and a persisted operation", () => {
    expect(kinds(findings.graphql, (item) => item.source)).toEqual(["compiled", "document", "operation-name"]);
    expect(kinds(findings.graphql, (item) => item.operationType)).toEqual([
      "fragment",
      "mutation",
      "query",
      "subscription",
      "unknown",
    ]);
    expect(findings.graphql.some((item) => item.persistedQueryHash !== null)).toBe(true);
  });

  test("hosts in all three groups, sockets and parameters", () => {
    expect(kinds(findings.hosts, (item) => item.group)).toEqual(["internal", "same-site", "third-party"]);
    expect(kinds(findings.hosts, (item) => item.internalReason)).toEqual([
      "internal-suffix",
      "localhost",
      "private-address",
      "single-label",
    ]);
    expect(kinds(findings.websockets, (item) => item.source)).toEqual(["constructor", "literal"]);
    expect(kinds(findings.parameters, (item) => item.in)).toEqual(["body", "form", "query"]);
  });

  test("cloud identifiers, flags and configuration", () => {
    expect(kinds(findings.cloud, (item) => item.kind)).toEqual([
      "app-id",
      "client-config",
      "cognito-app-client-id",
      "cognito-identity-pool",
      "cognito-user-pool",
      "s3-bucket",
      "storage-bucket",
      "tenant",
    ]);
    expect(kinds(findings.flags, (item) => item.source)).toEqual(["call", "env", "object"]);
    expect(kinds(findings.config, (item) => item.kind)).toEqual([
      "config-object",
      "env-object",
      "env-reference",
      "global-config",
    ]);
  });

  test("an inline source map with embedded sources", () => {
    expect(findings.sourceMaps).toHaveLength(1);
    expect(findings.sourceMaps[0]).toMatchObject({ inline: true, via: "comment" });
    expect(findings.sourceMaps[0]?.map).toMatchObject({ sources: 3, sourcesWithContent: 2 });
  });

  test("secret candidates at every confidence, all redacted", () => {
    expect(kinds(findings.secrets, (item) => item.confidence)).toEqual(["high", "low", "medium"]);
    expect(kinds(findings.secrets, (item) => item.rule)).toEqual([
      "aws-access-key-id",
      "credentials-in-address",
      "hardcoded-password",
      "json-web-token",
      "private-key",
      "secret-assignment",
    ]);
    expect(findings.secrets.every((item) => item.redacted)).toBe(true);
  });

  test("review hints of all four kinds", () => {
    expect(kinds(findings.sinks, (item) => item.kind)).toEqual([
      "code-execution",
      "html-injection",
      "message-listener",
      "navigation",
    ]);
    expect(findings.sinks.map((item) => item.note).some((note) => note.includes("substring or pattern match"))).toBe(
      true,
    );
  });
});

describe("the sample bundle is harmless", () => {
  test("every public host is a reserved example name", () => {
    for (const host of findings.hosts) {
      if (host.group === "internal") continue;
      expect(host.host, host.host).toMatch(/(?:^|\.)example\.(?:com|org|net)$/);
    }
    for (const url of findings.urls) {
      if (url.group === "internal") continue;
      expect(url.host, url.url).toMatch(/(?:^|\.)example\.(?:com|org|net)$/);
    }
    expect(report.summary.hosts.unclassified).toBe(0);
  });

  test("no line of the file holds a complete credential-shaped value", () => {
    // The values the analyser reports are joined from pieces, so a plain text scan of the file finds none of them.
    const shapes = [
      /AKIA[A-Z0-9]{16}/,
      /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\./,
      /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
      /gh[pousr]_[A-Za-z0-9]{36}/,
      /xox[abprs]-[A-Za-z0-9-]{10,}/,
      /[sr]k_live_[0-9A-Za-z]{16,}/,
      /AIza[0-9A-Za-z_-]{35}/,
      /:\/\/[^\s/:@"']+:[^\s/@"']+@/,
    ];
    for (const shape of shapes) expect(shape.test(sample), String(shape)).toBe(false);
  });

  test("loading it as a script defines one function and does nothing else", () => {
    const context: Record<string, unknown> = {};
    vm.createContext(context);
    expect(() => {
      vm.runInContext(sample, context, { timeout: 2000 });
    }).not.toThrow();
    expect(Object.keys(context)).toEqual(["sampleBundle"]);
    expect(typeof context["sampleBundle"]).toBe("function");
  });

  test("it says what it is at the top", () => {
    expect(sample.slice(0, 600)).toContain("This file is synthetic");
  });
});
