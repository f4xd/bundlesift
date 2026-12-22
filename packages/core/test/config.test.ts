import { describe, expect, test } from "vitest";
import { run } from "./helpers.ts";

function flags(source: string): string[] {
  return run(source).findings.flags.map(
    (flag) => `${flag.name}=${flag.value === null ? "?" : String(flag.value)} ${flag.source} via ${flag.via ?? "-"}`,
  );
}

describe("feature flags", () => {
  test("lookup calls, with the default value when the code shows one", () => {
    const source = [
      'if (isFeatureEnabled("new-checkout")) {}',
      'const v = ldClient.variation("pricing-page-v2", false);',
      'useFlag("beta-banner");',
      'featureFlags.isEnabled("dark-mode");',
      'flags.getValue("max-items", 25);',
      'toggles.isOn("fast-path");',
      'client.getTreatment("checkout_flow", "control");',
    ].join("\n");
    expect(flags(source)).toEqual([
      "beta-banner=? call via useFlag",
      "checkout_flow=control call via getTreatment",
      "dark-mode=? call via isEnabled",
      "fast-path=? call via isOn",
      "max-items=25 call via getValue",
      "new-checkout=? call via isFeatureEnabled",
      "pricing-page-v2=false call via variation",
    ]);
  });

  test("everyday method names count only on a receiver that is about flags", () => {
    const source =
      'settings.isEnabled("x-ray"); cache.getValue("user", 1); widget.isActive("tab-one"); isEnabled("plain");';
    expect(flags(source)).toEqual([]);
  });

  test("flag objects, including minified booleans and objects nested in configuration", () => {
    const source = [
      "const featureFlags = { newNav: !0, legacyExport: !1, rolloutPercent: 25 };",
      'const config = { apiUrl: "https://api.example.com", environment: "prod", features: { chat: true, video: false } };',
      "const FEATURE_FLAGS = { SEARCH_V2: true };",
    ].join("\n");
    expect(flags(source)).toEqual([
      "SEARCH_V2=true object via FEATURE_FLAGS",
      "chat=true object via features",
      "legacyExport=false object via featureFlags",
      "newNav=true object via featureFlags",
      "rolloutPercent=25 object via featureFlags",
      "video=false object via features",
    ]);
  });

  test("an object called flags that holds no booleans is not a flags object", () => {
    expect(flags('const flags = { a: "x", b: "y" }; const features = ["chat", "video"];')).toEqual([]);
  });

  test("environment-style keys that switch features", () => {
    const source = [
      'const env = { NODE_ENV: "production", REACT_APP_API_URL: "https://api.example.com", REACT_APP_FEATURE_NEW_UI: "true", REACT_APP_ENABLE_CHAT: "false" };',
      "if (process.env.VITE_ENABLE_BETA) {}",
    ].join("\n");
    expect(flags(source)).toEqual([
      "REACT_APP_ENABLE_CHAT=false env via env",
      "REACT_APP_FEATURE_NEW_UI=true env via env",
      "VITE_ENABLE_BETA=? env via process.env",
    ]);
  });
});

describe("environment and configuration objects", () => {
  test("an inlined environment object", () => {
    const source =
      'const env = { NODE_ENV: "production", REACT_APP_API_URL: "https://api.example.com", PUBLIC_URL: "", REACT_APP_BUILD: 42 };';
    const config = run(source).findings.config;
    expect(config).toHaveLength(1);
    expect(config[0]).toMatchObject({ kind: "env-object", name: "env", entriesTruncated: false });
    expect(config[0]?.entries).toEqual([
      { key: "NODE_ENV", value: "production", dynamic: false },
      { key: "REACT_APP_API_URL", value: "https://api.example.com", dynamic: false },
      { key: "PUBLIC_URL", value: "", dynamic: false },
      { key: "REACT_APP_BUILD", value: 42, dynamic: false },
    ]);
  });

  test("upper-case constant objects that hold configuration, and ones that do not", () => {
    const source = [
      'const CONSTS = { API_URL: "https://api.example.com", APP_VERSION: "2.1.0", DEBUG_MODE: false };',
      'const ACTIONS = { SET_TOKEN: "SET_TOKEN", CLEAR_TOKEN: "CLEAR_TOKEN", SET_API_KEY: "SET_API_KEY" };',
      "const KEYS = { ENTER: 13, ESC: 27, TAB: 9 };",
    ].join("\n");
    expect(run(source).findings.config.map((item) => `${item.kind} ${item.name}`)).toEqual(["env-object CONSTS"]);
  });

  test("configuration assigned to a global", () => {
    const source =
      'window.__APP_CONFIG__ = { apiBaseUrl: "/api", release: "1.4.2", nested: { region: "eu", limits: { upload: 10 } }, user: currentUser };';
    const config = run(source).findings.config;
    expect(config).toHaveLength(1);
    expect(config[0]).toMatchObject({ kind: "global-config", name: "window.__APP_CONFIG__" });
    expect(config[0]?.entries).toEqual([
      { key: "apiBaseUrl", value: "/api", dynamic: false },
      { key: "release", value: "1.4.2", dynamic: false },
      { key: "nested.region", value: "eu", dynamic: false },
      { key: "nested.limits.upload", value: 10, dynamic: false },
      { key: "user", value: null, dynamic: true },
    ]);
  });

  test("an object with several configuration-like keys", () => {
    const source = [
      'const settings = { apiUrl: "https://api.example.com", authDomain: "auth.example.com", environment: "staging", debug: !1, retries: 3 };',
      'const point = { x: 1, y: 2, label: "origin" };',
      'const user = { name: "Example", role: "admin", active: true };',
    ].join("\n");
    const config = run(source).findings.config;
    expect(config.map((item) => `${item.kind} ${item.name}`)).toEqual(["config-object settings"]);
    expect(config[0]?.entries.find((entry) => entry.key === "debug")).toEqual({
      key: "debug",
      value: false,
      dynamic: false,
    });
  });

  test("references to environment variables that a build left in place", () => {
    const source =
      "const a = process.env.REACT_APP_API_URL; const b = import.meta.env.VITE_API_BASE; process.env.WRITTEN = 1;";
    expect(run(source).findings.config.map((item) => `${item.kind} ${item.name}`)).toEqual([
      "env-reference import.meta.env.VITE_API_BASE",
      "env-reference process.env.REACT_APP_API_URL",
    ]);
  });

  test("large objects are cut and say so", () => {
    const body = Array.from({ length: 60 }, (_, i) => `REACT_APP_VALUE_${i}: "${i}"`).join(", ");
    const config = run(`const env = { ${body} };`).findings.config[0];
    expect(config?.entries).toHaveLength(40);
    expect(config?.entriesTruncated).toBe(true);
  });
});
