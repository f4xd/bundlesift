import { type Evaluator, isComplete, render } from "../ast/eval.ts";
import type { Scope } from "../ast/scope.ts";
import { booleanValue, dottedName, lastName, marks, staticKeyName, unwrap, type Node } from "../ast/walk.ts";
import type { ConfigEntry, ConfigKind, FlagValue } from "../types.ts";
import type { Collector } from "./collector.ts";

type CallNode = Extract<Node, { type: "CallExpression" }>;
type ObjectNode = Extract<Node, { type: "ObjectExpression" }>;

const MAX_ENTRIES = 40;
const MAX_VALUE = 300;

/** Lookup functions whose first argument is a flag name. Specific enough to trust on any receiver. */
const FLAG_FUNCTIONS = new Set([
  "isFeatureEnabled",
  "isFeatureFlagEnabled",
  "isFeatureActive",
  "isFeatureFlagActive",
  "isFlagEnabled",
  "featureEnabled",
  "featureIsEnabled",
  "useFeatureFlag",
  "useFeatureFlagEnabled",
  "useFeature",
  "useFeatureIsOn",
  "useFeatureValue",
  "useFlag",
  "getFeatureFlag",
  "getFeatureFlagPayload",
  "getFeatureValue",
  "getFlag",
  "getFlagValue",
  "hasFeature",
  "hasFeatureFlag",
  "checkFeature",
  "checkFeatureFlag",
  "evalFeature",
  "variation",
  "boolVariation",
  "stringVariation",
  "numberVariation",
  "jsonVariation",
  "variationDetail",
  "getTreatment",
  "getTreatmentWithConfig",
  "checkGate",
  "useGate",
  "getBooleanFlag",
  "useBooleanFlagValue",
  "useStringFlagValue",
]);

/** Lookup functions with everyday names. They count only on a receiver that is about flags. */
const GENERIC_FLAG_FUNCTIONS = new Set([
  "isOn",
  "isOff",
  "isEnabled",
  "isDisabled",
  "isActive",
  "getValue",
  "getVariant",
  "getExperiment",
  "useExperiment",
]);

const FLAG_RECEIVER = /flag|feature|toggle|experiment|treatment|rollout|gate|variation/i;
const FLAG_CONTAINER =
  /^(?:feature[_-]?flags?|features|flags|feature[_-]?toggles?|toggles|feature[_-]?switches|experiments)$/i;
const FLAG_NAME = /^[A-Za-z0-9][\w.\-:/]{1,99}$/;
const ENV_FLAG_KEY = /(?:^|_)(?:FEATURE|FF|FLAG|ENABLE|ENABLED|DISABLE|DISABLED|TOGGLE)(?:_|$)/;

const ENV_KEY =
  /^(?:NODE_ENV|PUBLIC_URL|BASE_URL|(?:REACT_APP|NEXT_PUBLIC|VITE|VUE_APP|GATSBY|NUXT_PUBLIC|NUXT_ENV|PUBLIC|EXPO_PUBLIC|STORYBOOK|NG_APP)_[A-Z0-9_]+)$/;
const UPPER_KEY = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/;
const UPPER_CONFIG_WORD =
  /(?:^|_)(?:URL|URI|API|KEY|ENV|HOST|TOKEN|DSN|SECRET|DOMAIN|VERSION|MODE|DEBUG|ENDPOINT|ORIGIN|BUCKET|REGION|TENANT)(?:_|$)/;

const CONFIG_KEY =
  /^(?:(?:api|base|auth|sso|oauth|cdn|assets?|public|socket|ws|graphql|sentry|analytics|tracking|client|tenant|app|backend|server|service|login|logout|redirect|callback)[_-]?(?:url|uri|host|domain|endpoint|origin|base|root|key|id|dsn|env|name|version|path|port)|environment|env|apiVersion|baseURL|baseUrl|dsn|release|buildId|buildNumber|commit|commitHash|gitSha|stage|region|debug|production|isProduction)$/i;

const GLOBAL_OBJECTS = new Set(["window", "self", "globalThis", "top", "parent"]);
const GLOBAL_CONFIG_NAME = /(?:env|config|settings|initial_?state|preloaded_?state|app_?state|runtime|bootstrap)/i;

function literalValue(node: Node): { value: FlagValue; known: boolean } {
  const current = unwrap(node);
  if (current.type === "Literal") {
    const value = current.value;
    if (typeof value === "string" || typeof value === "number" || typeof value === "boolean" || value === null) {
      return { value, known: true };
    }
  }
  const boolean = booleanValue(current);
  if (boolean !== null) return { value: boolean, known: true };
  if (current.type === "UnaryExpression" && current.operator === "-" && current.argument.type === "Literal") {
    const value = current.argument.value;
    if (typeof value === "number") return { value: -value, known: true };
  }
  if (current.type === "Identifier" && current.name === "undefined") return { value: null, known: false };
  return { value: null, known: false };
}

/** Finds feature flags and configuration objects. */
export class ConfigExtractor {
  private readonly collector: Collector;
  private readonly evaluator: Evaluator;

  constructor(collector: Collector, evaluator: Evaluator) {
    this.collector = collector;
    this.evaluator = evaluator;
  }

  /** flags.isEnabled("new-checkout"), useFlag("beta", false) */
  call(node: CallNode): void {
    const callee = unwrap(node.callee);
    const name = lastName(callee);
    if (name === null) return;
    let accepted = FLAG_FUNCTIONS.has(name);
    if (!accepted && GENERIC_FLAG_FUNCTIONS.has(name) && callee.type === "MemberExpression") {
      const receiver = dottedName(callee.object);
      accepted = receiver !== null && FLAG_RECEIVER.test(receiver);
    }
    if (!accepted) return;
    const first = node.arguments[0];
    if (first === undefined || first.type !== "Literal" || typeof first.value !== "string") return;
    if (!FLAG_NAME.test(first.value)) return;
    const second = node.arguments[1];
    const fallback = second !== undefined && second.type !== "SpreadElement" ? literalValue(second) : null;
    this.collector.flag(node.start, {
      name: first.value,
      value: fallback !== null && fallback.known ? fallback.value : null,
      source: "call",
      via: name,
    });
  }

  /**
   * Looks at an object literal together with the name it is assigned to. An
   * object that is reported is marked, so that its nested objects are not
   * reported a second time on their own.
   */
  object(node: ObjectNode, name: string | null, scope: Scope | null): void {
    if (marks(node).$reported === true) return;
    if (name !== null && FLAG_CONTAINER.test(name) && this.flagObject(node, name)) return;
    if (node.properties.length < 2) return;

    let envKeys = 0;
    let upperKeys = 0;
    let upperConfigWords = 0;
    let configKeys = 0;
    let literals = 0;
    let echoes = 0;
    let total = 0;
    for (const property of node.properties) {
      if (property.type !== "Property") continue;
      const key = staticKeyName(property.key, property.computed);
      if (key === null) continue;
      total++;
      if (ENV_KEY.test(key)) envKeys++;
      if (UPPER_KEY.test(key)) {
        upperKeys++;
        if (UPPER_CONFIG_WORD.test(key)) upperConfigWords++;
      }
      if (CONFIG_KEY.test(key)) configKeys++;
      const literal = literalValue(property.value);
      if (literal.known) {
        literals++;
        if (literal.value === key) echoes++;
      }
    }
    if (total < 2) return;

    let kind: ConfigKind | null = null;
    if (envKeys >= 2 || (envKeys === 1 && upperKeys === total)) {
      kind = "env-object";
    } else if (
      total >= 3 &&
      upperKeys === total &&
      upperConfigWords >= 1 &&
      literals * 5 >= total * 3 &&
      echoes * 2 < total
    ) {
      // All upper-case keys with literal values. Maps of action names (KEY: "KEY") are left out.
      kind = "env-object";
    } else if (total >= 3 && configKeys >= 2 && literals >= 2) {
      kind = "config-object";
    }
    if (kind === null) return;
    this.report(node, kind, name ?? "(anonymous)", scope);
  }

  /** window.__APP_CONFIG__ = { ... } */
  globalAssignment(left: Node, right: Node, scope: Scope | null): void {
    const target = unwrap(left);
    if (target.type !== "MemberExpression") return;
    const owner = unwrap(target.object);
    if (owner.type !== "Identifier" || !GLOBAL_OBJECTS.has(owner.name)) return;
    const property = staticKeyName(target.property, target.computed);
    if (property === null || !GLOBAL_CONFIG_NAME.test(property)) return;
    const resolved = this.evaluator.resolveObject(right, scope);
    if (resolved === null || resolved.node.type !== "ObjectExpression") return;
    if (resolved.node.properties.length === 0) return;
    this.report(resolved.node, "global-config", `${owner.name}.${property}`, resolved.scope);
  }

  /** process.env.NAME and import.meta.env.NAME that a build left in place. */
  envReference(node: Extract<Node, { type: "MemberExpression" }>, parent: Node | null): void {
    const name = staticKeyName(node.property, node.computed);
    if (name === null || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) return;
    const owner = dottedName(node.object, 4);
    if (owner !== "process.env" && owner !== "import.meta.env") return;
    // process.env.X = ... writes the variable; that is not a reference to report.
    if (parent !== null && parent.type === "AssignmentExpression" && parent.left === node) return;
    this.collector.config(node.start, {
      kind: "env-reference",
      name: `${owner}.${name}`,
      entries: [],
      entriesTruncated: false,
    });
    if (ENV_FLAG_KEY.test(name)) {
      this.collector.flag(node.start, { name, value: null, source: "env", via: owner });
    }
  }

  private flagObject(node: ObjectNode, name: string): boolean {
    const found: Array<{ key: string; value: FlagValue; start: number }> = [];
    let booleans = 0;
    let total = 0;
    for (const property of node.properties) {
      if (property.type !== "Property") continue;
      const key = staticKeyName(property.key, property.computed);
      if (key === null) continue;
      total++;
      const literal = literalValue(property.value);
      if (!literal.known) continue;
      if (typeof literal.value === "boolean") booleans++;
      found.push({ key, value: literal.value, start: property.start });
    }
    if (booleans === 0 || booleans * 2 < total) return false;
    for (const flag of found) {
      this.collector.flag(flag.start, { name: flag.key, value: flag.value, source: "object", via: name });
    }
    marks(node).$reported = true;
    return true;
  }

  private report(node: ObjectNode, kind: ConfigKind, name: string, scope: Scope | null): void {
    const entries: ConfigEntry[] = [];
    const truncated = this.flatten(node, "", scope, entries, 0);
    if (entries.length === 0) return;
    this.collector.config(node.start, { kind, name, entries, entriesTruncated: truncated });
    if (kind === "env-object") {
      for (const entry of entries) {
        if (entry.dynamic || !ENV_FLAG_KEY.test(entry.key)) continue;
        const value = entry.value;
        const flag: FlagValue = value === "true" ? true : value === "false" ? false : value;
        this.collector.flag(node.start, { name: entry.key, value: flag, source: "env", via: name });
      }
    }
  }

  /** Writes the entries of an object, nested objects as dotted keys. Returns true when it had to stop early. */
  private flatten(node: ObjectNode, prefix: string, scope: Scope | null, out: ConfigEntry[], depth: number): boolean {
    marks(node).$reported = true;
    for (const property of node.properties) {
      if (property.type !== "Property") continue;
      const name = staticKeyName(property.key, property.computed);
      if (name === null) continue;
      const key = prefix.length > 0 ? `${prefix}.${name}` : name;
      const value = unwrap(property.value);
      if (value.type === "ObjectExpression" && depth < 2) {
        // A flags object inside a configuration object is still a flags object.
        if (FLAG_CONTAINER.test(name)) this.flagObject(value, name);
        if (this.flatten(value, key, scope, out, depth + 1)) return true;
        continue;
      }
      if (out.length >= MAX_ENTRIES) return true;
      const literal = literalValue(value);
      if (literal.known) {
        const shown =
          typeof literal.value === "string" && literal.value.length > MAX_VALUE
            ? `${literal.value.slice(0, MAX_VALUE)}…`
            : literal.value;
        out.push({ key, value: shown, dynamic: false });
        continue;
      }
      if (value.type === "TemplateLiteral" || value.type === "BinaryExpression") {
        const text = this.evaluator.evaluate(value, scope);
        if (isComplete(text)) {
          const rendered = render(text);
          out.push({
            key,
            value: rendered.length > MAX_VALUE ? `${rendered.slice(0, MAX_VALUE)}…` : rendered,
            dynamic: false,
          });
          continue;
        }
      }
      out.push({ key, value: null, dynamic: true });
    }
    return false;
  }
}
