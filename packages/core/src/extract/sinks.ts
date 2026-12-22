import { type Evaluator, isComplete } from "../ast/eval.ts";
import type { Scope } from "../ast/scope.ts";
import { dottedName, lastName, propertyValue, staticKeyName, unwrap, walk, type Node } from "../ast/walk.ts";
import type { Confidence, SinkKind } from "../types.ts";
import type { Collector } from "./collector.ts";

type CallNode = Extract<Node, { type: "CallExpression" }>;
type NewNode = Extract<Node, { type: "NewExpression" }>;
type AssignmentNode = Extract<Node, { type: "AssignmentExpression" }>;
type PropertyNode = Extract<Node, { type: "Property" }>;

const HTML_PROPERTIES = new Set(["innerHTML", "outerHTML", "srcdoc"]);
const TRUST_BYPASS = new Set([
  "bypassSecurityTrustHtml",
  "bypassSecurityTrustScript",
  "bypassSecurityTrustUrl",
  "bypassSecurityTrustResourceUrl",
  "bypassSecurityTrustStyle",
]);
const SANITISER = /saniti[sz]e|purify|escape|encode/i;

const WINDOW_NAMES = new Set(["window", "self", "globalThis", "top", "parent"]);
const NOT_A_WINDOW = /worker|port|channel|socket|^ws$|source|^sw$|broadcast|peer|connection|stream|emitter/i;

const LOCATION_TARGETS = new Set(["location", "location.href"]);
const REDIRECT_NAME =
  /^(?:redirect(?:_?(?:url|uri|to))?|return(?:_?(?:url|uri|to))?|next(?:_?url)?|continue(?:_?url)?|callback(?:_?url)?|dest(?:ination)?|goto|target(?:_?url)?|forward(?:_?url)?|back(?:_?url)?|success(?:_?url)?|redir)$/i;
const URL_INPUT_MEMBERS = new Set([
  "location.search",
  "location.hash",
  "location.href",
  "location.pathname",
  "document.URL",
  "document.documentURI",
  "document.baseURI",
  "document.referrer",
  "window.name",
]);

const WEAK_ORIGIN_METHODS = new Set(["indexOf", "includes", "startsWith", "endsWith", "match", "search"]);

const NOTE_HTML = "Check whether the value can carry markup that a user or another origin controls.";
const NOTE_CODE = "Check whether the code string can be influenced from outside.";

interface OriginUse {
  seen: boolean;
  strong: boolean;
  weak: boolean;
}

/** Strips a leading window object: window.location.href and location.href are the same place. */
function withoutWindow(name: string): string {
  const dot = name.indexOf(".");
  if (dot > 0 && WINDOW_NAMES.has(name.slice(0, dot))) return name.slice(dot + 1);
  return name.startsWith("document.location") ? name.slice("document.".length) : name;
}

/**
 * Finds places worth a manual look. Nothing here says a flaw exists: each
 * finding is a pointer and a note on what to check.
 */
export class SinkExtractor {
  private readonly collector: Collector;
  private readonly evaluator: Evaluator;

  constructor(collector: Collector, evaluator: Evaluator) {
    this.collector = collector;
    this.evaluator = evaluator;
  }

  assignment(node: AssignmentNode, scope: Scope | null): void {
    if (node.operator !== "=" && node.operator !== "+=") return;
    const left = unwrap(node.left);
    if (left.type === "MemberExpression") {
      const property = staticKeyName(left.property, left.computed);
      if (property !== null && HTML_PROPERTIES.has(property)) {
        if (this.isStatic(node.right, scope)) return;
        this.html(left.property.start, property, node.right);
        return;
      }
      if (property === "onmessage") {
        const owner = lastName(left.object);
        if (owner !== null && WINDOW_NAMES.has(owner)) {
          this.messageListener(left.property.start, "onmessage", node.right, scope, true);
        }
        return;
      }
    } else if (left.type === "Identifier" && left.name === "onmessage") {
      this.messageListener(left.start, "onmessage", node.right, scope, true);
      return;
    }
    const target = dottedName(left);
    if (target !== null && LOCATION_TARGETS.has(withoutWindow(target))) {
      const anchor = left.type === "MemberExpression" ? left.property.start : left.start;
      this.navigation(anchor, withoutWindow(target), node.right, scope);
    }
  }

  call(node: CallNode, scope: Scope | null): void {
    const callee = unwrap(node.callee);
    const name = lastName(callee);
    if (name === null) return;
    const first = node.arguments[0];
    const anchor = callee.type === "MemberExpression" ? callee.property.start : callee.start;

    switch (name) {
      case "eval":
        if (callee.type === "Identifier" || this.isWindow(callee)) {
          if (first !== undefined && !this.isLiteral(first)) {
            this.add(anchor, "code-execution", "eval", "medium", NOTE_CODE);
          }
        }
        return;
      case "execScript":
        if (first !== undefined && !this.isLiteral(first))
          this.add(anchor, "code-execution", "execScript", "medium", NOTE_CODE);
        return;
      case "Function":
        if (callee.type === "Identifier") this.functionConstructor(anchor, node.arguments);
        return;
      case "setTimeout":
      case "setInterval":
        if (first !== undefined && first.type !== "SpreadElement" && this.isStringCode(first)) {
          const literal = this.isLiteral(first);
          this.add(
            anchor,
            "code-execution",
            `${name} with a string`,
            literal ? "low" : "medium",
            literal ? "A fixed string is run as code. Low risk, but worth replacing with a function." : NOTE_CODE,
          );
        }
        return;
      case "write":
      case "writeln":
        if (callee.type === "MemberExpression" && lastName(callee.object) === "document") {
          if (node.arguments.length > 0 && !node.arguments.every((argument) => this.isStatic(argument, scope))) {
            this.add(anchor, "html-injection", `document.${name}`, "medium", NOTE_HTML);
          }
        }
        return;
      case "insertAdjacentHTML": {
        const html = node.arguments[1];
        if (html !== undefined && !this.isStatic(html, scope)) this.html(anchor, name, html);
        return;
      }
      case "createContextualFragment":
        if (first !== undefined && !this.isStatic(first, scope)) this.html(anchor, name, first);
        return;
      case "parseFromString": {
        const type = node.arguments[1];
        if (
          first !== undefined &&
          type !== undefined &&
          type.type === "Literal" &&
          type.value === "text/html" &&
          !this.isStatic(first, scope)
        ) {
          this.add(
            anchor,
            "html-injection",
            "DOMParser.parseFromString",
            "low",
            "Markup is parsed here. Check where the parsed nodes are inserted.",
          );
        }
        return;
      }
      case "html":
        // The jQuery-style setter: one argument that is not a fixed string.
        if (callee.type === "MemberExpression" && node.arguments.length === 1 && first !== undefined) {
          if (!this.isStatic(first, scope) && !this.isFunction(first)) {
            this.add(anchor, "html-injection", ".html()", "low", NOTE_HTML);
          }
        }
        return;
      case "addEventListener":
        if (first !== undefined && first.type === "Literal" && first.value === "message") {
          const handler = node.arguments[1];
          if (handler === undefined || handler.type === "SpreadElement") return;
          let onWindow = callee.type === "Identifier";
          if (callee.type === "MemberExpression") {
            const receiver = lastName(callee.object);
            if (receiver !== null && NOT_A_WINDOW.test(receiver)) return;
            onWindow = receiver !== null && WINDOW_NAMES.has(receiver);
          }
          this.messageListener(anchor, 'addEventListener("message")', handler, scope, onWindow);
        }
        return;
      case "assign":
      case "replace": {
        const target = dottedName(callee);
        if (target === null || first === undefined || first.type === "SpreadElement") return;
        const plain = withoutWindow(target);
        if (plain === "location.assign" || plain === "location.replace") this.navigation(anchor, plain, first, scope);
        return;
      }
      case "open": {
        const target = dottedName(callee);
        if (target !== null && first !== undefined && first.type !== "SpreadElement") {
          if (target === "window.open" || target === "open") this.navigation(anchor, "window.open", first, scope);
        }
        return;
      }
      default:
        if (TRUST_BYPASS.has(name) && first !== undefined && !this.isStatic(first, scope)) {
          this.add(
            anchor,
            "html-injection",
            name,
            "medium",
            "A framework sanitiser is switched off for this value. Check where the value comes from.",
          );
        }
    }
  }

  construct(node: NewNode): void {
    const callee = unwrap(node.callee);
    if (callee.type === "Identifier" && callee.name === "Function")
      this.functionConstructor(callee.start, node.arguments);
  }

  /** dangerouslySetInnerHTML: { __html: value } and innerHTML: value in element property objects. */
  property(node: PropertyNode, scope: Scope | null): void {
    const name = staticKeyName(node.key, node.computed);
    if (name === "dangerouslySetInnerHTML") {
      const value = unwrap(node.value);
      const html = value.type === "ObjectExpression" ? propertyValue(value, "__html") : value;
      if (html !== null && !this.isStatic(html, scope)) this.html(node.key.start, name, html);
      return;
    }
    if (name === "innerHTML" && !this.isStatic(node.value, scope)) {
      const value = unwrap(node.value);
      // Shorthand and pattern properties are reads, not writes.
      if (node.shorthand || (value.type === "Identifier" && value.name === "innerHTML")) return;
      this.add(node.key.start, "html-injection", "innerHTML property", "low", NOTE_HTML);
    }
  }

  private html(anchor: number, sink: string, value: Node): void {
    const current = unwrap(value);
    const calleeName = current.type === "CallExpression" ? lastName(current.callee) : null;
    if (calleeName !== null && SANITISER.test(calleeName)) {
      this.add(
        anchor,
        "html-injection",
        sink,
        "low",
        `The value passes through ${calleeName}(). Check that it does what its name says.`,
      );
      return;
    }
    this.add(anchor, "html-injection", sink, "medium", NOTE_HTML);
  }

  private functionConstructor(anchor: number, args: readonly Node[]): void {
    const body = args[args.length - 1];
    if (body === undefined) return;
    if (this.isLiteral(body)) {
      // new Function("return this")() and similar fixed bodies are a common way to reach the global object.
      return;
    }
    this.add(anchor, "code-execution", "Function constructor", "medium", NOTE_CODE);
  }

  private navigation(anchor: number, sink: string, value: Node, scope: Scope | null): void {
    if (this.isStatic(value, scope)) return;
    const input = this.urlInput(value, scope, 0);
    if (input === null) return;
    if (input.direct) {
      this.add(
        anchor,
        "navigation",
        sink,
        "medium",
        `The target is built from ${input.name}. Check for an open redirect and for script-scheme targets.`,
      );
    } else {
      this.add(
        anchor,
        "navigation",
        sink,
        "low",
        `The target comes from a value named ${input.name}. Check where it is set.`,
      );
    }
  }

  /** Looks for a read of the page address, or a redirect-like name, inside an expression. */
  private urlInput(node: Node, scope: Scope | null, depth: number): { direct: boolean; name: string } | null {
    let direct: string | null = null;
    let named: string | null = null;
    let budget = 300;
    const followed: Array<{ node: Node; scope: Scope }> = [];
    walk(node, {
      enter: (current, parent, key) => {
        if (budget-- <= 0 || direct !== null) return false;
        if (
          current.type === "FunctionExpression" ||
          current.type === "ArrowFunctionExpression" ||
          current.type === "FunctionDeclaration"
        ) {
          return false;
        }
        if (current.type === "MemberExpression") {
          const name = dottedName(current);
          if (name !== null) {
            const plain = withoutWindow(name);
            if (URL_INPUT_MEMBERS.has(plain) || URL_INPUT_MEMBERS.has(name)) {
              direct = plain;
              return false;
            }
            if (plain.endsWith(".searchParams") || plain === "searchParams") direct = "the page query string";
          }
          const property = staticKeyName(current.property, current.computed);
          if (property !== null && REDIRECT_NAME.test(property)) named = property;
        } else if (current.type === "NewExpression") {
          if (lastName(current.callee) === "URLSearchParams") direct = "the page query string";
        } else if (current.type === "Identifier") {
          if (REDIRECT_NAME.test(current.name)) named = current.name;
          const isPropertyName =
            parent !== null && parent.type === "MemberExpression" && key === "property" && !parent.computed;
          if (depth < 2 && !isPropertyName) {
            const resolved = this.evaluator.resolveIdentifier(current.name, scope);
            if (resolved !== null) followed.push(resolved);
          }
        }
        return undefined;
      },
    });
    if (direct !== null) return { direct: true, name: direct };
    for (const next of followed) {
      const result = this.urlInput(next.node, next.scope, depth + 1);
      if (result !== null && result.direct) return result;
    }
    return named !== null ? { direct: false, name: named } : null;
  }

  private messageListener(anchor: number, sink: string, handler: Node, scope: Scope | null, onWindow: boolean): void {
    const body = this.resolveFunction(handler, scope, 0);
    if (body === null) {
      this.add(
        anchor,
        "message-listener",
        sink,
        "low",
        "The handler could not be followed from here. Check that it validates event.origin before it uses event.data.",
      );
      return;
    }
    const use = originUse(body);
    if (!use.seen) {
      this.add(
        anchor,
        "message-listener",
        sink,
        onWindow ? "medium" : "low",
        "The handler never reads event.origin. Check what it does with event.data.",
      );
    } else if (use.weak && !use.strong) {
      this.add(
        anchor,
        "message-listener",
        sink,
        "low",
        "The origin is checked with a substring or pattern match. Check that another origin cannot satisfy it.",
      );
    }
  }

  private resolveFunction(node: Node, scope: Scope | null, depth: number): Node | null {
    const current = unwrap(node);
    if (
      current.type === "FunctionExpression" ||
      current.type === "ArrowFunctionExpression" ||
      current.type === "FunctionDeclaration"
    ) {
      return current;
    }
    if (depth > 3) return null;
    if (current.type === "Identifier") {
      const resolved = this.evaluator.resolveIdentifier(current.name, scope);
      return resolved === null ? null : this.resolveFunction(resolved.node, resolved.scope, depth + 1);
    }
    if (current.type === "CallExpression") {
      // handler.bind(this)
      const callee = unwrap(current.callee);
      if (callee.type === "MemberExpression" && staticKeyName(callee.property, callee.computed) === "bind") {
        return this.resolveFunction(callee.object, scope, depth + 1);
      }
    }
    return null;
  }

  private isWindow(callee: Node): boolean {
    if (callee.type !== "MemberExpression") return false;
    const owner = lastName(callee.object);
    return owner !== null && WINDOW_NAMES.has(owner);
  }

  private isLiteral(node: Node): boolean {
    const current = unwrap(node);
    return (
      (current.type === "Literal" && typeof current.value === "string") ||
      (current.type === "TemplateLiteral" && current.expressions.length === 0)
    );
  }

  private isFunction(node: Node): boolean {
    const current = unwrap(node);
    return current.type === "FunctionExpression" || current.type === "ArrowFunctionExpression";
  }

  /** A string by its syntax: a literal, a template or a concatenation. Identifiers are assumed to be functions. */
  private isStringCode(node: Node): boolean {
    const current = unwrap(node);
    return (
      (current.type === "Literal" && typeof current.value === "string") ||
      current.type === "TemplateLiteral" ||
      (current.type === "BinaryExpression" && current.operator === "+")
    );
  }

  /** True when the value is fully known from the code, so nothing from outside can reach it. */
  private isStatic(node: Node, scope: Scope | null): boolean {
    if (node.type === "SpreadElement") return false;
    const current = unwrap(node);
    if (current.type === "Literal") return true;
    if (current.type === "Identifier" && current.name === "undefined") return true;
    if (current.type === "UnaryExpression" && current.operator === "void") return true;
    if (
      current.type === "TemplateLiteral" ||
      current.type === "BinaryExpression" ||
      current.type === "Identifier" ||
      current.type === "MemberExpression"
    ) {
      return isComplete(this.evaluator.evaluate(current, scope));
    }
    return false;
  }

  private add(anchor: number, kind: SinkKind, sink: string, confidence: Confidence, note: string): void {
    this.collector.sink(anchor, { kind, sink, confidence, note });
  }
}

/** How a handler uses the origin of the message, if at all. */
function originUse(handler: Node): OriginUse {
  const use: OriginUse = { seen: false, strong: false, weak: false };
  walk(handler, {
    enter(node, parent, _key, ancestors) {
      if (node.type === "Property" && parent !== null && parent.type === "ObjectPattern") {
        // ({ origin, data }) => ...
        if (staticKeyName(node.key, node.computed) === "origin") {
          use.seen = true;
          use.strong = true;
        }
        return;
      }
      if (node.type !== "MemberExpression") return;
      if (staticKeyName(node.property, node.computed) !== "origin") return;
      use.seen = true;
      if (parent === null) return;
      if (parent.type === "MemberExpression" && parent.object === node) {
        const method = staticKeyName(parent.property, parent.computed);
        const call = ancestors[ancestors.length - 2];
        if (
          method !== null &&
          WEAK_ORIGIN_METHODS.has(method) &&
          call !== undefined &&
          call.type === "CallExpression"
        ) {
          use.weak = true;
          return;
        }
      }
      if (parent.type === "CallExpression" && parent.arguments.includes(node)) {
        const method = lastName(parent.callee);
        if (method === "test" || method === "match" || method === "exec") {
          use.weak = true;
          return;
        }
      }
      use.strong = true;
    },
  });
  return use;
}
