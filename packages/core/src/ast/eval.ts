import { constantValue, type Scope } from "./scope.ts";
import { marks, staticKeyName, unwrap, type Node } from "./walk.ts";

/** A part of a string that is only known at run time. */
export interface Hole {
  hole: string;
}

export type Part = string | Hole;

/** A string as far as it can be read without running the code. */
export interface StaticString {
  parts: Part[];
}

const MAX_DEPTH = 12;
const MAX_LENGTH = 1 << 20;

export function isHole(part: Part): part is Hole {
  return typeof part !== "string";
}

export function isComplete(value: StaticString): boolean {
  return value.parts.every((part) => typeof part === "string");
}

export function hasText(value: StaticString): boolean {
  return value.parts.some((part) => typeof part === "string" && part.length > 0);
}

/** Text of the string with each hole shown as {name}, or as the caller prefers. */
export function render(value: StaticString, hole: (name: string) => string = (name) => `{${name}}`): string {
  let out = "";
  for (const part of value.parts) out += typeof part === "string" ? part : hole(part.hole);
  return out;
}

export function staticTexts(value: StaticString): string[] {
  return value.parts.filter((part): part is string => typeof part === "string");
}

function normalise(parts: Part[]): StaticString {
  const out: Part[] = [];
  let length = 0;
  for (const part of parts) {
    if (typeof part === "string") {
      if (part.length === 0) continue;
      length += part.length;
      if (length > MAX_LENGTH) return { parts: [{ hole: "param" }] };
      const last = out[out.length - 1];
      if (typeof last === "string") out[out.length - 1] = last + part;
      else out.push(part);
    } else {
      out.push(part);
    }
  }
  return { parts: out };
}

function cleanHoleName(name: string): string {
  const cleaned = name.replace(/[^A-Za-z0-9_$.-]/g, "").slice(0, 40);
  return cleaned.length > 0 ? cleaned : "param";
}

const WRAPPER_FUNCTIONS = new Set([
  "encodeURIComponent",
  "encodeURI",
  "decodeURIComponent",
  "decodeURI",
  "escape",
  "unescape",
  "String",
  "Number",
  "parseInt",
]);

const PASS_THROUGH_METHODS = new Set(["toString", "trim", "trimStart", "trimEnd", "valueOf", "normalize"]);

/** A readable name for a value that is not static: the property or variable it comes from. */
export function holeName(node: Node, depth: number = 0): string {
  if (depth > 8) return "param";
  const current = unwrap(node);
  switch (current.type) {
    case "Identifier":
      // One- and two-letter names are almost always minifier output and carry no meaning.
      return current.name.length >= 3 ? cleanHoleName(current.name) : "param";
    case "MemberExpression": {
      const name = staticKeyName(current.property, current.computed);
      if (name !== null && name.length >= 2 && !/^\d+$/.test(name)) return cleanHoleName(name);
      return current.computed ? holeName(current.object, depth + 1) : "param";
    }
    case "CallExpression": {
      const callee = unwrap(current.callee);
      const first = current.arguments[0];
      if (callee.type === "Identifier" && WRAPPER_FUNCTIONS.has(callee.name) && first !== undefined) {
        return holeName(first, depth + 1);
      }
      if (callee.type === "MemberExpression") {
        const method = staticKeyName(callee.property, callee.computed);
        if (method !== null && PASS_THROUGH_METHODS.has(method)) return holeName(callee.object, depth + 1);
      }
      return "param";
    }
    case "TemplateLiteral":
      return current.expressions.length === 1 && current.expressions[0] !== undefined
        ? holeName(current.expressions[0], depth + 1)
        : "param";
    default:
      return "param";
  }
}

function isPlus(node: Node): boolean {
  return node.type === "BinaryExpression" && node.operator === "+";
}

function concatObject(node: Node): Node | null {
  if (node.type !== "CallExpression") return null;
  const callee = unwrap(node.callee);
  if (callee.type !== "MemberExpression") return null;
  if (staticKeyName(callee.property, callee.computed) !== "concat") return null;
  return callee.object;
}

/**
 * True when the expression is a string by its syntax: a string literal, a
 * template literal, or a concatenation that has one of those in it.
 */
export function isStringSyntax(node: Node, depth: number = 0): boolean {
  if (depth > 6) return false;
  const current = unwrap(node);
  if (current.type === "Literal") return typeof current.value === "string";
  if (current.type === "TemplateLiteral") return true;
  if (isPlus(current)) {
    if (marks(current).$plain === true) return false;
    const spine: Node[] = [];
    let cursor: Node = current;
    let found = false;
    while (cursor.type === "BinaryExpression" && cursor.operator === "+") {
      spine.push(cursor);
      if (isStringSyntax(cursor.right, depth + 1)) {
        found = true;
        break;
      }
      cursor = unwrap(cursor.left);
    }
    if (!found && isStringSyntax(cursor, depth + 1)) found = true;
    if (!found) for (const plain of spine) marks(plain).$plain = true;
    return found;
  }
  const object = concatObject(current);
  if (object !== null) return isStringSyntax(object, depth + 1);
  return false;
}

interface ObjectRef {
  node: Node;
  scope: Scope | null;
}

export class Evaluator {
  private readonly visiting = new Set<Node>();

  /**
   * Reads an expression as a string. With mark set, the string nodes that were
   * read directly (not through a variable) are flagged, so that the walk does
   * not report them a second time on their own.
   */
  evaluate(node: Node, scope: Scope | null, mark: boolean = false): StaticString {
    return normalise(this.parts(node, scope, 0, mark));
  }

  /** The object literal an expression stands for, when that is static. */
  resolveObject(node: Node, scope: Scope | null, depth: number = 0): ObjectRef | null {
    if (depth > MAX_DEPTH) return null;
    const current = unwrap(node);
    if (current.type === "ObjectExpression") return { node: current, scope };
    if (current.type === "Identifier") {
      const resolved = this.resolveIdentifier(current.name, scope);
      if (resolved === null || this.visiting.has(resolved.node)) return null;
      this.visiting.add(resolved.node);
      try {
        return this.resolveObject(resolved.node, resolved.scope, depth + 1);
      } finally {
        this.visiting.delete(resolved.node);
      }
    }
    if (current.type === "MemberExpression") {
      const name = staticKeyName(current.property, current.computed);
      if (name === null) return null;
      const owner = this.resolveObject(current.object, scope, depth + 1);
      if (owner === null) return null;
      const value = findProperty(owner.node, name);
      return value === null ? null : this.resolveObject(value, owner.scope, depth + 1);
    }
    return null;
  }

  /** The single value expression of a name, when the code assigns it once. */
  resolveIdentifier(name: string, scope: Scope | null): { node: Node; scope: Scope } | null {
    if (scope === null) return null;
    const binding = scope.lookup(name);
    return binding === undefined ? null : constantValue(binding);
  }

  private parts(node: Node, scope: Scope | null, depth: number, mark: boolean): Part[] {
    if (depth > MAX_DEPTH) return [{ hole: "param" }];
    const current = unwrap(node);
    switch (current.type) {
      case "Literal": {
        const value = current.value;
        if (typeof value === "string") {
          if (mark) marks(current).$consumed = true;
          return [value];
        }
        if (typeof value === "number" || typeof value === "boolean") return [String(value)];
        return [{ hole: "param" }];
      }
      case "TemplateLiteral": {
        if (mark) marks(current).$consumed = true;
        const out: Part[] = [];
        for (let i = 0; i < current.quasis.length; i++) {
          const quasi = current.quasis[i];
          if (quasi !== undefined) out.push(quasi.value.cooked ?? quasi.value.raw);
          const expression = current.expressions[i];
          if (expression !== undefined) out.push(...this.parts(expression, scope, depth + 1, mark));
        }
        return out;
      }
      case "BinaryExpression": {
        if (current.operator !== "+") return [{ hole: "param" }];
        // Left-nested chains can be thousands of terms long: unroll them instead of recursing.
        const operands: Node[] = [];
        let cursor: Node = current;
        while (cursor.type === "BinaryExpression" && cursor.operator === "+") {
          if (mark) marks(cursor).$consumed = true;
          operands.push(cursor.right);
          cursor = unwrap(cursor.left);
        }
        operands.push(cursor);
        const out: Part[] = [];
        for (let i = operands.length - 1; i >= 0; i--) {
          out.push(...this.parts(operands[i] as Node, scope, depth + 1, mark));
        }
        return out;
      }
      case "CallExpression":
        return this.callParts(current, scope, depth, mark);
      case "Identifier": {
        const resolved = this.resolveIdentifier(current.name, scope);
        if (resolved === null || this.visiting.has(resolved.node)) return [{ hole: holeName(current) }];
        const target = unwrap(resolved.node);
        if (
          target.type === "FunctionDeclaration" ||
          target.type === "FunctionExpression" ||
          target.type === "ArrowFunctionExpression" ||
          target.type === "ObjectExpression" ||
          target.type === "ArrayExpression" ||
          target.type === "NewExpression"
        ) {
          return [{ hole: holeName(current) }];
        }
        this.visiting.add(resolved.node);
        try {
          const value = this.parts(resolved.node, resolved.scope, depth + 1, false);
          // A value that resolves to nothing readable keeps the name it had at the use site.
          return value.length === 1 && isHole(value[0] as Part) && (value[0] as Hole).hole === "param"
            ? [{ hole: holeName(current) }]
            : value;
        } finally {
          this.visiting.delete(resolved.node);
        }
      }
      case "MemberExpression": {
        const name = staticKeyName(current.property, current.computed);
        if (name !== null) {
          const owner = this.resolveObject(current.object, scope, depth + 1);
          if (owner !== null) {
            const value = findProperty(owner.node, name);
            if (value !== null && !this.visiting.has(value)) {
              this.visiting.add(value);
              try {
                return this.parts(value, owner.scope, depth + 1, false);
              } finally {
                this.visiting.delete(value);
              }
            }
          }
        }
        return [{ hole: holeName(current) }];
      }
      case "LogicalExpression": {
        // a || "fallback": the fallback is what the code shows.
        if (current.operator === "&&") return this.parts(current.right, scope, depth + 1, false);
        const left = normalise(this.parts(current.left, scope, depth + 1, false));
        if (isComplete(left) && hasText(left)) return left.parts;
        const right = normalise(this.parts(current.right, scope, depth + 1, false));
        return hasText(right) ? right.parts : [{ hole: holeName(current.left) }];
      }
      case "AssignmentExpression":
        return current.operator === "=" ? this.parts(current.right, scope, depth + 1, false) : [{ hole: "param" }];
      default:
        return [{ hole: holeName(current) }];
    }
  }

  private callParts(
    call: Extract<Node, { type: "CallExpression" }>,
    scope: Scope | null,
    depth: number,
    mark: boolean,
  ): Part[] {
    const callee = unwrap(call.callee);
    const first = call.arguments[0];
    if (callee.type === "Identifier" && WRAPPER_FUNCTIONS.has(callee.name) && first !== undefined) {
      if (first.type === "SpreadElement") return [{ hole: "param" }];
      const inner = normalise(this.parts(first, scope, depth + 1, false));
      if (isComplete(inner)) {
        const text = render(inner);
        if (callee.name === "encodeURIComponent") return [safeEncode(text, true)];
        if (callee.name === "encodeURI") return [safeEncode(text, false)];
        return [text];
      }
      return inner.parts.length === 1 ? inner.parts : [{ hole: holeName(first) }];
    }
    if (callee.type !== "MemberExpression") return [{ hole: "param" }];
    const method = staticKeyName(callee.property, callee.computed);
    if (method === "concat" && isStringSyntax(callee.object)) {
      if (mark) marks(call).$consumed = true;
      const out = this.parts(callee.object, scope, depth + 1, mark);
      for (const argument of call.arguments) {
        if (argument.type === "SpreadElement") out.push({ hole: "param" });
        else out.push(...this.parts(argument, scope, depth + 1, mark));
      }
      return out;
    }
    if (method === "join" && call.arguments.length <= 1) {
      const array = unwrap(callee.object);
      const separatorNode = call.arguments[0];
      if (array.type === "ArrayExpression" && array.elements.length > 0 && array.elements.length <= 64) {
        let separator = ",";
        if (separatorNode !== undefined) {
          if (separatorNode.type !== "Literal" || typeof separatorNode.value !== "string") return [{ hole: "param" }];
          separator = separatorNode.value;
        }
        const out: Part[] = [];
        array.elements.forEach((element, index) => {
          if (index > 0) out.push(separator);
          if (element === null || element.type === "SpreadElement") out.push({ hole: "param" });
          else out.push(...this.parts(element, scope, depth + 1, false));
        });
        return out;
      }
    }
    if (method !== null && PASS_THROUGH_METHODS.has(method) && call.arguments.length === 0) {
      return this.parts(callee.object, scope, depth + 1, false);
    }
    return [{ hole: holeName(call) }];
  }
}

function safeEncode(text: string, component: boolean): string {
  try {
    return component ? encodeURIComponent(text) : encodeURI(text);
  } catch {
    return text;
  }
}

function findProperty(object: Node, name: string): Node | null {
  if (object.type !== "ObjectExpression") return null;
  let found: Node | null = null;
  for (const property of object.properties) {
    if (property.type === "Property" && staticKeyName(property.key, property.computed) === name) {
      found = property.value;
    }
  }
  return found;
}
