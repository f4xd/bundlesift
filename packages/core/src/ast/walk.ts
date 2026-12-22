import type { AnyNode } from "acorn";

export type Node = AnyNode;

/** Child properties per node type, in source order. */
const VISITOR_KEYS: Record<string, readonly string[]> = {
  Program: ["body"],
  ExpressionStatement: ["expression"],
  BlockStatement: ["body"],
  StaticBlock: ["body"],
  EmptyStatement: [],
  DebuggerStatement: [],
  WithStatement: ["object", "body"],
  ReturnStatement: ["argument"],
  LabeledStatement: ["body"],
  BreakStatement: [],
  ContinueStatement: [],
  IfStatement: ["test", "consequent", "alternate"],
  SwitchStatement: ["discriminant", "cases"],
  SwitchCase: ["test", "consequent"],
  ThrowStatement: ["argument"],
  TryStatement: ["block", "handler", "finalizer"],
  CatchClause: ["param", "body"],
  WhileStatement: ["test", "body"],
  DoWhileStatement: ["body", "test"],
  ForStatement: ["init", "test", "update", "body"],
  ForInStatement: ["left", "right", "body"],
  ForOfStatement: ["left", "right", "body"],
  FunctionDeclaration: ["id", "params", "body"],
  FunctionExpression: ["id", "params", "body"],
  ArrowFunctionExpression: ["params", "body"],
  VariableDeclaration: ["declarations"],
  VariableDeclarator: ["id", "init"],
  ThisExpression: [],
  Super: [],
  ArrayExpression: ["elements"],
  ObjectExpression: ["properties"],
  Property: ["key", "value"],
  UnaryExpression: ["argument"],
  UpdateExpression: ["argument"],
  BinaryExpression: ["left", "right"],
  LogicalExpression: ["left", "right"],
  AssignmentExpression: ["left", "right"],
  MemberExpression: ["object", "property"],
  ConditionalExpression: ["test", "consequent", "alternate"],
  CallExpression: ["callee", "arguments"],
  NewExpression: ["callee", "arguments"],
  SequenceExpression: ["expressions"],
  SpreadElement: ["argument"],
  RestElement: ["argument"],
  YieldExpression: ["argument"],
  AwaitExpression: ["argument"],
  TemplateLiteral: ["quasis", "expressions"],
  TaggedTemplateExpression: ["tag", "quasi"],
  TemplateElement: [],
  ObjectPattern: ["properties"],
  ArrayPattern: ["elements"],
  AssignmentPattern: ["left", "right"],
  ClassDeclaration: ["id", "superClass", "body"],
  ClassExpression: ["id", "superClass", "body"],
  ClassBody: ["body"],
  MethodDefinition: ["key", "value"],
  PropertyDefinition: ["key", "value"],
  MetaProperty: [],
  ImportDeclaration: ["source"],
  ImportSpecifier: [],
  ImportDefaultSpecifier: [],
  ImportNamespaceSpecifier: [],
  ImportAttribute: [],
  ExportNamedDeclaration: ["declaration", "source"],
  ExportSpecifier: [],
  ExportDefaultDeclaration: ["declaration"],
  ExportAllDeclaration: ["source"],
  ChainExpression: ["expression"],
  ImportExpression: ["source", "options"],
  ParenthesizedExpression: ["expression"],
  Identifier: [],
  PrivateIdentifier: [],
  Literal: [],
};

const SKIPPED_FALLBACK_KEYS = new Set(["type", "start", "end", "loc", "range"]);

function isNode(value: unknown): value is Node {
  return typeof value === "object" && value !== null && typeof (value as { type?: unknown }).type === "string";
}

function childKeys(node: Node): readonly string[] {
  const known = VISITOR_KEYS[node.type];
  if (known !== undefined) return known;
  // A node type this table does not know (a newer syntax, for example): walk whatever looks like a child.
  return Object.keys(node).filter((key) => !SKIPPED_FALLBACK_KEYS.has(key));
}

export interface Visitor {
  /**
   * Called before the children. The ancestors list ends with the parent. Return false to skip the children.
   */
  enter(node: Node, parent: Node | null, key: string, ancestors: readonly Node[]): boolean | void;
  leave?(node: Node): void;
}

/**
 * Depth-first walk with an explicit stack, so that deeply nested code (long
 * concatenations, long else-if chains) cannot overflow the call stack.
 */
export function walk(root: Node, visitor: Visitor, skipTypes?: ReadonlySet<string>): void {
  const stack: Node[] = [root];
  const keys: string[] = [""];
  const entered: boolean[] = [false];
  const ancestors: Node[] = [];

  while (stack.length > 0) {
    const top = stack.length - 1;
    const node = stack[top] as Node;
    if (entered[top] === true) {
      stack.pop();
      keys.pop();
      entered.pop();
      ancestors.pop();
      if (visitor.leave !== undefined) visitor.leave(node);
      continue;
    }
    entered[top] = true;
    const parent = ancestors.length > 0 ? (ancestors[ancestors.length - 1] as Node) : null;
    const descend = visitor.enter(node, parent, keys[top] as string, ancestors);
    ancestors.push(node);
    if (descend === false) continue;

    const record = node as unknown as Record<string, unknown>;
    const names = childKeys(node);
    for (let k = names.length - 1; k >= 0; k--) {
      const key = names[k] as string;
      const value = record[key];
      if (Array.isArray(value)) {
        for (let i = value.length - 1; i >= 0; i--) {
          const child: unknown = value[i];
          if (isNode(child) && !(skipTypes !== undefined && skipTypes.has(child.type))) {
            stack.push(child);
            keys.push(key);
            entered.push(false);
          }
        }
      } else if (isNode(value) && !(skipTypes !== undefined && skipTypes.has(value.type))) {
        stack.push(value);
        keys.push(key);
        entered.push(false);
      }
    }
  }
}

/** Marks the extractors leave on nodes. Kept off the acorn types. */
export interface NodeMarks {
  /** Scope opened by this node. */
  $scope?: unknown;
  /** This string was read as part of a larger static string. */
  $consumed?: true;
  /** This concatenation holds no string. */
  $plain?: true;
  /** A call site already reported this expression (a request address, or a request body). */
  $address?: true;
  /** This object literal was already reported as configuration or flags. */
  $reported?: true;
}

export function marks(node: object): NodeMarks {
  return node;
}

/** Name of a property key or member property when it is static. */
export function staticKeyName(key: Node, computed: boolean): string | null {
  if (!computed && key.type === "Identifier") return key.name;
  if (key.type === "Literal" && (typeof key.value === "string" || typeof key.value === "number")) {
    return String(key.value);
  }
  if (!computed && key.type === "PrivateIdentifier") return key.name;
  return null;
}

/** Strips wrappers that do not change the value. */
export function unwrap(node: Node): Node {
  let current = node;
  for (;;) {
    if (current.type === "ChainExpression" || current.type === "ParenthesizedExpression") {
      current = current.expression;
    } else if (current.type === "AwaitExpression") {
      current = current.argument;
    } else if (current.type === "SequenceExpression" && current.expressions.length > 0) {
      current = current.expressions[current.expressions.length - 1] as Node;
    } else {
      return current;
    }
  }
}

/** Dotted name of a callee or member chain, for example "window.location.assign". Null when not static. */
export function dottedName(node: Node, maxParts: number = 6): string | null {
  const parts: string[] = [];
  let current = unwrap(node);
  for (let guard = 0; guard < maxParts; guard++) {
    if (current.type === "Identifier") {
      parts.push(current.name);
      return parts.reverse().join(".");
    }
    if (current.type === "ThisExpression") {
      parts.push("this");
      return parts.reverse().join(".");
    }
    if (current.type === "MemberExpression") {
      const name = staticKeyName(current.property, current.computed);
      if (name === null) return null;
      parts.push(name);
      current = unwrap(current.object);
      continue;
    }
    if (current.type === "MetaProperty") {
      parts.push(`${current.meta.name}.${current.property.name}`);
      return parts.reverse().join(".");
    }
    return null;
  }
  return null;
}

/** Last name of a callee: "post" for a.b.post, "get" for get. */
export function lastName(node: Node): string | null {
  const current = unwrap(node);
  if (current.type === "Identifier") return current.name;
  if (current.type === "MemberExpression") return staticKeyName(current.property, current.computed);
  return null;
}

/** Value node of a named property of an object literal. The last one wins, as at run time. */
export function propertyValue(object: Node, name: string): Node | null {
  if (object.type !== "ObjectExpression") return null;
  let found: Node | null = null;
  for (const property of object.properties) {
    if (property.type !== "Property") continue;
    if (staticKeyName(property.key, property.computed) === name) found = property.value;
  }
  return found;
}

/** Reads true, false, !0 and !1. */
export function booleanValue(node: Node): boolean | null {
  if (node.type === "Literal" && typeof node.value === "boolean") return node.value;
  if (node.type === "UnaryExpression" && node.operator === "!" && node.argument.type === "Literal") {
    const value = node.argument.value;
    if (typeof value === "number") return value === 0;
    if (typeof value === "boolean") return !value;
  }
  return null;
}
