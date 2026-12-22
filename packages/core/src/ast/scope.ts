import { marks, walk, type Node } from "./walk.ts";

export type BindingKind = "var" | "let" | "const" | "function" | "param" | "class" | "import" | "catch";

export interface Binding {
  kind: BindingKind;
  /** Initialiser, or the function itself. Null when the code does not show a value. */
  init: Node | null;
  /** The scope the initialiser was written in. */
  scope: Scope;
  /** Assignments after the declaration. */
  writes: number;
  /** Right-hand side of the first plain assignment, for variables declared without a value. */
  assigned: Node | null;
  assignedScope: Scope | null;
}

export class Scope {
  readonly parent: Scope | null;
  readonly isFunction: boolean;
  private bindings: Map<string, Binding> | null = null;

  constructor(parent: Scope | null, isFunction: boolean) {
    this.parent = parent;
    this.isFunction = isFunction;
  }

  declare(name: string, kind: BindingKind, init: Node | null, initScope: Scope): void {
    if (this.bindings === null) this.bindings = new Map();
    const existing = this.bindings.get(name);
    if (existing !== undefined) {
      // Declared twice: the value depends on run-time order, so treat it as unknown.
      existing.writes += 1;
      return;
    }
    this.bindings.set(name, { kind, init, scope: initScope, writes: 0, assigned: null, assignedScope: null });
  }

  lookup(name: string): Binding | undefined {
    const own = this.bindings?.get(name);
    if (own !== undefined) return own;
    for (let scope = this.parent; scope !== null; scope = scope.parent) {
      const binding = scope.bindings?.get(name);
      if (binding !== undefined) return binding;
    }
    return undefined;
  }

  functionScope(): Scope {
    if (this.isFunction || this.parent === null) return this;
    let scope = this.parent;
    while (!scope.isFunction && scope.parent !== null) scope = scope.parent;
    return scope;
  }
}

/** The value expression of a binding that is assigned exactly once, or null. */
export function constantValue(binding: Binding): { node: Node; scope: Scope } | null {
  if (binding.kind === "param" || binding.kind === "catch" || binding.kind === "import") return null;
  if (binding.writes === 0 && binding.init !== null) return { node: binding.init, scope: binding.scope };
  if (binding.writes === 1 && binding.init === null && binding.assigned !== null && binding.assignedScope !== null) {
    return { node: binding.assigned, scope: binding.assignedScope };
  }
  return null;
}

function patternNames(pattern: Node | null, out: string[]): void {
  if (pattern === null) return;
  switch (pattern.type) {
    case "Identifier":
      out.push(pattern.name);
      break;
    case "ObjectPattern":
      for (const property of pattern.properties) {
        patternNames(property.type === "RestElement" ? property.argument : property.value, out);
      }
      break;
    case "ArrayPattern":
      for (const element of pattern.elements) patternNames(element, out);
      break;
    case "RestElement":
      patternNames(pattern.argument, out);
      break;
    case "AssignmentPattern":
      patternNames(pattern.left, out);
      break;
    default:
      break;
  }
}

function isLexicalDeclaration(node: Node): boolean {
  return (
    (node.type === "VariableDeclaration" && node.kind !== "var") ||
    node.type === "ClassDeclaration" ||
    node.type === "FunctionDeclaration"
  );
}

interface PendingWrite {
  name: string;
  scope: Scope;
  value: Node | null;
}

function isFunctionNode(node: Node | null): boolean {
  return (
    node !== null &&
    (node.type === "FunctionDeclaration" ||
      node.type === "FunctionExpression" ||
      node.type === "ArrowFunctionExpression")
  );
}

/**
 * Builds lexical scopes and attaches them to the nodes that open them. The
 * result supports one question: which expression, if any, is the single value
 * of this name here. It is a best effort: "with", "eval" and assignments
 * through aliases are not modelled.
 */
export function buildScopes(program: Node): Scope {
  const root = new Scope(null, true);
  const stack: Scope[] = [root];
  const opened: Node[] = [];
  const writes: PendingWrite[] = [];

  const current = (): Scope => stack[stack.length - 1] as Scope;
  const open = (node: Node, scope: Scope): void => {
    marks(node).$scope = scope;
    stack.push(scope);
    opened.push(node);
  };
  const recordWrites = (target: Node, value: Node | null): void => {
    if (target.type === "Identifier") {
      writes.push({ name: target.name, scope: current(), value });
      return;
    }
    const names: string[] = [];
    patternNames(target, names);
    for (const name of names) writes.push({ name, scope: current(), value: null });
  };

  marks(program).$scope = root;

  walk(program, {
    enter(node, parent) {
      switch (node.type) {
        case "FunctionDeclaration":
        case "FunctionExpression":
        case "ArrowFunctionExpression": {
          if (node.type === "FunctionDeclaration" && node.id !== null) {
            current().declare(node.id.name, "function", node, current());
          }
          const scope = new Scope(current(), true);
          if (node.type === "FunctionExpression" && node.id != null) {
            scope.declare(node.id.name, "function", node, scope);
          }
          const names: string[] = [];
          for (const param of node.params) patternNames(param, names);
          for (const name of names) scope.declare(name, "param", null, scope);
          open(node, scope);
          break;
        }
        case "StaticBlock":
          open(node, new Scope(current(), true));
          break;
        case "BlockStatement":
          if (!isFunctionNode(parent) && node.body.some(isLexicalDeclaration)) {
            open(node, new Scope(current(), false));
          }
          break;
        case "ForStatement":
          if (node.init != null && node.init.type === "VariableDeclaration" && node.init.kind !== "var") {
            open(node, new Scope(current(), false));
          }
          break;
        case "ForInStatement":
        case "ForOfStatement":
          if (node.left.type === "VariableDeclaration") {
            if (node.left.kind !== "var") open(node, new Scope(current(), false));
          } else {
            recordWrites(node.left, null);
          }
          break;
        case "SwitchStatement":
          if (node.cases.some((switchCase) => switchCase.consequent.some(isLexicalDeclaration))) {
            open(node, new Scope(current(), false));
          }
          break;
        case "CatchClause": {
          const scope = new Scope(current(), false);
          const names: string[] = [];
          patternNames(node.param ?? null, names);
          for (const name of names) scope.declare(name, "catch", null, scope);
          open(node, scope);
          break;
        }
        case "VariableDeclaration": {
          const here = current();
          const target = node.kind === "var" ? here.functionScope() : here;
          const kind: BindingKind = node.kind === "var" ? "var" : node.kind === "let" ? "let" : "const";
          const loopVariable =
            parent !== null &&
            (parent.type === "ForInStatement" || parent.type === "ForOfStatement") &&
            parent.left === node;
          for (const declarator of node.declarations) {
            if (declarator.id.type === "Identifier" && !loopVariable) {
              target.declare(declarator.id.name, kind, declarator.init ?? null, here);
            } else {
              const names: string[] = [];
              patternNames(declarator.id, names);
              // Destructured and loop variables get their value at run time.
              for (const name of names) target.declare(name, "param", null, here);
            }
          }
          break;
        }
        case "ClassDeclaration":
          if (node.id !== null) current().declare(node.id.name, "class", null, current());
          break;
        case "ImportDeclaration":
          for (const specifier of node.specifiers) {
            current().declare(specifier.local.name, "import", null, current());
          }
          break;
        case "AssignmentExpression":
          recordWrites(node.left, node.operator === "=" ? node.right : null);
          break;
        case "UpdateExpression":
          recordWrites(node.argument, null);
          break;
        default:
          break;
      }
    },
    leave(node) {
      if (opened.length > 0 && opened[opened.length - 1] === node) {
        opened.pop();
        stack.pop();
      }
    },
  });

  for (const write of writes) {
    const binding = write.scope.lookup(write.name);
    if (binding === undefined) continue;
    binding.writes += 1;
    if (binding.writes === 1 && write.value !== null) {
      binding.assigned = write.value;
      binding.assignedScope = write.scope;
    } else {
      binding.assigned = null;
      binding.assignedScope = null;
    }
  }

  return root;
}

export function scopeOf(node: Node): Scope | null {
  const scope = marks(node).$scope;
  return scope instanceof Scope ? scope : null;
}
