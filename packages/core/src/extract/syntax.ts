import { Evaluator, isStringSyntax } from "../ast/eval.ts";
import { buildScopes, scopeOf, type Scope } from "../ast/scope.ts";
import { lastName, marks, staticKeyName, unwrap, walk, type Node } from "../ast/walk.ts";
import { scanCloudObject } from "./cloud.ts";
import type { Collector } from "./collector.ts";
import { ConfigExtractor } from "./config.ts";
import { scanCompiledDocument, scanOperationObject } from "./graphql.ts";
import { scanString, type StringContext } from "./literals.ts";
import { RequestExtractor } from "./requests.ts";
import { SinkExtractor } from "./sinks.ts";

/** Leaves that no extractor looks at on their own. Skipping them makes the walk noticeably shorter. */
const SKIPPED = new Set([
  "Identifier",
  "PrivateIdentifier",
  "TemplateElement",
  "EmptyStatement",
  "DebuggerStatement",
  "ThisExpression",
  "Super",
  "MetaProperty",
  "BreakStatement",
  "ContinueStatement",
]);

/** Works out what the code around a string says about it: the name it is assigned to, or the call it is passed to. */
function contextOf(node: Node, ancestors: readonly Node[]): StringContext {
  const context: StringContext = { key: null, callee: null, tag: null, addressTaken: marks(node).$address === true };
  let child: Node = node;
  for (let i = ancestors.length - 1, hops = 0; i >= 0 && hops < 5; i--, hops++) {
    const parent = ancestors[i] as Node;
    switch (parent.type) {
      case "Property":
        if (parent.value === child) context.key = staticKeyName(parent.key, parent.computed);
        return context;
      case "PropertyDefinition":
        if (parent.value === child) context.key = staticKeyName(parent.key, parent.computed);
        return context;
      case "VariableDeclarator":
        if (parent.init === child && parent.id.type === "Identifier") context.key = parent.id.name;
        return context;
      case "AssignmentExpression":
        if (parent.right === child) context.key = lastName(parent.left);
        return context;
      case "AssignmentPattern":
        if (parent.right === child && parent.left.type === "Identifier") context.key = parent.left.name;
        return context;
      case "CallExpression":
      case "NewExpression":
        if (parent.callee !== child) context.callee = lastName(parent.callee);
        return context;
      case "TaggedTemplateExpression":
        if (parent.quasi === child) context.tag = lastName(parent.tag);
        return context;
      case "ArrayExpression":
      case "ConditionalExpression":
      case "LogicalExpression":
      case "SequenceExpression":
      case "ParenthesizedExpression":
      case "AwaitExpression":
      case "ChainExpression":
        child = parent;
        continue;
      default:
        return context;
    }
  }
  return context;
}

/** The name an object literal is assigned to, when the code shows one. */
function nameOf(node: Node, parent: Node | null): string | null {
  if (parent === null) return null;
  switch (parent.type) {
    case "Property":
      return parent.value === node ? staticKeyName(parent.key, parent.computed) : null;
    case "VariableDeclarator":
      return parent.init === node && parent.id.type === "Identifier" ? parent.id.name : null;
    case "AssignmentExpression":
      return parent.right === node ? lastName(parent.left) : null;
    case "ExportDefaultDeclaration":
      return "default";
    default:
      return null;
  }
}

function isConcatCall(node: Extract<Node, { type: "CallExpression" }>): boolean {
  const callee = unwrap(node.callee);
  return (
    callee.type === "MemberExpression" &&
    staticKeyName(callee.property, callee.computed) === "concat" &&
    isStringSyntax(callee.object)
  );
}

/** Walks a syntax tree once and feeds every extractor. */
export function extractFromSyntax(collector: Collector, source: string, program: Node): void {
  buildScopes(program);
  const evaluator = new Evaluator();
  const requests = new RequestExtractor(collector, evaluator);
  const config = new ConfigExtractor(collector, evaluator);
  const sinks = new SinkExtractor(collector, evaluator);

  const scopes: Scope[] = [];
  const openers: Node[] = [];
  const scope = (): Scope | null => (scopes.length > 0 ? (scopes[scopes.length - 1] as Scope) : null);

  const stringRoot = (node: Node, ancestors: readonly Node[]): void => {
    const value = evaluator.evaluate(node, scope(), true);
    scanString(collector, source, value, node.start, node.end, contextOf(node, ancestors));
  };

  walk(
    program,
    {
      enter(node, parent, _key, ancestors) {
        const opened = scopeOf(node);
        if (opened !== null) {
          scopes.push(opened);
          openers.push(node);
        }
        switch (node.type) {
          case "Literal":
            if (typeof node.value === "string" && marks(node).$consumed !== true) stringRoot(node, ancestors);
            break;
          case "TemplateLiteral":
            if (marks(node).$consumed !== true) stringRoot(node, ancestors);
            break;
          case "BinaryExpression":
            if (node.operator === "+" && marks(node).$consumed !== true && isStringSyntax(node)) {
              stringRoot(node, ancestors);
            }
            break;
          case "CallExpression":
            requests.call(node, scope());
            config.call(node);
            sinks.call(node, scope());
            if (marks(node).$consumed !== true && isConcatCall(node)) stringRoot(node, ancestors);
            break;
          case "NewExpression":
            requests.construct(node, scope());
            sinks.construct(node);
            break;
          case "ObjectExpression":
            requests.object(node, parent, scope());
            scanCloudObject(collector, node);
            if (!scanCompiledDocument(collector, node)) scanOperationObject(collector, node);
            if (marks(node).$reported !== true) config.object(node, nameOf(node, parent), scope());
            break;
          case "Property":
            if (parent !== null && parent.type === "ObjectExpression") {
              requests.baseUrl(staticKeyName(node.key, node.computed), node.value, node.start, scope());
              sinks.property(node, scope());
            }
            break;
          case "VariableDeclarator":
            if (node.init != null && node.id.type === "Identifier") {
              requests.baseUrl(node.id.name, node.init, node.start, scope());
            }
            break;
          case "AssignmentExpression":
            sinks.assignment(node, scope());
            if (node.operator === "=") {
              requests.baseUrl(lastName(node.left), node.right, node.start, scope());
              config.globalAssignment(node.left, node.right, scope());
            }
            break;
          case "MemberExpression":
            config.envReference(node, parent);
            break;
          default:
            break;
        }
      },
      leave(node) {
        if (openers.length > 0 && openers[openers.length - 1] === node) {
          openers.pop();
          scopes.pop();
        }
      },
    },
    SKIPPED,
  );
}
