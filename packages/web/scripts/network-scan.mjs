// Checks that a built worker cannot reach the network: no imports, and no use
// or mention of the browser APIs that send requests. The build runs it and so
// does the test suite (test/worker-build.test.ts).
import { parse } from "acorn";

/** Names that must not appear in the worker at all, as code or as text. */
export const FORBIDDEN_NAMES = ["fetch", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "importScripts"];

/** import followed by an opening bracket, with or without white space between. */
const DYNAMIC_IMPORT_TEXT = /\bimport\s*\(/;

function walk(node, visit) {
  if (node === null || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const child of node) walk(child, visit);
    return;
  }
  if (typeof node.type === "string") visit(node);
  for (const key of Object.keys(node)) {
    if (key === "type" || key === "start" || key === "end") continue;
    walk(node[key], visit);
  }
}

/**
 * Returns what is wrong with the source of a worker, as a list of sentences.
 * An empty list means the worker passed. Two checks, each enough on its own:
 * the text must not contain the names at all, and the syntax tree must not
 * import anything or name one of the APIs.
 */
export function findNetworkUse(source) {
  const problems = [];

  for (const name of FORBIDDEN_NAMES) {
    const index = source.indexOf(name);
    if (index >= 0)
      problems.push(
        `the text contains "${name}" at offset ${index}: ${JSON.stringify(source.slice(Math.max(0, index - 30), index + 40))}`,
      );
  }
  const dynamic = DYNAMIC_IMPORT_TEXT.exec(source);
  if (dynamic !== null) {
    problems.push(
      `the text contains "import(" at offset ${dynamic.index}: ${JSON.stringify(source.slice(Math.max(0, dynamic.index - 30), dynamic.index + 40))}`,
    );
  }

  let program;
  try {
    program = parse(source, { ecmaVersion: "latest", sourceType: "module" });
  } catch (error) {
    problems.push(`the file does not parse as a module: ${error instanceof Error ? error.message : String(error)}`);
    return problems;
  }
  walk(program, (node) => {
    switch (node.type) {
      case "ImportDeclaration":
        problems.push(`it imports "${node.source.value}"`);
        break;
      case "ExportAllDeclaration":
        problems.push(`it re-exports from "${node.source.value}"`);
        break;
      case "ExportNamedDeclaration":
        if (node.source != null) problems.push(`it re-exports from "${node.source.value}"`);
        break;
      case "ImportExpression":
        problems.push("it has a dynamic import");
        break;
      case "Identifier":
        if (FORBIDDEN_NAMES.includes(node.name)) problems.push(`it names ${node.name}`);
        break;
      case "Literal":
        if (typeof node.value === "string" && FORBIDDEN_NAMES.includes(node.value))
          problems.push(`it has the string "${node.value}"`);
        break;
      default:
        break;
    }
  });
  return [...new Set(problems)];
}
