import { propertyValue, type Node } from "../ast/walk.ts";
import type { GraphqlFinding, GraphqlOperationType } from "../types.ts";
import { clip } from "../util/text.ts";
import type { Collector, Data } from "./collector.ts";

const MAX_DOCUMENT = 2000;
const NAME = /^[_A-Za-z][_0-9A-Za-z]*$/;

interface Token {
  kind: "name" | "punct" | "other";
  text: string;
  start: number;
  end: number;
}

/** A small GraphQL lexer: enough to find definitions, names, variables and top-level fields. */
function tokenize(text: string): Token[] {
  const tokens: Token[] = [];
  const length = text.length;
  let i = 0;
  while (i < length) {
    const code = text.charCodeAt(i);
    // Whitespace and commas mean nothing in GraphQL.
    if (code === 32 || code === 9 || code === 10 || code === 13 || code === 44 || code === 0xfeff) {
      i++;
      continue;
    }
    if (code === 35) {
      while (i < length && text.charCodeAt(i) !== 10) i++;
      continue;
    }
    // A run-time part of a template, written by the caller as ${name}: not GraphQL, skip it.
    if (code === 36 && text.charCodeAt(i + 1) === 123) {
      const close = text.indexOf("}", i + 2);
      i = close < 0 ? length : close + 1;
      continue;
    }
    if (code === 34) {
      const start = i;
      if (text.startsWith('"""', i)) {
        const close = text.indexOf('"""', i + 3);
        i = close < 0 ? length : close + 3;
      } else {
        i++;
        while (i < length && text.charCodeAt(i) !== 34 && text.charCodeAt(i) !== 10) {
          if (text.charCodeAt(i) === 92) i++;
          i++;
        }
        i++;
      }
      tokens.push({ kind: "other", text: "", start, end: Math.min(i, length) });
      continue;
    }
    if (text.startsWith("...", i)) {
      tokens.push({ kind: "punct", text: "...", start: i, end: i + 3 });
      i += 3;
      continue;
    }
    if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95) {
      const start = i;
      i++;
      while (i < length) {
        const next = text.charCodeAt(i);
        if ((next >= 65 && next <= 90) || (next >= 97 && next <= 122) || next === 95 || (next >= 48 && next <= 57)) i++;
        else break;
      }
      tokens.push({ kind: "name", text: text.slice(start, i), start, end: i });
      continue;
    }
    if ("{}()[]:$!=@|&".includes(text[i] ?? "")) {
      tokens.push({ kind: "punct", text: text[i] ?? "", start: i, end: i + 1 });
      i++;
      continue;
    }
    tokens.push({ kind: "other", text: text[i] ?? "", start: i, end: i + 1 });
    i++;
  }
  return tokens;
}

export interface GraphqlOperation {
  operationType: GraphqlOperationType;
  name: string | null;
  variables: string[];
  fields: string[];
  document: string;
}

/** Skips a bracketed group that opens at the given index. Returns the index after its close, or -1. */
function skipGroup(tokens: readonly Token[], index: number, open: string, close: string): number {
  let depth = 0;
  for (let i = index; i < tokens.length; i++) {
    const token = tokens[i] as Token;
    if (token.kind !== "punct") continue;
    if (token.text === open) depth++;
    else if (token.text === close) {
      depth--;
      if (depth === 0) return i + 1;
    }
  }
  return -1;
}

/** Reads the selection set that opens at the given index. Returns its top-level field names and the index after it. */
function readSelection(tokens: readonly Token[], index: number): { fields: string[]; next: number } | null {
  const fields: string[] = [];
  let depth = 0;
  let i = index;
  while (i < tokens.length) {
    const token = tokens[i] as Token;
    if (token.kind === "punct") {
      if (token.text === "{") {
        depth++;
        i++;
        continue;
      }
      if (token.text === "}") {
        depth--;
        i++;
        if (depth === 0) return { fields, next: i };
        continue;
      }
      if (token.text === "(") {
        const after = skipGroup(tokens, i, "(", ")");
        if (after < 0) return null;
        i = after;
        continue;
      }
      if (token.text === "..." && depth === 1) {
        // A fragment spread or an inline fragment: not a field of its own.
        i++;
        const next = tokens[i];
        if (next !== undefined && next.kind === "name") {
          i++;
          if (next.text === "on" && tokens[i]?.kind === "name") i++;
        }
        continue;
      }
      i++;
      continue;
    }
    if (token.kind === "name" && depth === 1) {
      const colon = tokens[i + 1];
      const real = tokens[i + 2];
      if (
        colon !== undefined &&
        colon.kind === "punct" &&
        colon.text === ":" &&
        real !== undefined &&
        real.kind === "name"
      ) {
        // alias: field
        fields.push(real.text);
        i += 3;
        continue;
      }
      fields.push(token.text);
    }
    i++;
  }
  return null;
}

/**
 * Finds the operations and fragments in a GraphQL document. With allowAnonymous
 * a bare { ... } selection is accepted, which is only safe when the caller
 * already knows the text is GraphQL.
 */
export function parseGraphqlDocument(text: string, allowAnonymous: boolean): GraphqlOperation[] {
  const tokens = tokenize(text);
  const operations: GraphqlOperation[] = [];
  // Tokens that belong to no definition. Free text has them; a document does not.
  let stray = 0;
  let i = 0;
  while (i < tokens.length) {
    const token = tokens[i] as Token;
    const definitionStart = token.start;
    let operationType: GraphqlOperationType;
    let name: string | null = null;
    const variables: string[] = [];
    let cursor = i;

    // In free text, "query" in the middle of a sentence is a word, not a definition.
    const atDefinitionStart = allowAnonymous || startsDefinition(text, token.start);
    if (
      atDefinitionStart &&
      token.kind === "name" &&
      (token.text === "query" || token.text === "mutation" || token.text === "subscription")
    ) {
      operationType = token.text;
      cursor++;
      const maybeName = tokens[cursor];
      if (maybeName !== undefined && maybeName.kind === "name") {
        name = maybeName.text;
        cursor++;
      }
      const paren = tokens[cursor];
      if (paren !== undefined && paren.kind === "punct" && paren.text === "(") {
        const after = skipGroup(tokens, cursor, "(", ")");
        if (after < 0) {
          stray++;
          i++;
          continue;
        }
        for (let v = cursor; v < after - 1; v++) {
          const dollar = tokens[v] as Token;
          const variable = tokens[v + 1];
          if (dollar.kind === "punct" && dollar.text === "$" && variable !== undefined && variable.kind === "name") {
            variables.push(variable.text);
          }
        }
        cursor = after;
      }
    } else if (atDefinitionStart && token.kind === "name" && token.text === "fragment") {
      const fragmentName = tokens[cursor + 1];
      const on = tokens[cursor + 2];
      const typeName = tokens[cursor + 3];
      if (
        fragmentName === undefined ||
        fragmentName.kind !== "name" ||
        on === undefined ||
        on.text !== "on" ||
        typeName === undefined ||
        typeName.kind !== "name"
      ) {
        stray++;
        i++;
        continue;
      }
      operationType = "fragment";
      name = fragmentName.text;
      cursor += 4;
    } else if (allowAnonymous && token.kind === "punct" && token.text === "{") {
      operationType = "query";
    } else {
      stray++;
      i++;
      continue;
    }

    // Directives between the header and the selection set.
    while (tokens[cursor]?.kind === "punct" && tokens[cursor]?.text === "@") {
      cursor += 2;
      if (tokens[cursor]?.kind === "punct" && tokens[cursor]?.text === "(") {
        const after = skipGroup(tokens, cursor, "(", ")");
        if (after < 0) break;
        cursor = after;
      }
    }
    const open = tokens[cursor];
    if (open === undefined || open.kind !== "punct" || open.text !== "{") {
      stray++;
      i++;
      continue;
    }
    const selection = readSelection(tokens, cursor);
    if (selection === null || selection.fields.length === 0) {
      stray++;
      i++;
      continue;
    }
    const last = tokens[selection.next - 1] as Token;
    operations.push({
      operationType,
      name,
      variables,
      fields: [...new Set(selection.fields)],
      document: text.slice(definitionStart, last.end),
    });
    i = selection.next;
  }
  // A string that is not known to be GraphQL has to be nothing but definitions to count as a document.
  if (!allowAnonymous && stray > 0) return [];
  return operations;
}

/** True when nothing but white space, a closing brace or a line break comes before the offset. */
function startsDefinition(text: string, offset: number): boolean {
  for (let i = offset - 1; i >= 0; i--) {
    const code = text.charCodeAt(i);
    if (code === 10 || code === 13 || code === 125) return true;
    if (code !== 32 && code !== 9) return false;
  }
  return true;
}

const GATE = /\b(?:query|mutation|subscription|fragment)\b[^{}]{0,400}\{/;

/** True when a string is worth handing to the GraphQL reader. */
export function looksLikeGraphql(text: string): boolean {
  return text.length >= 8 && text.length <= 200_000 && text.includes("{") && GATE.test(text);
}

function emit(
  collector: Collector,
  start: number,
  operation: GraphqlOperation,
  source: GraphqlFinding["source"],
): void {
  const flat = clip(operation.document, MAX_DOCUMENT);
  const data: Data<GraphqlFinding> = {
    operationType: operation.operationType,
    name: operation.name,
    variables: operation.variables,
    fields: operation.fields,
    document: flat,
    documentTruncated: flat.length < operation.document.replace(/\s+/g, " ").trim().length,
    source,
    persistedQueryHash: null,
  };
  collector.graphql(start, data);
}

/**
 * Reads GraphQL operations out of a string. Run-time parts of a template must
 * be written as ${name}. With known set, the caller is sure the text is GraphQL
 * (a tagged template, for example) and bare selections are accepted too.
 */
export function scanGraphqlText(collector: Collector, text: string, known: boolean, start: number): boolean {
  if (!known && !looksLikeGraphql(text)) return false;
  const operations = parseGraphqlDocument(text, known);
  for (const operation of operations) emit(collector, start, operation, "document");
  return operations.length > 0;
}

function literalString(node: Node | null): string | null {
  return node !== null && node.type === "Literal" && typeof node.value === "string" ? node.value : null;
}

function nameValue(node: Node | null): string | null {
  // { kind: "Name", value: "x" }
  return node === null ? null : literalString(propertyValue(node, "value"));
}

/** A document that a build step already turned into a syntax tree object. */
export function scanCompiledDocument(collector: Collector, node: Node): boolean {
  if (node.type !== "ObjectExpression") return false;
  if (literalString(propertyValue(node, "kind")) !== "Document") return false;
  const definitions = propertyValue(node, "definitions");
  if (definitions === null || definitions.type !== "ArrayExpression") return false;
  let found = false;
  for (const definition of definitions.elements) {
    if (definition === null || definition.type !== "ObjectExpression") continue;
    const kind = literalString(propertyValue(definition, "kind"));
    let operationType: GraphqlOperationType;
    if (kind === "OperationDefinition") {
      const operation = literalString(propertyValue(definition, "operation"));
      operationType =
        operation === "query" || operation === "mutation" || operation === "subscription" ? operation : "unknown";
    } else if (kind === "FragmentDefinition") {
      operationType = "fragment";
    } else {
      continue;
    }
    const variables: string[] = [];
    const variableDefinitions = propertyValue(definition, "variableDefinitions");
    if (variableDefinitions !== null && variableDefinitions.type === "ArrayExpression") {
      for (const variable of variableDefinitions.elements) {
        if (variable === null) continue;
        const variableNode = propertyValue(variable, "variable");
        const variableName = variableNode === null ? null : nameValue(propertyValue(variableNode, "name"));
        if (variableName !== null) variables.push(variableName);
      }
    }
    const fields: string[] = [];
    const selectionSet = propertyValue(definition, "selectionSet");
    const selections = selectionSet === null ? null : propertyValue(selectionSet, "selections");
    if (selections !== null && selections.type === "ArrayExpression") {
      for (const selection of selections.elements) {
        if (selection === null) continue;
        if (literalString(propertyValue(selection, "kind")) !== "Field") continue;
        const fieldName = nameValue(propertyValue(selection, "name"));
        if (fieldName !== null) fields.push(fieldName);
      }
    }
    collector.graphql(definition.start, {
      operationType,
      name: nameValue(propertyValue(definition, "name")),
      variables,
      fields: [...new Set(fields)],
      document: null,
      documentTruncated: false,
      source: "compiled",
      persistedQueryHash: null,
    });
    found = true;
  }
  return found;
}

interface PlainDefinition {
  kind?: unknown;
  operation?: unknown;
  name?: { value?: unknown } | null;
  variableDefinitions?: Array<{ variable?: { name?: { value?: unknown } } }> | null;
  selectionSet?: { selections?: Array<{ kind?: unknown; name?: { value?: unknown } }> } | null;
}

/** The same compiled form, shipped as JSON text. */
export function scanCompiledDocumentJson(collector: Collector, text: string, start: number): boolean {
  if (!text.startsWith("{") || !text.includes('"Document"') || text.length > 500_000) return false;
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return false;
  }
  if (typeof parsed !== "object" || parsed === null) return false;
  const document = parsed as { kind?: unknown; definitions?: unknown };
  if (document.kind !== "Document" || !Array.isArray(document.definitions)) return false;
  let found = false;
  for (const entry of document.definitions as PlainDefinition[]) {
    if (typeof entry !== "object" || entry === null) continue;
    let operationType: GraphqlOperationType;
    if (entry.kind === "OperationDefinition") {
      operationType =
        entry.operation === "query" || entry.operation === "mutation" || entry.operation === "subscription"
          ? entry.operation
          : "unknown";
    } else if (entry.kind === "FragmentDefinition") {
      operationType = "fragment";
    } else {
      continue;
    }
    const name = typeof entry.name?.value === "string" ? entry.name.value : null;
    const variables = (entry.variableDefinitions ?? [])
      .map((variable) => variable?.variable?.name?.value)
      .filter((value): value is string => typeof value === "string");
    const fields = (entry.selectionSet?.selections ?? [])
      .filter((selection) => selection?.kind === "Field")
      .map((selection) => selection?.name?.value)
      .filter((value): value is string => typeof value === "string");
    collector.graphql(start, {
      operationType,
      name,
      variables,
      fields: [...new Set(fields)],
      document: null,
      documentTruncated: false,
      source: "compiled",
      persistedQueryHash: null,
    });
    found = true;
  }
  return found;
}

/** A request body object: { operationName: "X", variables: {...}, extensions: { persistedQuery: { sha256Hash } } }. */
export function scanOperationObject(collector: Collector, node: Node): void {
  if (node.type !== "ObjectExpression") return;
  const name = literalString(propertyValue(node, "operationName"));
  if (name === null || !NAME.test(name)) return;
  const variables: string[] = [];
  const variablesNode = propertyValue(node, "variables");
  if (variablesNode !== null && variablesNode.type === "ObjectExpression") {
    for (const property of variablesNode.properties) {
      if (property.type !== "Property" || property.computed) continue;
      if (property.key.type === "Identifier") variables.push(property.key.name);
      else if (property.key.type === "Literal" && typeof property.key.value === "string")
        variables.push(property.key.value);
    }
  }
  let hash: string | null = null;
  const extensions = propertyValue(node, "extensions");
  const persisted = extensions === null ? null : propertyValue(extensions, "persistedQuery");
  if (persisted !== null) {
    const value = literalString(propertyValue(persisted, "sha256Hash"));
    if (value !== null && /^[0-9a-f]{64}$/i.test(value)) hash = value.toLowerCase();
  }
  collector.graphql(node.start, {
    operationType: "unknown",
    name,
    variables,
    fields: [],
    document: null,
    documentTruncated: false,
    source: "operation-name",
    persistedQueryHash: hash,
  });
}
