import { describe, expect, test } from "vitest";
import { run } from "./helpers.ts";

function operations(source: string): string[] {
  return run(source).findings.graphql.map(
    (operation) =>
      `${operation.operationType} ${operation.name ?? "(anonymous)"} vars=[${operation.variables.join(",")}] fields=[${operation.fields.join(",")}] ${operation.source}`,
  );
}

describe("GraphQL documents in strings and templates", () => {
  test("queries, mutations, subscriptions and fragments", () => {
    const source = [
      "const F = gql`fragment UserParts on User { id name }`;",
      "const Q = gql`query GetUser($id: ID!, $withPosts: Boolean = false) { user(id: $id) { ...UserParts posts @include(if: $withPosts) { id } } viewer { id } } ${F}`;",
      'const M = "mutation RenameUser($id: ID!, $name: String!) { renameUser(id: $id, name: $name) { id } }";',
      "const S = `subscription OnEvent { eventAdded { id } }`;",
      'const A = "query Aliased { first: user(id: 1) { id } second: user(id: 2) { id } }";',
    ].join("\n");
    expect(operations(source)).toEqual([
      "query Aliased vars=[] fields=[user] document",
      "query GetUser vars=[id,withPosts] fields=[user,viewer] document",
      "subscription OnEvent vars=[] fields=[eventAdded] document",
      "mutation RenameUser vars=[id,name] fields=[renameUser] document",
      "fragment UserParts vars=[] fields=[id,name] document",
    ]);
  });

  test("the document is kept with white space collapsed", () => {
    const source = "const Q = `\n  query   ListOrders {\n    orders(first: 10) {\n      id\n    }\n  }\n`;";
    const operation = run(source).findings.graphql[0];
    expect(operation?.document).toBe("query ListOrders { orders(first: 10) { id } }");
    expect(operation?.documentTruncated).toBe(false);
  });

  test("an anonymous selection is accepted only inside a GraphQL tag", () => {
    expect(operations("const a = gql`{ me { id } }`;")).toEqual(["query (anonymous) vars=[] fields=[me] document"]);
    expect(operations('const b = "{ me { id } }";')).toEqual([]);
  });

  test("several operations in one document", () => {
    const source = 'const D = "query A { a } mutation B { b }";';
    expect(operations(source)).toEqual([
      "query A vars=[] fields=[a] document",
      "mutation B vars=[] fields=[b] document",
    ]);
  });

  test("ordinary text that mentions queries is not GraphQL", () => {
    const source = [
      'const a = "Invalid query {0}";',
      'const b = "Run the query { now } please";',
      'const c = "mutation observer { }";',
      'const d = "fragment of text { like this }";',
      'const e = "subscription {plan} expired";',
    ].join("\n");
    expect(operations(source)).toEqual([]);
  });
});

describe("compiled documents and request bodies", () => {
  test("a document object produced by a build step", () => {
    const source =
      'const Doc = { kind: "Document", definitions: [{ kind: "OperationDefinition", operation: "mutation", name: { kind: "Name", value: "CreateOrder" }, variableDefinitions: [{ kind: "VariableDefinition", variable: { kind: "Variable", name: { kind: "Name", value: "input" } } }], selectionSet: { kind: "SelectionSet", selections: [{ kind: "Field", name: { kind: "Name", value: "createOrder" } }] } }, { kind: "FragmentDefinition", name: { kind: "Name", value: "OrderParts" }, selectionSet: { selections: [{ kind: "Field", name: { kind: "Name", value: "total" } }] } }] };';
    expect(operations(source)).toEqual([
      "mutation CreateOrder vars=[input] fields=[createOrder] compiled",
      "fragment OrderParts vars=[] fields=[total] compiled",
    ]);
  });

  test("the same compiled form shipped as JSON text", () => {
    const json = JSON.stringify({
      kind: "Document",
      definitions: [
        {
          kind: "OperationDefinition",
          operation: "query",
          name: { kind: "Name", value: "ListInvoices" },
          variableDefinitions: [{ variable: { name: { value: "year" } } }],
          selectionSet: { selections: [{ kind: "Field", name: { value: "invoices" } }] },
        },
      ],
    });
    expect(operations(`const D = JSON.parse(${JSON.stringify(json)});`)).toEqual([
      "query ListInvoices vars=[year] fields=[invoices] compiled",
    ]);
  });

  test("operationName in a request body, with a persisted query hash", () => {
    const hash = "ab".repeat(32);
    const source = `fetch("/graphql", { method: "POST", body: JSON.stringify({ operationName: "GetCart", variables: { cartId: id }, extensions: { persistedQuery: { version: 1, sha256Hash: "${hash}" } } }) });`;
    const report = run(source);
    expect(report.findings.graphql).toHaveLength(1);
    expect(report.findings.graphql[0]).toMatchObject({
      operationType: "unknown",
      name: "GetCart",
      variables: ["cartId"],
      source: "operation-name",
      persistedQueryHash: hash,
      document: null,
    });
    // A content hash is not a secret candidate.
    expect(report.findings.secrets).toEqual([]);
  });

  test("a name seen both as a document and as an operationName is one finding", () => {
    const source = [
      'const Q = "query GetCart($cartId: ID!) { cart(id: $cartId) { total } }";',
      'send({ operationName: "GetCart", query: Q, variables: { cartId: id } });',
    ].join("\n");
    const report = run(source);
    expect(report.findings.graphql).toHaveLength(1);
    expect(report.findings.graphql[0]).toMatchObject({
      operationType: "query",
      name: "GetCart",
      source: "document",
      fields: ["cart"],
      occurrences: 2,
    });
  });
});
