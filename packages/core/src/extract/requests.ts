import { type Evaluator, hasText, isStringSyntax, render, type StaticString } from "../ast/eval.ts";
import { constantValue, type Scope } from "../ast/scope.ts";
import { lastName, marks, propertyValue, staticKeyName, unwrap, type Node } from "../ast/walk.ts";
import type { Confidence, EndpointParameter, HttpClient, ParameterPlace, ParameterSource } from "../types.ts";
import {
  BEACON_METHOD,
  CLIENT_REQUEST_FUNCTION,
  CLIENT_REQUEST_STYLE,
  REQUEST_FUNCTION,
  SOCKET_CLASS,
  STREAM_CLASS,
} from "../util/names.ts";
import { parseAddress, queryNames } from "./address.ts";
import type { Collector } from "./collector.ts";
import { classifyHost } from "./hosts.ts";

type CallNode = Extract<Node, { type: "CallExpression" }>;
type NewNode = Extract<Node, { type: "NewExpression" }>;
type ObjectNode = Extract<Node, { type: "ObjectExpression" }>;

const HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

/** Method names of HTTP clients that take the address first: client.get(url), client.post(url, data). */
const VERB_METHODS: Record<string, string> = {
  get: "GET",
  post: "POST",
  put: "PUT",
  patch: "PATCH",
  delete: "DELETE",
  del: "DELETE",
  head: "HEAD",
  options: "OPTIONS",
  getJSON: "GET",
};

/** Receivers that are HTTP clients by convention. */
const CLIENT_RECEIVER = new RegExp(
  `^(?:axios|ky|https?|\\$http|httpClient|api|apiClient|request|superagent|got|rest|backend|ajax|\\$|jQuery|wretch)$|http|axios|api(?:client|service)?$|${REQUEST_FUNCTION}`,
  "i",
);

/** Receivers with get/delete/put methods that are not HTTP clients. */
const NOT_A_CLIENT =
  /^(?:cache|caches|map|set|headers|params|searchParams|formData|form|storage|localStorage|sessionStorage|cookies?|weakMap|store|state|registry|i18n|intl|emitter|events?|attributes|classList|dataset|props|options|config|settings|router|history)$/i;

const BASE_URL_KEYS = new Set([
  "baseURL",
  "baseUrl",
  "baseURI",
  "baseUri",
  "prefixUrl",
  "apiBase",
  "apiBaseUrl",
  "apiBaseURL",
  "apiUrl",
  "apiURL",
  "apiRoot",
  "apiEndpoint",
  "apiHost",
  "serverUrl",
  "backendUrl",
  "API_URL",
  "API_BASE",
  "API_BASE_URL",
  "API_ROOT",
  "API_ENDPOINT",
  "API_HOST",
  "BASE_URL",
  "BACKEND_URL",
]);

const PARAMETER_NAME = /^[A-Za-z_][\w.\-[\]]{0,63}$/;
const MAX_KEYS = 50;

interface NamedParameter extends EndpointParameter {
  source: ParameterSource;
}

interface RequestOptions {
  method: string | null;
  /** The options were an object literal that could be read. */
  readable: boolean;
  parameters: NamedParameter[];
  /** Has option names that only ky-like clients use. */
  kyStyle: boolean;
  /** Has any option name that request options usually carry. */
  requestLike: boolean;
}

function startsLikeAddress(text: string): boolean {
  return /^(?:\/(?!\/)|[a-z][a-z0-9+.-]*:\/\/|\/\/[A-Za-z0-9]|\{[A-Za-z0-9_$.-]*\}\/)/i.test(text);
}

/** Finds endpoints, methods and parameter names at HTTP call sites. */
export class RequestExtractor {
  private readonly collector: Collector;
  private readonly evaluator: Evaluator;

  constructor(collector: Collector, evaluator: Evaluator) {
    this.collector = collector;
    this.evaluator = evaluator;
  }

  call(node: CallNode, scope: Scope | null): void {
    const callee = unwrap(node.callee);
    const name = lastName(callee);
    if (name === null) return;
    const first = node.arguments[0];
    const second = node.arguments[1];

    if (name === REQUEST_FUNCTION) {
      if (first === undefined || first.type === "SpreadElement") return;
      const options = this.readOptions(second, scope);
      const method = options.method ?? (second === undefined || options.readable ? "GET" : null);
      this.request(node.start, first, scope, method, CLIENT_REQUEST_FUNCTION, "high", options.parameters);
      return;
    }

    if (name === "open" && callee.type === "MemberExpression" && first !== undefined && second !== undefined) {
      if (first.type === "Literal" && typeof first.value === "string" && second.type !== "SpreadElement") {
        const method = first.value.toUpperCase();
        if (HTTP_METHODS.has(method)) this.request(node.start, second, scope, method, "xhr", "high", []);
      }
      return;
    }

    if (name === BEACON_METHOD && callee.type === "MemberExpression") {
      if (first !== undefined && first.type !== "SpreadElement") {
        this.request(node.start, first, scope, "POST", "beacon", "high", []);
      }
      return;
    }

    if (
      name === "send" &&
      callee.type === "MemberExpression" &&
      first !== undefined &&
      first.type !== "SpreadElement"
    ) {
      for (const parameter of this.bodyParameters(first, scope)) this.parameter(node.start, parameter);
      return;
    }

    // params.get("name") reads a parameter; it must not be mistaken for client.get(url).
    if (name === "append" || name === "set" || name === "get" || name === "getAll" || name === "has") {
      if (this.parameterCall(node, callee, name, scope)) return;
    }

    const verb = Object.hasOwn(VERB_METHODS, name) ? VERB_METHODS[name] : undefined;
    if (verb !== undefined) {
      this.verbCall(node, callee, verb, scope);
      return;
    }

    // A wrapper with the same shape as the global request function: wrapper(url, { method }).
    if (
      first !== undefined &&
      first.type !== "SpreadElement" &&
      second !== undefined &&
      second.type !== "SpreadElement"
    ) {
      if (!isStringSyntax(first) && unwrap(first).type !== "Identifier" && unwrap(first).type !== "MemberExpression")
        return;
      const options = this.readOptions(second, scope, name === "ajax");
      if (!options.readable || (options.method === null && !options.kyStyle)) return;
      const value = this.evaluator.evaluate(first, scope);
      if (!hasText(value) || !startsLikeAddress(render(value))) return;
      const client: HttpClient = options.kyStyle || name === "ky" ? "ky-style" : CLIENT_REQUEST_STYLE;
      this.request(node.start, first, scope, options.method ?? "GET", client, "medium", options.parameters);
    }
  }

  construct(node: NewNode, scope: Scope | null): void {
    const name = lastName(node.callee);
    const first = node.arguments[0];
    if (name === null || first === undefined || first.type === "SpreadElement") return;
    if (name === SOCKET_CLASS) {
      for (const candidate of this.alternatives(first)) {
        const value = this.evaluator.evaluate(candidate, scope);
        if (!hasText(value)) continue;
        const text = render(value);
        const address = parseAddress(text);
        marks(unwrap(candidate)).$address = true;
        const host = address?.host ?? null;
        this.collector.websocket(node.start, {
          url: text,
          host,
          group: host === null ? null : classifyHost(host, this.collector.sites).group,
          source: "constructor",
          dynamic: text.includes("{"),
        });
      }
      return;
    }
    if (name === STREAM_CLASS) {
      this.request(node.start, first, scope, "GET", "event-source", "high", []);
      return;
    }
    if (name === "Request") {
      const options = this.readOptions(node.arguments[1], scope);
      const method = options.method ?? (node.arguments[1] === undefined || options.readable ? "GET" : null);
      this.request(node.start, first, scope, method, CLIENT_REQUEST_FUNCTION, "high", options.parameters);
      return;
    }
    if (name === "URLSearchParams" && marks(node).$address !== true) {
      for (const parameter of this.searchParamsInit(first, scope, "query")) this.parameter(node.start, parameter);
    }
  }

  /** request({ url, method }) and the same object returned from a function. */
  object(node: ObjectNode, parent: Node | null, scope: Scope | null): void {
    const urlNode = propertyValue(node, "url") ?? propertyValue(node, "uri");
    if (urlNode === null) return;
    const options = this.readOptions(node, scope, true);
    const isArgument =
      parent !== null &&
      (parent.type === "CallExpression" || parent.type === "NewExpression") &&
      parent.arguments[0] === node;
    if (options.method === null && !(isArgument && options.requestLike)) return;
    const value = this.evaluator.evaluate(urlNode, scope);
    if (!hasText(value)) return;
    const text = render(value);
    // Without a method, only an unmistakable address is enough.
    if (options.method === null && !startsLikeAddress(text)) return;
    this.request(
      node.start,
      urlNode,
      scope,
      options.method,
      "request-object",
      options.method !== null ? "high" : "medium",
      options.parameters,
    );
  }

  /** baseURL: "https://api.example.com/v2" and friends, wherever they are assigned. */
  baseUrl(name: string | null, valueNode: Node, start: number, scope: Scope | null): void {
    if (name === null || !BASE_URL_KEYS.has(name)) return;
    for (const candidate of this.alternatives(valueNode)) {
      const value = this.evaluator.evaluate(candidate, scope);
      if (!hasText(value)) continue;
      const text = render(value);
      if (!startsLikeAddress(text)) continue;
      const address = parseAddress(text);
      if (address === null) continue;
      marks(unwrap(candidate)).$address = true;
      this.collector.endpoint(start, {
        kind: "base-url",
        method: null,
        path: address.path,
        host: address.host,
        client: null,
        parameters: [],
        dynamic: address.dynamic,
        confidence: "medium",
      });
    }
  }

  private verbCall(node: CallNode, callee: Node, method: string, scope: Scope | null): void {
    const first = node.arguments[0];
    if (first === undefined || first.type === "SpreadElement") return;
    let receiver: string | null = null;
    if (callee.type === "MemberExpression") {
      receiver = lastName(callee.object) ?? (unwrap(callee.object).type === "ThisExpression" ? "this" : null);
      if (receiver !== null && NOT_A_CLIENT.test(receiver)) return;
    }
    const value = this.evaluator.evaluate(first, scope);
    if (!hasText(value)) return;
    const text = render(value);
    const knownClient = receiver !== null && CLIENT_RECEIVER.test(receiver);
    const addressLike = startsLikeAddress(text);
    if (!addressLike) {
      // client.get("users/42"): believable only on a receiver that is a client by name.
      if (!knownClient || !isStringSyntax(first) || !/^[A-Za-z0-9_{][\w\-./{}:%]*$/.test(text.split("?")[0] ?? ""))
        return;
    }
    if (text === "/" || text.length < 2) return;

    const parameters: NamedParameter[] = [];
    let kyStyle = receiver === "ky";
    const second = node.arguments[1];
    const third = node.arguments[2];
    const sendsBody = method === "POST" || method === "PUT" || method === "PATCH";
    if (second !== undefined && second.type !== "SpreadElement") {
      const options = this.readOptions(second, scope);
      if (sendsBody && !options.kyStyle && !kyStyle) {
        parameters.push(...this.objectKeys(second, scope, "body", "json-body"));
      } else {
        parameters.push(...options.parameters);
        kyStyle = kyStyle || options.kyStyle;
      }
    }
    if (sendsBody && third !== undefined && third.type !== "SpreadElement") {
      parameters.push(...this.readOptions(third, scope).parameters);
    }
    const client: HttpClient = kyStyle ? "ky-style" : "axios-style";
    this.request(node.start, first, scope, method, client, knownClient ? "high" : "medium", parameters);
  }

  /** params.append("name", value) on URLSearchParams and FormData objects the code creates itself. */
  private parameterCall(node: CallNode, callee: Node, name: string, scope: Scope | null): boolean {
    if (callee.type !== "MemberExpression") return false;
    const place = this.parameterHolder(callee.object, scope);
    if (place === null) return false;
    const first = node.arguments[0];
    if (first === undefined || first.type !== "Literal" || typeof first.value !== "string") return true;
    if (!PARAMETER_NAME.test(first.value)) return true;
    if (place === "form" && name !== "append" && name !== "set") return true;
    this.parameter(node.start, {
      name: first.value,
      in: place,
      source: place === "form" ? "form-data" : "search-params",
    });
    return true;
  }

  private parameterHolder(node: Node, scope: Scope | null, depth: number = 0): ParameterPlace | null {
    const current = unwrap(node);
    if (current.type === "NewExpression") {
      const name = lastName(current.callee);
      if (name === "URLSearchParams") return "query";
      if (name === "FormData") return "form";
      return null;
    }
    if (current.type === "MemberExpression") {
      return staticKeyName(current.property, current.computed) === "searchParams" ? "query" : null;
    }
    if (current.type === "Identifier" && scope !== null && depth < 3) {
      const binding = scope.lookup(current.name);
      if (binding === undefined) return null;
      const init = binding.init ?? constantValue(binding)?.node ?? null;
      return init === null ? null : this.parameterHolder(init, binding.scope, depth + 1);
    }
    return null;
  }

  private request(
    start: number,
    addressNode: Node,
    scope: Scope | null,
    method: string | null,
    client: HttpClient,
    confidence: Confidence,
    parameters: readonly NamedParameter[],
  ): void {
    for (const candidate of this.alternatives(addressNode)) {
      const value = this.evaluator.evaluate(candidate, scope);
      if (!hasText(value)) continue;
      const address = parseAddress(render(value));
      if (address === null) continue;
      marks(unwrap(candidate)).$address = true;
      const all: NamedParameter[] = [
        ...queryNames(address.query).map((name): NamedParameter => ({ name, in: "query", source: "url" })),
        ...parameters,
      ];
      const seen = new Set<string>();
      const unique: EndpointParameter[] = [];
      for (const parameter of all) {
        const id = `${parameter.in} ${parameter.name}`;
        if (seen.has(id)) continue;
        seen.add(id);
        unique.push({ name: parameter.name, in: parameter.in });
        this.parameter(start, parameter);
      }
      this.collector.endpoint(start, {
        kind: "request",
        method,
        path: address.path,
        host: address.host,
        client,
        parameters: unique,
        dynamic: address.dynamic,
        confidence,
      });
    }
  }

  private parameter(start: number, parameter: NamedParameter): void {
    this.collector.parameter(start, { name: parameter.name, in: parameter.in, sources: [parameter.source] });
  }

  /** a ? "/x" : "/y" and a || "/x" give more than one address. */
  private alternatives(node: Node, depth: number = 0): Node[] {
    const current = unwrap(node);
    if (depth < 3) {
      if (current.type === "ConditionalExpression") {
        return [
          ...this.alternatives(current.consequent, depth + 1),
          ...this.alternatives(current.alternate, depth + 1),
        ];
      }
      if (current.type === "LogicalExpression" && current.operator !== "&&") {
        return [...this.alternatives(current.left, depth + 1), ...this.alternatives(current.right, depth + 1)];
      }
    }
    return [current];
  }

  private readOptions(node: Node | undefined, scope: Scope | null, typeIsMethod: boolean = false): RequestOptions {
    const out: RequestOptions = { method: null, readable: false, parameters: [], kyStyle: false, requestLike: false };
    if (node === undefined || node.type === "SpreadElement") return out;
    const resolved = this.evaluator.resolveObject(node, scope);
    if (resolved === null) return out;
    out.readable = true;
    const object = resolved.node;
    if (object.type !== "ObjectExpression") return out;
    for (const property of object.properties) {
      if (property.type !== "Property") continue;
      const key = staticKeyName(property.key, property.computed);
      if (key === null) continue;
      const value = property.value;
      switch (key) {
        case "method":
        case "type": {
          if (key === "type" && !typeIsMethod) break;
          const method = this.methodOf(value, resolved.scope);
          if (method !== null) out.method = method;
          break;
        }
        case "body":
          out.requestLike = true;
          out.parameters.push(...this.bodyParameters(value, resolved.scope));
          break;
        case "data":
          out.requestLike = true;
          out.parameters.push(...this.objectKeys(value, resolved.scope, "body", "json-body"));
          break;
        case "json":
          out.requestLike = true;
          out.kyStyle = true;
          out.parameters.push(...this.objectKeys(value, resolved.scope, "body", "json-body"));
          break;
        case "params":
        case "query":
        case "qs":
          out.requestLike = true;
          out.parameters.push(...this.searchParamsInit(value, resolved.scope, "query", "request-options"));
          break;
        case "searchParams":
          out.requestLike = true;
          out.kyStyle = true;
          out.parameters.push(...this.searchParamsInit(value, resolved.scope, "query", "request-options"));
          break;
        case "prefixUrl":
          out.kyStyle = true;
          break;
        case "headers":
        case "dataType":
        case "responseType":
        case "credentials":
        case "withCredentials":
        case "contentType":
          out.requestLike = true;
          break;
        default:
          break;
      }
    }
    return out;
  }

  private methodOf(node: Node, scope: Scope | null): string | null {
    const value = this.evaluator.evaluate(node, scope);
    if (value.parts.length !== 1 || typeof value.parts[0] !== "string") return null;
    const method = value.parts[0].toUpperCase();
    return HTTP_METHODS.has(method) ? method : null;
  }

  /** Parameter names in a request body expression. */
  private bodyParameters(node: Node, scope: Scope | null, depth: number = 0): NamedParameter[] {
    const current = unwrap(node);
    if (current.type === "CallExpression") {
      const callee = unwrap(current.callee);
      const first = current.arguments[0];
      if (
        callee.type === "MemberExpression" &&
        lastName(callee) === "stringify" &&
        lastName(callee.object) === "JSON" &&
        first !== undefined &&
        first.type !== "SpreadElement"
      ) {
        return this.objectKeys(first, scope, "body", "json-body");
      }
      return [];
    }
    if (current.type === "NewExpression") {
      const first = current.arguments[0];
      if (lastName(current.callee) === "URLSearchParams" && first !== undefined && first.type !== "SpreadElement") {
        // Used as a request body, this is a form, not a query string: keep the walk from listing it twice.
        marks(current).$address = true;
        return this.searchParamsInit(first, scope, "form", "search-params");
      }
      return [];
    }
    if (current.type === "ObjectExpression") return this.objectKeys(current, scope, "body", "json-body");
    if (current.type === "Identifier" && depth < 2) {
      const resolved = this.evaluator.resolveIdentifier(current.name, scope);
      if (resolved !== null) return this.bodyParameters(resolved.node, resolved.scope, depth + 1);
    }
    return [];
  }

  private searchParamsInit(
    node: Node,
    scope: Scope | null,
    place: ParameterPlace,
    source: ParameterSource = "search-params",
  ): NamedParameter[] {
    const current = unwrap(node);
    if (current.type === "NewExpression" && lastName(current.callee) === "URLSearchParams") {
      const first = current.arguments[0];
      return first === undefined || first.type === "SpreadElement"
        ? []
        : this.searchParamsInit(first, scope, place, source);
    }
    if (isStringSyntax(current)) {
      const value: StaticString = this.evaluator.evaluate(current, scope);
      const text = render(value).replace(/^\?/, "");
      return queryNames(text).map((name) => ({ name, in: place, source }));
    }
    return this.objectKeys(current, scope, place, source);
  }

  private objectKeys(
    node: Node,
    scope: Scope | null,
    place: ParameterPlace,
    source: ParameterSource,
  ): NamedParameter[] {
    const resolved = this.evaluator.resolveObject(node, scope);
    if (resolved === null || resolved.node.type !== "ObjectExpression") return [];
    const out: NamedParameter[] = [];
    for (const property of resolved.node.properties) {
      if (property.type !== "Property") continue;
      const key = staticKeyName(property.key, property.computed);
      if (key === null || !PARAMETER_NAME.test(key)) continue;
      out.push({ name: key, in: place, source });
      if (out.length >= MAX_KEYS) break;
    }
    return out;
  }
}
