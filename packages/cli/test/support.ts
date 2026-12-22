import type { Clock } from "../src/net/limiter.ts";

/**
 * A clock that never really waits. Sleepers are woken one at a time, earliest
 * first, and only once everything that can run has run, so that several tasks
 * sleeping at once see one consistent time line.
 */
export class FakeClock implements Clock {
  time = 0;
  readonly sleeps: number[] = [];
  private readonly chance: number;
  private readonly sleepers: Array<{ at: number; wake: () => void }> = [];
  private scheduled = false;

  constructor(chance: number = 0) {
    this.chance = chance;
  }

  now(): number {
    return this.time;
  }

  sleep(milliseconds: number): Promise<void> {
    this.sleeps.push(milliseconds);
    return new Promise((resolve) => {
      this.sleepers.push({ at: this.time + milliseconds, wake: resolve });
      this.schedule();
    });
  }

  random(): number {
    return this.chance;
  }

  get slept(): number {
    return this.sleeps.reduce((total, value) => total + value, 0);
  }

  private schedule(): void {
    if (this.scheduled) return;
    this.scheduled = true;
    setImmediate(() => {
      this.scheduled = false;
      this.sleepers.sort((a, b) => a.at - b.at);
      const next = this.sleepers.shift();
      if (next === undefined) return;
      this.time = Math.max(this.time, next.at);
      next.wake();
      if (this.sleepers.length > 0) this.schedule();
    });
  }
}

export interface RecordedRequest {
  url: string;
  host: string;
  headers: Record<string, string>;
  redirect: string | undefined;
  at: number;
}

export type Responder = (request: RecordedRequest, count: number) => Response | Promise<Response> | Error;

/**
 * Stands in for the network. It answers only the addresses it was given and
 * records every request, so a test can state exactly which hosts were touched.
 */
export class FakeNetwork {
  readonly requests: RecordedRequest[] = [];
  private readonly routes = new Map<string, Responder>();
  private readonly counts = new Map<string, number>();
  private readonly clock: Clock | null;

  constructor(clock: Clock | null = null) {
    this.clock = clock;
  }

  on(url: string, responder: Responder | Response | string): this {
    this.routes.set(
      url,
      typeof responder === "function"
        ? responder
        : typeof responder === "string"
          ? () => script(responder)
          : () => responder.clone(),
    );
    return this;
  }

  get hosts(): string[] {
    return [...new Set(this.requests.map((request) => request.host))].sort();
  }

  get urls(): string[] {
    return this.requests.map((request) => request.url);
  }

  readonly fetch: typeof fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((value, name) => {
      headers[name] = value;
    });
    const request: RecordedRequest = {
      url,
      host: new URL(url).hostname,
      headers,
      redirect: init?.redirect,
      at: this.clock?.now() ?? 0,
    };
    this.requests.push(request);
    const count = (this.counts.get(url) ?? 0) + 1;
    this.counts.set(url, count);
    const responder = this.routes.get(url);
    if (responder === undefined)
      return new Response("not found", { status: 404, headers: { "content-type": "text/plain" } });
    const answer = await responder(request, count);
    if (answer instanceof Error) throw answer;
    return answer;
  };
}

export function script(body: string, headers: Record<string, string> = {}): Response {
  return new Response(body, { status: 200, headers: { "content-type": "application/javascript", ...headers } });
}

export function redirect(location: string, status: number = 302): Response {
  return new Response(null, { status, headers: { location } });
}

export function status(code: number, body: string = "", headers: Record<string, string> = {}): Response {
  return new Response(body, { status: code, headers: { "content-type": "text/plain", ...headers } });
}

/** The reference scope of the shared conformance cases, plus what the network tests need. */
export const SCOPE = [
  "version: 1",
  "programmes:",
  "  - name: alpha",
  '    include: ["example.com", "*.example.com", "192.0.2.0/28"]',
  '    exclude: ["status.example.com", "*.corp.example.com"]',
  "    request:",
  '      user_agent: "conformance/1.0"',
  '      headers: { "X-Research": "tester" }',
  "      rate_limit: { requests_per_second: 1, concurrency: 2 }",
  "  - name: beta",
  '    include: ["*.example.org", "api.example.net"]',
  '    exclude: ["old.example.org"]',
].join("\n");
