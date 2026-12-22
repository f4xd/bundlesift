import type {
  DownloadedResource,
  FailedRequest,
  NetworkReport,
  RequestFailureReason,
  RequestVia,
  UntouchedUrl,
} from "@repo/core";
import { canonicalHostname, hostOfAddress, sameHost, type Programme, type Scope } from "../scope/scope.ts";
import { blockReason, looksLikeHtml, retryAfterMs } from "./block.ts";
import { HostLimiter, Semaphore, systemClock, type Clock } from "./limiter.ts";

export interface FetcherOptions {
  scope: Scope;
  /** User agent for programmes that do not set their own. */
  userAgent: string;
  fetch?: typeof fetch;
  clock?: Clock;
  timeoutMs?: number;
  maxRedirects?: number;
  /** Extra attempts after the first, for errors that may pass. */
  retries?: number;
  maxBytes?: number;
  /** The longest pause a host may ask for before the tool gives up on it instead. */
  maxRetryAfterMs?: number;
  log?: (message: string) => void;
}

export interface ResourceRequest {
  url: string;
  role: "script" | "source-map";
  via: RequestVia;
  /** The address that led to this one. */
  from: string | null;
}

export interface Downloaded {
  url: string;
  finalUrl: string;
  body: string;
  headers: Headers;
}

interface Failure {
  reason: RequestFailureReason;
  status: number | null;
  detail: string;
}

/** A successful attempt still holds its concurrency slot: the caller releases it once the body is dealt with. */
type Attempt = { ok: true; response: Response; release: () => void } | { ok: false; failure: Failure };

const REFUSALS_BEFORE_STOP = 3;
const PEEK_BYTES = 4096;

/**
 * The only code in this tool that sends requests. Every address, and every
 * redirect hop, is checked against the scope file first. An address that is
 * out of scope is written down as seen, not touched, and nothing is sent to
 * it. A host that answers with rate limiting or a block is left alone for the
 * rest of the run.
 */
export class ScopedFetcher {
  private readonly scope: Scope;
  private readonly userAgent: string;
  private readonly fetchImpl: typeof fetch;
  private readonly clock: Clock;
  private readonly timeoutMs: number;
  private readonly maxRedirects: number;
  private readonly retries: number;
  private readonly maxBytes: number;
  private readonly maxRetryAfterMs: number;
  private readonly log: (message: string) => void;
  private readonly limiter: HostLimiter;
  private readonly semaphores = new Map<Programme, Semaphore>();
  /** Hosts the tool has stopped asking, with the reason. */
  private readonly stopped = new Map<string, string>();
  private readonly refusals = new Map<string, number>();
  /** Programmes whose request headers cannot be sent, with the reason. Nothing is requested for them. */
  private readonly unsendable = new Map<Programme, string>();
  private readonly seen = new Set<string>();

  private readonly downloaded: DownloadedResource[] = [];
  private readonly untouched: UntouchedUrl[] = [];
  private readonly failed: FailedRequest[] = [];
  /** How many requests were actually sent. */
  requestCount = 0;

  constructor(options: FetcherOptions) {
    this.scope = options.scope;
    this.userAgent = options.userAgent;
    this.fetchImpl = options.fetch ?? globalThis.fetch;
    this.clock = options.clock ?? systemClock;
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.maxRedirects = options.maxRedirects ?? 5;
    this.retries = options.retries ?? 2;
    this.maxBytes = options.maxBytes ?? 64 * 1024 * 1024;
    this.maxRetryAfterMs = options.maxRetryAfterMs ?? 120_000;
    this.log = options.log ?? (() => undefined);
    this.limiter = new HostLimiter(this.clock);
  }

  /** What happened on the network, in a stable order. */
  report(): NetworkReport {
    const byUrl = <T extends { url: string }>(items: T[]): T[] =>
      [...items].sort((a, b) => (a.url < b.url ? -1 : a.url > b.url ? 1 : 0));
    return {
      programmes: this.scope.programmes.map((programme) => programme.name),
      downloaded: byUrl(this.downloaded),
      seenNotTouched: byUrl(this.untouched),
      failed: byUrl(this.failed),
    };
  }

  /**
   * Retrieves one resource, following redirects that stay in scope. Returns
   * null when nothing was retrieved; the reason is then in the report.
   */
  async get(request: ResourceRequest): Promise<Downloaded | null> {
    let current = request.url;
    let via = request.via;
    let from = request.from;
    const redirects: string[] = [];

    for (let hop = 0; ; hop++) {
      const url = parseHttpUrl(current);
      if (url === null) {
        this.fail(current, via, {
          reason: "invalid-url",
          status: null,
          detail: "Not an http or https address that can be requested, or it carries credentials.",
        });
        return null;
      }
      // Scope is decided on the host as the address writes it. The request would go to the host as the URL
      // parser reads it, and the two must be the same host: "0xc0.0.2.1" is 192.0.2.1 to the parser and no
      // address at all to the scope file, so nothing is sent there, whatever the scope says about 192.0.2.1.
      const written = hostOfAddress(current);
      const requested = canonicalHostname(url.hostname);
      const plain = written !== null && requested !== null && sameHost(written, requested);
      const programme = plain ? this.scope.matchHost(written) : null;
      if (programme === null) {
        // What is not written plainly is recorded as it is written, not as the parser would have read it.
        if (plain) this.touchNot(url.href, url.hostname, via, from);
        else this.touchNot(current, hostText(current) ?? url.hostname, via, from);
        return null;
      }
      const host = hostOf(url);
      const stopReason = this.stopped.get(host);
      if (stopReason !== undefined) {
        this.fail(url.href, via, { reason: "host-backed-off", status: null, detail: `Not requested: ${stopReason}` });
        return null;
      }

      const attempt = await this.attempt(url, programme, request.role);
      if (!attempt.ok) {
        this.fail(url.href, via, attempt.failure);
        return null;
      }
      const { response } = attempt;
      const status = response.status;
      try {
        if (status >= 300 && status < 400 && status !== 304) {
          await discard(response);
          const location = response.headers.get("location");
          if (location === null) {
            this.fail(url.href, via, { reason: "http-error", status, detail: "A redirect without a Location header." });
            return null;
          }
          if (hop >= this.maxRedirects) {
            this.fail(url.href, via, {
              reason: "too-many-redirects",
              status,
              detail: `More than ${this.maxRedirects} redirects.`,
            });
            return null;
          }
          const next = addressOf(location, url);
          if (next === null) {
            this.fail(url.href, via, {
              reason: "invalid-url",
              status,
              detail: "The redirect target is not a valid address.",
            });
            return null;
          }
          // The next hop is checked against scope at the top of the loop, before anything is sent to it.
          redirects.push(parseHttpUrl(next)?.href ?? next);
          from = url.href;
          via = "redirect";
          current = next;
          continue;
        }

        if (status < 200 || status >= 300) {
          await discard(response);
          this.fail(url.href, via, { reason: "http-error", status, detail: `The host answered ${status}.` });
          return null;
        }

        const body = await this.readBody(response);
        if (body === null) {
          this.fail(url.href, via, {
            reason: "too-large",
            status,
            detail: `The answer is larger than ${this.maxBytes} bytes.`,
          });
          return null;
        }
        const start = body.text.slice(0, PEEK_BYTES);
        const blocked = blockReason(status, response.headers, start);
        if (blocked !== null) {
          this.stop(host, blocked);
          this.fail(url.href, via, {
            reason: "blocked",
            status,
            detail: `${blocked} The tool stopped requesting this host.`,
          });
          return null;
        }
        if (looksLikeHtml(response.headers, start)) {
          this.fail(url.href, via, {
            reason: "not-javascript",
            status,
            detail: `The answer is an HTML page (content type "${response.headers.get("content-type") ?? "none"}").`,
          });
          return null;
        }

        this.downloaded.push({
          url: request.url,
          finalUrl: url.href,
          status,
          bytes: body.bytes,
          programme: programme.name,
          redirects,
          role: request.role,
        });
        return { url: request.url, finalUrl: url.href, body: body.text, headers: response.headers };
      } finally {
        attempt.release();
      }
    }
  }

  /** One address: rate limit, send, and retry what may pass. */
  private async attempt(url: URL, programme: Programme, role: ResourceRequest["role"]): Promise<Attempt> {
    const host = hostOf(url);
    // Headers that cannot be sent as the scope file has them are not sent in some other shape.
    // Nothing is requested, and nothing is tried again: the next attempt would end the same way.
    const notSent = (why: string): Attempt => ({
      ok: false,
      failure: {
        reason: "network-error",
        status: null,
        detail: `Not requested: the request headers of programme "${programme.name}" cannot be sent. ${why}`,
      },
    });
    const known = this.unsendable.get(programme);
    if (known !== undefined) return notSent(known);
    const ownAgent = programme.request.userAgent;
    const headers = requestHeaders(
      [
        // A programme that sets no user agent, or a blank one, gets the default of the tool.
        ["User-Agent", ownAgent !== null && ownAgent.trim().length > 0 ? ownAgent : this.userAgent],
        [
          "Accept",
          role === "source-map" ? "application/json, */*;q=0.1" : "application/javascript, text/javascript, */*;q=0.1",
        ],
      ],
      programme.request.headers,
    );
    if (typeof headers === "string") {
      this.unsendable.set(programme, headers);
      return notSent(headers);
    }
    let semaphore = this.semaphores.get(programme);
    if (semaphore === undefined) {
      semaphore = new Semaphore(programme.request.concurrency);
      this.semaphores.set(programme, semaphore);
    }

    for (let attempt = 0; ; attempt++) {
      const backoff = 1000 * 2 ** attempt * (1 + this.clock.random() * 0.25);
      const release = await semaphore.acquire();
      // The HTTP client may have turned the headers of this programme down while this request stood in line.
      const turnedDownBefore = this.unsendable.get(programme);
      if (turnedDownBefore !== undefined) {
        release();
        return notSent(turnedDownBefore);
      }
      let response: Response;
      let handedOver = false;
      try {
        await this.limiter.wait(host, programme.request.requestsPerSecond);
        // Another request may have got this host stopped while this one waited for its turn.
        const stopReason = this.stopped.get(host);
        if (stopReason !== undefined) {
          release();
          return {
            ok: false,
            failure: { reason: "host-backed-off", status: null, detail: `Not requested: ${stopReason}` },
          };
        }
        // Or the headers may have been turned down while it waited.
        const turnedDown = this.unsendable.get(programme);
        if (turnedDown !== undefined) {
          release();
          return notSent(turnedDown);
        }
        this.requestCount++;
        handedOver = true;
        this.log(`GET ${url.href}`);
        response = await this.fetchImpl(url.href, {
          method: "GET",
          headers,
          redirect: "manual",
          signal: AbortSignal.timeout(this.timeoutMs),
        });
      } catch (error) {
        release();
        const refused = handedOver ? clientRefusal(error) : null;
        if (refused !== null) {
          // The HTTP client turned the request down before it sent anything, over a header it sets itself.
          this.requestCount--;
          const why = `The HTTP client refuses them: ${refused}.`;
          this.unsendable.set(programme, why);
          return notSent(why);
        }
        const timedOut = error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError");
        if (attempt < this.retries) {
          await this.clock.sleep(backoff);
          continue;
        }
        return {
          ok: false,
          failure: {
            reason: timedOut ? "timeout" : "network-error",
            status: null,
            detail: timedOut
              ? `No answer within ${Math.round(this.timeoutMs / 1000)} seconds, after ${attempt + 1} attempts.`
              : `The request failed after ${attempt + 1} attempts: ${describeError(error)}`,
          },
        };
      }

      const status = response.status;
      if (status === 429 || (status === 503 && response.headers.has("retry-after"))) {
        await discard(response);
        release();
        const asked = retryAfterMs(response.headers.get("retry-after"), this.clock.now());
        const pause = Math.max(asked ?? 0, backoff);
        this.limiter.slowDown(host);
        if (attempt < this.retries && pause <= this.maxRetryAfterMs) {
          this.log(
            `${host} answered ${status}; waiting ${Math.ceil(pause / 1000)} s before trying again at a lower rate`,
          );
          this.limiter.pause(host, pause);
          await this.clock.sleep(pause);
          continue;
        }
        const detail =
          asked !== null && asked > this.maxRetryAfterMs
            ? `The host answered ${status} and asked for a pause of ${Math.ceil(asked / 1000)} seconds.`
            : `The host kept answering ${status} after ${attempt + 1} attempts.`;
        this.stop(host, `${host} is rate limiting the tool.`);
        return {
          ok: false,
          failure: { reason: "rate-limited", status, detail: `${detail} The tool stopped requesting this host.` },
        };
      }

      if (status === 401 || status === 403 || status === 406 || status === 503) {
        const start = await peek(response);
        const blocked = blockReason(status, response.headers, start);
        const refusals = status === 503 ? 0 : (this.refusals.get(host) ?? 0) + 1;
        this.refusals.set(host, refusals);
        if (blocked !== null || refusals >= REFUSALS_BEFORE_STOP) {
          release();
          const why = blocked ?? `${host} refused ${refusals} requests in a row.`;
          this.stop(host, why);
          return {
            ok: false,
            failure: { reason: "blocked", status, detail: `${why} The tool stopped requesting this host.` },
          };
        }
        if (status !== 503) {
          release();
          return { ok: false, failure: { reason: "http-error", status, detail: `The host answered ${status}.` } };
        }
      } else {
        this.refusals.set(host, 0);
      }

      if (status >= 500 && status !== 501 && status !== 505) {
        await discard(response);
        release();
        if (attempt < this.retries) {
          await this.clock.sleep(backoff);
          continue;
        }
        return {
          ok: false,
          failure: {
            reason: "http-error",
            status,
            detail: `The host answered ${status} on each of ${attempt + 1} attempts.`,
          },
        };
      }
      return { ok: true, response, release };
    }
  }

  private async readBody(response: Response): Promise<{ text: string; bytes: number } | null> {
    const declared = Number(response.headers.get("content-length") ?? "");
    if (Number.isFinite(declared) && declared > this.maxBytes) {
      await discard(response);
      return null;
    }
    if (response.body === null) return { text: "", bytes: 0 };
    const reader = response.body.getReader() as ReadableStreamDefaultReader<Uint8Array>;
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > this.maxBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return { text: new TextDecoder("utf-8").decode(bytes), bytes: total };
  }

  private stop(host: string, reason: string): void {
    if (!this.stopped.has(host)) {
      this.stopped.set(host, reason);
      this.log(`Backing off from ${host}: ${reason}`);
    }
  }

  private touchNot(url: string, host: string, via: RequestVia, from: string | null): void {
    const key = `${via} ${url} ${from ?? ""}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    this.untouched.push({ url, host, via, from });
    this.log(`Out of scope, not requested: ${url}`);
  }

  private fail(url: string, via: RequestVia, failure: Failure): void {
    this.failed.push({ url, reason: failure.reason, status: failure.status, detail: failure.detail, via });
    this.log(`Failed: ${url} (${failure.reason})`);
  }
}

/**
 * The headers of one request: those of the tool, then those of the programme.
 * Names are compared without regard to case and a later value replaces an
 * earlier one, so no header is sent twice or merged with another.
 *
 * The scope file may hold any string as a value. One that cannot be sent as
 * it is (it has a line break, for example) is not sent in some other shape:
 * the answer is then a sentence that says what is wrong, and the caller sends
 * nothing.
 */
function requestHeaders(
  base: ReadonlyArray<readonly [name: string, value: string]>,
  own: Readonly<Record<string, string>>,
): Headers | string {
  const headers = new Headers();
  for (const [name, value] of [...base, ...Object.entries(own)]) {
    // A header value is one line of text, with nothing around it. The request function would drop a line
    // break or white space at either end without a word.
    if (hasControlCharacter(value)) {
      return `The value of "${name}" has a control character in it, a line break for example.`;
    }
    if (/^[ \t]|[ \t]$/.test(value)) return `The value of "${name}" starts or ends with white space.`;
    // The request function drops "__proto__" in exactly this spelling, and sends "__Proto__" like any other name.
    if (CLIENT_OWNED.has(name.toLowerCase()) || name === "__proto__") {
      return `"${name}" is a header the HTTP client sets, drops or refuses by itself.`;
    }
    try {
      headers.set(name, value);
    } catch (error) {
      return `The value of "${name}" is refused: ${error instanceof Error ? error.message : String(error)}`;
    }
  }
  return headers;
}

/**
 * Headers that the request function of Node does not send as a caller gives
 * them, and that the shared reference does not refuse: it puts its own value
 * in "Sec-Fetch-Mode", and it drops "__proto__". A scope file may name them;
 * a request with them is not made. The headers it refuses outright, such as
 * "Keep-Alive", are refused by the reference too, when the file is loaded.
 */
const CLIENT_OWNED = new Set(["sec-fetch-mode"]);

/** True for any control character but the tab, which may stand inside a header value. */
function hasControlCharacter(text: string): boolean {
  for (let index = 0; index < text.length; index++) {
    const code = text.charCodeAt(index);
    if (code === 0x7f || (code < 0x20 && code !== 0x09)) return true;
  }
  return false;
}

/**
 * What the HTTP client says when it turns a request down before sending it,
 * because of a header it does not let a caller set. The known ones are caught
 * before a request is tried; this is for any other, in this or another
 * version of Node. Null for every other error.
 */
export function clientRefusal(error: unknown): string | null {
  if (!(error instanceof Error)) return null;
  const cause = (error as { cause?: unknown }).cause;
  if (typeof cause !== "object" || cause === null) return null;
  const { code, message } = cause as { code?: unknown; message?: unknown };
  if (code !== "UND_ERR_INVALID_ARG" && code !== "UND_ERR_NOT_SUPPORTED") return null;
  if (typeof message !== "string" || !/\bheader\b/i.test(message)) return null;
  return message;
}

/**
 * The host of an address, written one way however the address spells it, so
 * that a pause or a stop holds for every spelling of a host and the rate is
 * counted once: a name without its trailing dot, and an IPv4-mapped IPv6
 * address as the IPv4 address it stands for. This is the form scope is
 * decided on.
 */
export function hostOf(url: URL): string {
  const canonical = canonicalHostname(url.hostname);
  if (canonical === null) return url.hostname;
  if (canonical.kind === "name") return canonical.name;
  const { version, value } = canonical.address;
  if (version === 6) return url.hostname;
  return [24n, 16n, 8n, 0n].map((shift) => Number((value >> shift) & 0xffn)).join(".");
}

/**
 * The address that a reference found at another address points to, as text
 * whose host can be checked the way it is written. A reference that names a
 * host of its own, as a whole address or as "//host/path", is handed on as it
 * stands, with nothing taken off it and nothing put right. A path, a query or
 * a fragment has no host of its own and gets the one of the address it was
 * found at. Null when the reference is no address.
 */
export function addressOf(reference: string, base: URL): string | null {
  let resolved: URL;
  try {
    resolved = new URL(reference, base);
  } catch {
    return null;
  }
  // Which of the two it is, is decided the way the URL parser decides it: without the characters that it drops.
  const text = withoutWhatAParserDrops(reference);
  if (/^[a-z][a-z0-9+.-]*:/i.test(text)) return reference;
  // Two slashes at the start name a host. To the URL parser a backslash is a slash there, so it names one too.
  if (/^[/\\]{2}/.test(text)) return base.protocol + reference;
  return resolved.href;
}

/** A reference without the characters a URL parser drops from it: spaces and controls at the ends, and tabs and line breaks anywhere. */
function withoutWhatAParserDrops(reference: string): string {
  let start = 0;
  let end = reference.length;
  while (start < end && reference.charCodeAt(start) <= 0x20) start++;
  while (end > start && reference.charCodeAt(end - 1) <= 0x20) end--;
  return reference.slice(start, end).replace(/[\t\n\r]/g, "");
}

/** The host of an address as it is written there, for a record of an address that was not requested. */
function hostText(address: string): string | null {
  const authority = /^[a-z][a-z0-9+.-]*:\/\/([^/?#\\]*)/i.exec(address)?.[1];
  if (authority === undefined) return null;
  const host = authority.slice(authority.lastIndexOf("@") + 1);
  if (host.startsWith("[")) return host.includes("]") ? host.slice(0, host.indexOf("]") + 1) : host;
  return host.replace(/:[0-9]*$/, "");
}

/** An http or https address without credentials, or null. */
export function parseHttpUrl(address: string): URL | null {
  let url: URL;
  try {
    url = new URL(address);
  } catch {
    return null;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return null;
  if (url.username !== "" || url.password !== "") return null;
  if (url.hostname === "") return null;
  url.hash = "";
  return url;
}

async function discard(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Nothing to do: the body is gone either way.
  }
}

/** Reads the start of a body to look for a block page. The rest is dropped. */
async function peek(response: Response): Promise<string> {
  if (response.body === null) return "";
  const reader = response.body.getReader() as ReadableStreamDefaultReader<Uint8Array>;
  try {
    const { value } = await reader.read();
    return value === undefined ? "" : new TextDecoder("utf-8").decode(value.subarray(0, PEEK_BYTES));
  } catch {
    return "";
  } finally {
    try {
      await reader.cancel();
    } catch {
      // Already closed.
    }
  }
}

function describeError(error: unknown): string {
  if (!(error instanceof Error)) return String(error);
  const cause = (error as { cause?: unknown }).cause;
  const code = typeof cause === "object" && cause !== null ? (cause as { code?: unknown }).code : undefined;
  return typeof code === "string" ? `${error.message} (${code})` : error.message;
}
