/**
 * Recognising an answer that means "go away": a challenge or a block page.
 * The tool does not try to get past one. It stops asking that host and says so.
 */

const BLOCK_STATUSES = new Set([401, 403, 406, 429, 503]);

const BLOCK_MARKERS = [
  "captcha",
  "challenge-platform",
  "just a moment",
  "attention required",
  "access denied",
  "request blocked",
  "request was rejected",
  "requested url was rejected",
  "unusual traffic",
  "are you a robot",
  "bot detection",
  "pardon our interruption",
  "security check",
];

/** Markers that are telling even in a page served with status 200. */
const CHALLENGE_MARKERS = [
  "captcha",
  "challenge-platform",
  "just a moment",
  "are you a robot",
  "pardon our interruption",
];

/** Returns why an answer looks like a block, or null when it does not. */
export function blockReason(status: number, headers: Headers, bodyStart: string): string | null {
  const mitigated = headers.get("cf-mitigated");
  if (mitigated !== null && mitigated.toLowerCase().includes("challenge")) {
    return "The host answered with a challenge (cf-mitigated header).";
  }
  const body = bodyStart.toLowerCase();
  if (BLOCK_STATUSES.has(status)) {
    const marker = BLOCK_MARKERS.find((candidate) => body.includes(candidate));
    if (marker !== undefined) return `The host answered ${status} with a block page ("${marker}").`;
    return null;
  }
  if (status >= 200 && status < 300 && looksLikeHtml(headers, bodyStart)) {
    const marker = CHALLENGE_MARKERS.find((candidate) => body.includes(candidate));
    if (marker !== undefined) return `The host answered with a challenge page ("${marker}") instead of the file.`;
  }
  return null;
}

export function looksLikeHtml(headers: Headers, bodyStart: string): boolean {
  const type = (headers.get("content-type") ?? "").toLowerCase();
  if (type.includes("text/html") || type.includes("application/xhtml")) return true;
  if (type.length > 0 && !type.includes("text/plain") && !type.includes("octet-stream")) return false;
  return /^\s*(?:<!doctype html|<html[\s>])/i.test(bodyStart);
}

/** Reads a Retry-After header: seconds, or a date. Returns milliseconds from now, or null. */
export function retryAfterMs(value: string | null, now: number): number | null {
  if (value === null) return null;
  const text = value.trim();
  if (/^\d+$/.test(text)) return Number(text) * 1000;
  const date = Date.parse(text);
  if (Number.isNaN(date)) return null;
  return Math.max(0, date - now);
}
