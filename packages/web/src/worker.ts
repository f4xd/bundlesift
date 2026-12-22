import { analyze, AnalysisError, type AnalyzeOptions } from "@repo/core";
import {
  DEFAULT_MAX_BYTES,
  HARD_MAX_BYTES,
  MAX_FILES,
  type WorkerAnalyzeOptions,
  type WorkerFile,
  type WorkerResponse,
} from "./protocol.ts";

/**
 * The analysis worker. It answers "analyze" messages with progress, then a
 * result or an error. It reads the text it is given and nothing else: there is
 * no network code in this file or in anything it imports, and the build is
 * checked for that (test/worker-build.test.ts).
 */

/** The part of the worker global scope this file uses. */
interface WorkerScope {
  onmessage: ((event: { data: unknown }) => void) | null;
  postMessage(message: WorkerResponse): void;
}

const scope = globalThis as unknown as WorkerScope;

function megabytes(bytes: number): string {
  const value = bytes / (1024 * 1024);
  return `${value >= 10 ? Math.round(value) : value.toFixed(1)} MB`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readFiles(value: unknown): WorkerFile[] | string {
  if (!Array.isArray(value) || value.length === 0)
    return "The request has no files. Send at least one file with a name and its source.";
  if (value.length > MAX_FILES) return `The request has ${value.length} files. Send at most ${MAX_FILES} at a time.`;
  const files: WorkerFile[] = [];
  for (const entry of value as unknown[]) {
    if (!isRecord(entry) || typeof entry["name"] !== "string" || typeof entry["source"] !== "string") {
      return "Each file needs a name and its source, both as text.";
    }
    files.push({ name: entry["name"], source: entry["source"] });
  }
  return files;
}

function readOptions(value: unknown): { options: AnalyzeOptions; includeBeautified: boolean } {
  const given: WorkerAnalyzeOptions = isRecord(value) ? value : {};
  const options: AnalyzeOptions = {};
  let limit = DEFAULT_MAX_BYTES;
  if (typeof given.maxTotalBytes === "number" && Number.isFinite(given.maxTotalBytes) && given.maxTotalBytes > 0) {
    limit = Math.min(given.maxTotalBytes, HARD_MAX_BYTES);
  }
  options.maxTotalBytes = limit;
  if (typeof given.site === "string") options.site = given.site;
  else if (Array.isArray(given.site))
    options.site = given.site.filter((site): site is string => typeof site === "string");
  if (given.revealSecrets === true) options.revealSecrets = true;
  if (typeof given.maxLocations === "number" && given.maxLocations >= 0)
    options.maxLocations = Math.floor(given.maxLocations);
  if (typeof given.generatedAt === "string") options.generatedAt = given.generatedAt;
  const includeBeautified = given.includeBeautified === true;
  if (includeBeautified) options.includeBeautified = true;
  return { options, includeBeautified };
}

function handle(data: unknown): void {
  const message = isRecord(data) ? data : {};
  const id = typeof message["id"] === "string" ? message["id"] : "";
  const fail = (text: string): void => scope.postMessage({ type: "error", id, message: text });

  if (message["type"] !== "analyze") {
    fail('Unknown message. This worker understands { type: "analyze", id, files, options }.');
    return;
  }
  if (id.length === 0) {
    fail("The request has no id. Give each request a text id; the answers carry it.");
    return;
  }
  const files = readFiles(message["files"]);
  if (typeof files === "string") {
    fail(files);
    return;
  }
  const { options, includeBeautified } = readOptions(message["options"]);
  const limit = options.maxTotalBytes ?? DEFAULT_MAX_BYTES;
  // A cheap first check on the size, before anything is hashed or parsed.
  const characters = files.reduce((total, file) => total + file.source.length, 0);
  const tooLarge = (bytes: number): string =>
    `That is ${megabytes(bytes)} of JavaScript. This page analyses up to ${megabytes(limit)} at a time; the command line tool takes larger bundles.`;
  if (characters > limit) {
    fail(tooLarge(characters));
    return;
  }

  try {
    const result = analyze(files, {
      ...options,
      onProgress: ({ stage, done, total }) => scope.postMessage({ type: "progress", id, stage, done, total }),
    });
    scope.postMessage(
      includeBeautified
        ? { type: "result", id, report: result.report, beautified: result.beautified }
        : { type: "result", id, report: result.report },
    );
  } catch (error) {
    if (error instanceof AnalysisError) {
      fail(
        error.code === "too-large"
          ? tooLarge(files.reduce((total, file) => total + file.source.length, 0))
          : error.message,
      );
    } else {
      fail(`The analysis stopped on an unexpected error: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
}

scope.onmessage = (event) => {
  handle(event.data);
};
