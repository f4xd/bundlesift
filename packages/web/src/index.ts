/**
 * The browser build. This entry holds the types and a small client; the
 * engine itself runs in the worker (worker.js), which the page starts.
 */
export { createClient, type AnalysisClient, type AnalysisOutcome, type WorkerLike } from "./client.ts";
export {
  DEFAULT_MAX_BYTES,
  HARD_MAX_BYTES,
  MAX_FILES,
  type AnalyzeRequest,
  type ErrorMessage,
  type ProgressMessage,
  type ResultMessage,
  type WorkerAnalyzeOptions,
  type WorkerFile,
  type WorkerRequest,
  type WorkerResponse,
} from "./protocol.ts";
export type * from "@repo/core/types";

/** Options that suit the sample bundle: its own site is example.com. */
export const SAMPLE_OPTIONS: { site: string } = { site: "example.com" };
