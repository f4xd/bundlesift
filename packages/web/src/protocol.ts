import type { BeautifiedFile, ProgressStage, Report } from "@repo/core/types";

/**
 * Messages between a page and the analysis worker. They are plain data, so
 * they survive the structured clone that a worker boundary applies.
 */

/** Options a page can send. The engine options that are functions cannot cross to a worker and are left out. */
export interface WorkerAnalyzeOptions {
  /** Site or sites the bundle belongs to. Hosts under them are grouped as same-site. */
  site?: string | string[];
  /** Show secret candidates in full. Off by default. */
  revealSecrets?: boolean;
  /** Refuse more input than this many bytes. The worker has its own ceiling, HARD_MAX_BYTES. */
  maxTotalBytes?: number;
  /** How many further locations to keep per finding. */
  maxLocations?: number;
  /** Send the beautified copies back with the result. */
  includeBeautified?: boolean;
  /** Put this time in the report as generatedAt. */
  generatedAt?: string;
}

export interface WorkerFile {
  name: string;
  source: string;
}

export interface AnalyzeRequest {
  type: "analyze";
  /** Chosen by the page. Every answer to this request carries it. */
  id: string;
  files: WorkerFile[];
  options?: WorkerAnalyzeOptions;
}

export interface ProgressMessage {
  type: "progress";
  id: string;
  stage: ProgressStage;
  /** Files finished for this stage. */
  done: number;
  total: number;
}

export interface ResultMessage {
  type: "result";
  id: string;
  report: Report;
  /** Present only when the request asked for the beautified copies. */
  beautified?: BeautifiedFile[];
}

export interface ErrorMessage {
  type: "error";
  id: string;
  /** Written for the person at the page. */
  message: string;
}

export type WorkerRequest = AnalyzeRequest;
export type WorkerResponse = ProgressMessage | ResultMessage | ErrorMessage;

/** What the worker accepts when a request sets no limit: 20 MB in total. */
export const DEFAULT_MAX_BYTES: number = 20 * 1024 * 1024;
/** The most a request can raise the limit to: 64 MB in total. */
export const HARD_MAX_BYTES: number = 64 * 1024 * 1024;
/** The most files one request may carry. */
export const MAX_FILES: number = 200;
