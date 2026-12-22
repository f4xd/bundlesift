import type { BeautifiedFile, Report } from "@repo/core/types";
import type { AnalyzeRequest, ProgressMessage, WorkerAnalyzeOptions, WorkerFile, WorkerResponse } from "./protocol.ts";

/**
 * The part of a Worker the client uses. A browser Worker fits as it is; so
 * does anything else with the same three methods.
 */
export interface WorkerLike {
  postMessage(message: unknown): void;
  addEventListener(type: string, listener: (event: object) => void): void;
  removeEventListener(type: string, listener: (event: object) => void): void;
}

export interface AnalysisOutcome {
  report: Report;
  /** Filled only when the options asked for the beautified copies. */
  beautified: BeautifiedFile[];
}

export interface AnalysisClient {
  /**
   * Sends files to the worker and resolves with the report. Rejects with an
   * Error that carries the worker's message when the analysis cannot be done.
   */
  analyze(
    files: WorkerFile[],
    options?: WorkerAnalyzeOptions,
    onProgress?: (progress: Omit<ProgressMessage, "type" | "id">) => void,
  ): Promise<AnalysisOutcome>;
  /** Stops listening and rejects what is still pending. It does not terminate the worker. */
  dispose(): void;
}

interface Pending {
  resolve(outcome: AnalysisOutcome): void;
  reject(error: Error): void;
  onProgress: ((progress: Omit<ProgressMessage, "type" | "id">) => void) | undefined;
}

let clients = 0;

/** Wraps a worker in a promise-based client. Several requests may be pending at once. */
export function createClient(worker: WorkerLike): AnalysisClient {
  const pending = new Map<string, Pending>();
  const prefix = `c${++clients}-`;
  let counter = 0;
  let disposed = false;

  const rejectAll = (reason: string): void => {
    for (const entry of pending.values()) entry.reject(new Error(reason));
    pending.clear();
  };

  const onMessage = (event: object): void => {
    const message = (event as { data?: unknown }).data as Partial<WorkerResponse> | null | undefined;
    if (message === null || message === undefined || typeof message.id !== "string") return;
    const entry = pending.get(message.id);
    if (entry === undefined) return;
    if (message.type === "progress") {
      const progress = message as ProgressMessage;
      entry.onProgress?.({ stage: progress.stage, done: progress.done, total: progress.total });
    } else if (message.type === "result" && message.report !== undefined) {
      pending.delete(message.id);
      entry.resolve({ report: message.report, beautified: message.beautified ?? [] });
    } else if (message.type === "error") {
      pending.delete(message.id);
      entry.reject(new Error(typeof message.message === "string" ? message.message : "The analysis failed."));
    }
  };
  const onError = (event: object): void => {
    const text = (event as { message?: unknown }).message;
    rejectAll(typeof text === "string" && text.length > 0 ? text : "The analysis worker stopped with an error.");
  };
  const onMessageError = (): void => {
    rejectAll("A message from the analysis worker could not be read.");
  };

  worker.addEventListener("message", onMessage);
  worker.addEventListener("error", onError);
  worker.addEventListener("messageerror", onMessageError);

  return {
    analyze(files, options, onProgress) {
      if (disposed) return Promise.reject(new Error("This client was disposed."));
      const id = `${prefix}${++counter}`;
      const request: AnalyzeRequest =
        options === undefined ? { type: "analyze", id, files } : { type: "analyze", id, files, options };
      return new Promise<AnalysisOutcome>((resolve, reject) => {
        pending.set(id, { resolve, reject, onProgress });
        try {
          worker.postMessage(request);
        } catch (error) {
          pending.delete(id);
          reject(error instanceof Error ? error : new Error(String(error)));
        }
      });
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      worker.removeEventListener("message", onMessage);
      worker.removeEventListener("error", onError);
      worker.removeEventListener("messageerror", onMessageError);
      rejectAll("The client was disposed before the analysis finished.");
    },
  };
}
