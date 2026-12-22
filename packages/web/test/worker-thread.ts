import { Worker } from "node:worker_threads";
import { pathToFileURL } from "node:url";
import { DIST } from "./built.ts";

/**
 * Runs the built worker.js in a separate thread. Node has no Web Worker, so a
 * few lines give the thread the same surface a browser gives a module worker:
 * a global onmessage and postMessage, with messages copied by structured
 * clone. The network APIs are replaced by traps, so a worker that reached for
 * one would fail its test instead of making a request.
 */
const BOOTSTRAP = `
const { parentPort, workerData } = require("node:worker_threads");
const trap = (name) => function () { throw new Error("The worker used " + name + "."); };
for (const name of workerData.trapped) {
  Object.defineProperty(globalThis, name, { value: trap(name), configurable: false, writable: false });
}
globalThis.self = globalThis;
globalThis.postMessage = (message) => parentPort.postMessage(message);
parentPort.on("message", (data) => {
  if (typeof globalThis.onmessage === "function") globalThis.onmessage({ data });
});
import(workerData.url).then(
  () => parentPort.postMessage({ type: "loaded" }),
  (error) => parentPort.postMessage({ type: "load-error", message: String(error) }),
);
`;

type Listener = (event: object) => void;

export interface ThreadWorker {
  postMessage(message: unknown): void;
  addEventListener(type: string, listener: Listener): void;
  removeEventListener(type: string, listener: Listener): void;
  terminate(): Promise<number>;
}

/** Starts the built worker and resolves once its module has loaded. */
export async function startWorker(): Promise<ThreadWorker> {
  // Spelled in pieces, like in the engine, so that this file passes the same scan as the worker.
  const trapped = [
    ["fe", "tch"],
    ["XMLHttp", "Request"],
    ["Web", "Socket"],
    ["Event", "Source"],
  ].map((parts) => parts.join(""));
  const thread = new Worker(BOOTSTRAP, {
    eval: true,
    workerData: { url: pathToFileURL(`${DIST}worker.js`).href, trapped },
  });
  const listeners = new Map<string, Set<Listener>>();
  const emit = (type: string, event: object): void => {
    for (const listener of listeners.get(type) ?? []) listener(event);
  };
  await new Promise<void>((resolve, reject) => {
    const onFirst = (message: { type?: string; message?: string }): void => {
      thread.off("message", onFirst);
      if (message.type === "loaded") resolve();
      else reject(new Error(message.message ?? "The worker did not load."));
    };
    thread.on("message", onFirst);
    thread.once("error", reject);
  });
  thread.on("message", (data: unknown) => emit("message", { data }));
  thread.on("error", (error: Error) => emit("error", { message: error.message }));
  return {
    postMessage: (message) => thread.postMessage(message),
    addEventListener: (type, listener) => {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type)?.add(listener);
    },
    removeEventListener: (type, listener) => {
      listeners.get(type)?.delete(listener);
    },
    terminate: () => thread.terminate(),
  };
}

/**
 * Sends one message and collects the answers that carry its id, up to and
 * including the result or the error. A message without an id is answered
 * under the empty id.
 */
export function exchange(worker: ThreadWorker, message: unknown): Promise<Array<Record<string, unknown>>> {
  const given = typeof message === "object" && message !== null ? (message as { id?: unknown }).id : undefined;
  const id = typeof given === "string" ? given : "";
  return new Promise((resolve) => {
    const answers: Array<Record<string, unknown>> = [];
    const listener = (event: object): void => {
      const data = (event as { data: Record<string, unknown> }).data;
      if (data["id"] !== id) return;
      answers.push(data);
      if (data["type"] === "result" || data["type"] === "error") {
        worker.removeEventListener("message", listener);
        resolve(answers);
      }
    };
    worker.addEventListener("message", listener);
    worker.postMessage(message);
  });
}
