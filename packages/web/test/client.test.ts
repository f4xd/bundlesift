import type { Report } from "@repo/core";
import { describe, expect, test } from "vitest";
import { createClient, type WorkerLike } from "../src/index.ts";

/** A worker stand-in that records what it is sent and lets the test answer by hand. */
class FakeWorker implements WorkerLike {
  readonly sent: Array<{ type: string; id: string; files: unknown; options?: unknown }> = [];
  private readonly listeners = new Map<string, Set<(event: object) => void>>();

  postMessage(message: unknown): void {
    this.sent.push(message as { type: string; id: string; files: unknown; options?: unknown });
  }

  addEventListener(type: string, listener: (event: object) => void): void {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type)?.add(listener);
  }

  removeEventListener(type: string, listener: (event: object) => void): void {
    this.listeners.get(type)?.delete(listener);
  }

  emit(type: string, event: object): void {
    for (const listener of this.listeners.get(type) ?? []) listener(event);
  }

  listenerCount(): number {
    return [...this.listeners.values()].reduce((total, set) => total + set.size, 0);
  }
}

const REPORT = { kind: "analysis", findings: {} } as unknown as Report;

describe("the promise-based client", () => {
  test("a request is sent in the protocol shape and resolved by its result", async () => {
    const worker = new FakeWorker();
    const client = createClient(worker);
    const progress: string[] = [];
    const pending = client.analyze([{ name: "a.js", source: "a();" }], { site: "example.com" }, (event) =>
      progress.push(`${event.stage} ${event.done}/${event.total}`),
    );
    expect(worker.sent).toHaveLength(1);
    const request = worker.sent[0];
    expect(request).toMatchObject({
      type: "analyze",
      files: [{ name: "a.js", source: "a();" }],
      options: { site: "example.com" },
    });
    const id = request?.id ?? "";
    expect(id.length).toBeGreaterThan(0);

    worker.emit("message", { data: { type: "progress", id, stage: "parse", done: 0, total: 1 } });
    worker.emit("message", { data: { type: "progress", id: "someone-else", stage: "hash", done: 0, total: 1 } });
    worker.emit("message", {
      data: { type: "result", id, report: REPORT, beautified: [{ name: "a.js", source: "a();\n" }] },
    });
    await expect(pending).resolves.toEqual({ report: REPORT, beautified: [{ name: "a.js", source: "a();\n" }] });
    expect(progress).toEqual(["parse 0/1"]);
  });

  test("options are left out of the message when none are given", () => {
    const worker = new FakeWorker();
    void createClient(worker)
      .analyze([{ name: "a.js", source: "" }])
      .catch(() => undefined);
    expect("options" in (worker.sent[0] ?? {})).toBe(false);
  });

  test("several requests can be pending; each gets its own answer", async () => {
    const worker = new FakeWorker();
    const client = createClient(worker);
    const first = client.analyze([{ name: "1.js", source: "" }]);
    const second = client.analyze([{ name: "2.js", source: "" }]);
    const [a, b] = worker.sent.map((message) => message.id);
    expect(a).not.toBe(b);
    worker.emit("message", { data: { type: "error", id: b, message: "second failed" } });
    worker.emit("message", { data: { type: "result", id: a, report: REPORT } });
    await expect(second).rejects.toThrow("second failed");
    await expect(first).resolves.toEqual({ report: REPORT, beautified: [] });
  });

  test("two clients on one worker do not answer each other's requests", () => {
    const worker = new FakeWorker();
    void createClient(worker)
      .analyze([{ name: "a.js", source: "" }])
      .catch(() => undefined);
    void createClient(worker)
      .analyze([{ name: "b.js", source: "" }])
      .catch(() => undefined);
    expect(new Set(worker.sent.map((message) => message.id)).size).toBe(2);
  });

  test("a worker error rejects everything that is pending", async () => {
    const worker = new FakeWorker();
    const client = createClient(worker);
    const first = client.analyze([{ name: "1.js", source: "" }]);
    const second = client.analyze([{ name: "2.js", source: "" }]);
    worker.emit("error", { message: "Script error." });
    await expect(first).rejects.toThrow("Script error.");
    await expect(second).rejects.toThrow("Script error.");
    const third = client.analyze([{ name: "3.js", source: "" }]);
    worker.emit("messageerror", {});
    await expect(third).rejects.toThrow("could not be read");
  });

  test("dispose stops listening and rejects what is pending", async () => {
    const worker = new FakeWorker();
    const client = createClient(worker);
    expect(worker.listenerCount()).toBe(3);
    const pending = client.analyze([{ name: "a.js", source: "" }]);
    client.dispose();
    client.dispose();
    await expect(pending).rejects.toThrow("disposed before the analysis finished");
    expect(worker.listenerCount()).toBe(0);
    await expect(client.analyze([{ name: "b.js", source: "" }])).rejects.toThrow("This client was disposed.");
  });

  test("messages that are not for this client are ignored", () => {
    const worker = new FakeWorker();
    void createClient(worker)
      .analyze([{ name: "a.js", source: "" }])
      .catch(() => undefined);
    expect(() => {
      worker.emit("message", { data: null });
      worker.emit("message", { data: "text" });
      worker.emit("message", { data: { type: "result" } });
      worker.emit("message", {});
    }).not.toThrow();
  });

  test("a message that cannot be posted rejects the request", async () => {
    const worker = new FakeWorker();
    worker.postMessage = () => {
      throw new Error("could not be cloned");
    };
    await expect(createClient(worker).analyze([{ name: "a.js", source: "" }])).rejects.toThrow("could not be cloned");
  });
});
