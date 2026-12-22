import type { Report } from "@repo/core";
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { largeMinifiedBundle } from "../../core/test/fixtures.ts";
import type { AnalysisClient, WorkerLike } from "../src/index.ts";
import { DIST } from "./built.ts";
import { exchange, startWorker, type ThreadWorker } from "./worker-thread.ts";

const sample = readFileSync(new URL("../sample/sample-bundle.js", import.meta.url), "utf8");

let worker: ThreadWorker;

beforeAll(async () => {
  worker = await startWorker();
});

afterAll(async () => {
  await worker.terminate();
});

describe("the worker protocol, against the built worker.js", () => {
  test("analyze is answered with progress, then a result that carries the same id", async () => {
    const answers = await exchange(worker, {
      type: "analyze",
      id: "job-1",
      files: [{ name: "sample-bundle.js", source: sample }],
      options: { site: "example.com" },
    });
    expect(answers.every((answer) => answer["id"] === "job-1")).toBe(true);
    const kinds = answers.map((answer) => answer["type"]);
    expect(kinds.slice(0, -1).every((kind) => kind === "progress")).toBe(true);
    expect(kinds.at(-1)).toBe("result");
    expect(
      answers
        .slice(0, -1)
        .map((answer) => `${String(answer["stage"])} ${String(answer["done"])}/${String(answer["total"])}`),
    ).toEqual(["hash 0/1", "hash 1/1", "parse 0/1", "beautify 0/1", "extract 0/1", "extract 1/1", "report 1/1"]);
    const result = answers.at(-1) as { report: Report; beautified?: unknown };
    expect(result.report.kind).toBe("analysis");
    expect(result.report.files[0]?.name).toBe("sample-bundle.js");
    expect(result.report.options.sites).toEqual(["example.com"]);
    expect(result.report.findings.endpoints.length).toBeGreaterThan(10);
    expect("beautified" in result).toBe(false);
  });

  test("requests are answered one after the other, each under its own id", async () => {
    const [first, second] = await Promise.all([
      exchange(worker, { type: "analyze", id: "a", files: [{ name: "a.js", source: 'fetch("/api/a");' }] }),
      exchange(worker, { type: "analyze", id: "b", files: [{ name: "b.js", source: 'fetch("/api/b");' }] }),
    ]);
    const pathOf = (answers: Array<Record<string, unknown>> | undefined, id: string): string | undefined =>
      (answers?.find((answer) => answer["type"] === "result" && answer["id"] === id) as { report: Report } | undefined)
        ?.report.findings.endpoints[0]?.path;
    expect(pathOf(first, "a")).toBe("/api/a");
    expect(pathOf(second, "b")).toBe("/api/b");
  });

  test("the beautified copies come back only when asked for", async () => {
    const source = `var a=function(e){return e+1};${"a(1);".repeat(300)}`;
    const answers = await exchange(worker, {
      type: "analyze",
      id: "pretty",
      files: [{ name: "m.js", source }],
      options: { includeBeautified: true },
    });
    const result = answers.at(-1) as { beautified: Array<{ name: string; source: string }> };
    expect(result.beautified).toHaveLength(1);
    expect(result.beautified[0]?.source.split("\n").length).toBeGreaterThan(100);
  });

  test("input above the size limit is refused with a message for the person at the page", async () => {
    const answers = await exchange(worker, {
      type: "analyze",
      id: "big",
      files: [{ name: "big.js", source: "x".repeat(3 * 1024 * 1024) }],
      options: { maxTotalBytes: 1024 * 1024 },
    });
    expect(answers).toEqual([
      {
        type: "error",
        id: "big",
        message:
          "That is 3.0 MB of JavaScript. This page analyses up to 1.0 MB at a time; the command line tool takes larger bundles.",
      },
    ]);
  });

  test("the default limit is 20 MB and a request cannot raise it past 64 MB", async () => {
    const source = "x".repeat(21 * 1024 * 1024);
    const byDefault = await exchange(worker, { type: "analyze", id: "d", files: [{ name: "d.js", source }] });
    expect(byDefault[0]?.["message"]).toContain("up to 20 MB at a time");
    const raised = await exchange(worker, {
      type: "analyze",
      id: "r",
      files: [{ name: "r.js", source: source + source + source + source }],
      options: { maxTotalBytes: 10 ** 12 },
    });
    expect(raised[0]?.["message"]).toContain("up to 64 MB at a time");
  });

  test("messages it does not understand get an error, never silence", async () => {
    const cases: Array<[unknown, string, string]> = [
      [{ type: "analyse", id: "x1", files: [] }, "x1", "Unknown message"],
      [{ type: "analyze", files: [{ name: "a.js", source: "" }] }, "", "no id"],
      [{ type: "analyze", id: "x3", files: [] }, "x3", "no files"],
      [{ type: "analyze", id: "x4", files: [{ name: "a.js" }] }, "x4", "Each file needs a name and its source"],
      [
        { type: "analyze", id: "x5", files: Array.from({ length: 201 }, () => ({ name: "a.js", source: "" })) },
        "x5",
        "at most 200",
      ],
      ["just a string", "", "Unknown message"],
      [null, "", "Unknown message"],
    ];
    for (const [message, id, text] of cases) {
      const answers = await exchange(worker, message);
      expect(answers).toHaveLength(1);
      expect(answers[0]).toMatchObject({ type: "error", id });
      expect(String(answers[0]?.["message"])).toContain(text);
    }
  });

  test("code that does not parse still gives a result, with the fallback named", async () => {
    const answers = await exchange(worker, {
      type: "analyze",
      id: "broken",
      files: [{ name: "b.js", source: 'fetch("/api/x");\nfunction ( {' }],
    });
    const result = answers.at(-1) as { type: string; report: Report };
    expect(result.type).toBe("result");
    expect(result.report.files[0]?.parse.mode).toBe("tolerant");
  });

  test("a 5 MB minified bundle goes through, with progress between stages", async () => {
    const source = largeMinifiedBundle(5 * 1024 * 1024);
    const times: Array<{ stage: string; at: number }> = [];
    const started = performance.now();
    const listener = (event: object): void => {
      const data = (event as { data: Record<string, unknown> }).data;
      if (data["id"] === "five")
        times.push({
          stage: String(data["type"] === "progress" ? data["stage"] : data["type"]),
          at: performance.now() - started,
        });
    };
    worker.addEventListener("message", listener);
    const answers = await exchange(worker, { type: "analyze", id: "five", files: [{ name: "big.min.js", source }] });
    worker.removeEventListener("message", listener);
    expect(answers.at(-1)?.["type"]).toBe("result");
    // No gap between two messages may be long: that is how long the worker is silent.
    let longest = 0;
    for (let i = 1; i < times.length; i++) longest = Math.max(longest, (times[i]?.at ?? 0) - (times[i - 1]?.at ?? 0));
    process.stderr.write(
      `5 MB in the built worker: ${Math.round(times.at(-1)?.at ?? 0)} ms in all, longest silent stretch ${Math.round(longest)} ms\n`,
    );
    expect(longest).toBeLessThan(20_000);
    expect(new Set(times.map((time) => time.stage))).toEqual(
      new Set(["hash", "parse", "beautify", "extract", "report", "result"]),
    );
  });
});

describe("the client, from the built index.js, with the built worker", () => {
  test("analyze resolves with the report and reports progress on the way", async () => {
    const module = (await import(/* @vite-ignore */ `${DIST}index.js`)) as {
      createClient(worker: WorkerLike): AnalysisClient;
      SAMPLE_OPTIONS: { site: string };
    };
    const client = module.createClient(worker);
    const stages: string[] = [];
    const outcome = await client.analyze(
      [{ name: "sample-bundle.js", source: sample }],
      module.SAMPLE_OPTIONS,
      (progress) => stages.push(progress.stage),
    );
    expect(outcome.report.summary.files).toBe(1);
    expect(outcome.beautified).toEqual([]);
    expect([...new Set(stages)]).toEqual(["hash", "parse", "beautify", "extract", "report"]);
    await expect(client.analyze([])).rejects.toThrow("no files");
    client.dispose();
    await expect(client.analyze([{ name: "a.js", source: "" }])).rejects.toThrow("disposed");
  });
});
