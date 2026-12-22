import { analyze, type ProgressStage } from "@repo/core";
import { describe, expect, test } from "vitest";
import { largeMinifiedBundle } from "./fixtures.ts";

/**
 * The browser build has to get through a 5 MB minified bundle without any one
 * stage holding the worker for long. The limit here is generous, because test
 * machines differ; the point is to catch a stage that goes quadratic.
 */
const STAGE_LIMIT_MS = 20_000;

describe("a 5 MB minified bundle", () => {
  test("is analysed stage by stage within the time limit", () => {
    const source = largeMinifiedBundle(5 * 1024 * 1024);
    expect(source.length).toBeGreaterThanOrEqual(5 * 1024 * 1024);
    expect(source.includes("\n")).toBe(false);

    const durations = new Map<ProgressStage, number>();
    const order: ProgressStage[] = [];
    let last = performance.now();
    let current: ProgressStage | null = null;
    const result = analyze([{ name: "big.min.js", source }], {
      onProgress: ({ stage }) => {
        const now = performance.now();
        if (current !== null) durations.set(current, (durations.get(current) ?? 0) + (now - last));
        if (order[order.length - 1] !== stage) order.push(stage);
        current = stage;
        last = now;
      },
    });
    if (current !== null) durations.set(current, (durations.get(current) ?? 0) + (performance.now() - last));

    expect(order).toEqual(["hash", "parse", "beautify", "extract", "report"]);
    for (const [stage, duration] of durations) {
      expect(duration, `stage ${stage} took ${Math.round(duration)} ms`).toBeLessThan(STAGE_LIMIT_MS);
    }
    const file = result.report.files[0];
    expect(file).toMatchObject({ minified: true, beautified: true, parse: { mode: "module", issues: [] } });
    expect(result.report.findings.endpoints.length).toBeGreaterThan(20);
    expect(result.report.findings.endpoints[0]?.location.beautifiedLine).toBeGreaterThan(1);
    // Kept for the build notes: how long each stage took on this machine.
    process.stderr.write(
      `5 MB bundle, per stage (ms): ${[...durations].map(([stage, duration]) => `${stage} ${Math.round(duration)}`).join(", ")}\n`,
    );
  });
});
