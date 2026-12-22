import { sha256Hex } from "@repo/core";
import { createHash } from "node:crypto";
import { describe, expect, test } from "vitest";
import { base64ToText, decodeJwt } from "../src/util/base64.ts";
import { shannonEntropy } from "../src/util/entropy.ts";
import { excerpt, LineIndex } from "../src/util/text.ts";
import { generator } from "./fixtures.ts";

describe("SHA-256", () => {
  test("matches the platform implementation at every padding boundary", () => {
    const random = generator(42);
    for (const length of [0, 1, 3, 54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 1000, 65537]) {
      const bytes = new Uint8Array(length);
      for (let i = 0; i < length; i++) bytes[i] = Math.floor(random() * 256);
      expect(sha256Hex(bytes), `length ${length}`).toBe(createHash("sha256").update(bytes).digest("hex"));
    }
  });
});

describe("line index", () => {
  test("LF, CRLF and CR line ends", () => {
    const text = "one\ntwo\r\nthree\rfour";
    const index = new LineIndex(text);
    expect(index.lineCount).toBe(4);
    expect(index.locate(text.indexOf("one"))).toEqual({ line: 1, column: 1 });
    expect(index.locate(text.indexOf("two") + 1)).toEqual({ line: 2, column: 2 });
    expect(index.locate(text.indexOf("three"))).toEqual({ line: 3, column: 1 });
    expect(index.locate(text.indexOf("four") + 3)).toEqual({ line: 4, column: 4 });
    expect(index.locate(9999)).toEqual({ line: 4, column: 5 });
    expect(index.maxLineLength).toBe(5);
  });
});

describe("excerpts", () => {
  test("a short line is shown whole and a long one as a window", () => {
    const short = "  const a = 1;  ";
    expect(excerpt(short, new LineIndex(short), 8, [])).toBe("const a = 1;");
    const long = `${"a".repeat(300)}TARGET${"b".repeat(300)}`;
    const cut = excerpt(long, new LineIndex(long), 300, []);
    expect(cut.startsWith("…")).toBe(true);
    expect(cut.endsWith("…")).toBe(true);
    expect(cut).toContain("TARGET");
    expect(cut.length).toBe(162);
  });

  test("masked ranges are replaced, also when the window cuts through one", () => {
    const text = 'key = "SECRETSECRETSECRET"; other();';
    const lines = new LineIndex(text);
    const start = text.indexOf("SECRET");
    const masked = excerpt(text, lines, 0, [{ start, end: start + 18, replacement: "SE…ET" }]);
    expect(masked).toBe('key = "SE…ET"; other();');
    const long = `${"x".repeat(100)}${"S".repeat(200)}`;
    const partial = excerpt(long, new LineIndex(long), 0, [{ start: 100, end: 300, replacement: "SS…SS" }]);
    expect(partial).not.toContain("SSS");
    expect(partial).toContain("[redacted]");
  });
});

describe("small helpers", () => {
  test("base64 in both alphabets, and tokens", () => {
    expect(base64ToText("aGVsbG8gd29ybGQ=")).toBe("hello world");
    expect(base64ToText("aGVsbG8gd29ybGQ")).toBe("hello world");
    expect(base64ToText("4pyT")).toBe("✓");
    expect(base64ToText("not base64!")).toBeNull();
    const token = [
      Buffer.from('{"alg":"HS256"}').toString("base64url"),
      Buffer.from('{"sub":"1"}').toString("base64url"),
      "sig",
    ].join(".");
    expect(decodeJwt(token)).toEqual({ header: { alg: "HS256" }, payload: { sub: "1" } });
    expect(decodeJwt("a.b")).toBeNull();
    expect(decodeJwt("bm90.anNvbg.sig")).toBeNull();
  });

  test("entropy", () => {
    expect(shannonEntropy("")).toBe(0);
    expect(shannonEntropy("aaaa")).toBe(0);
    expect(shannonEntropy("abcd")).toBe(2);
  });
});
