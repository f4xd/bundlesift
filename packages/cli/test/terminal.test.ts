import type { Report } from "@repo/core";
import { afterEach, describe, expect, test } from "vitest";
import { plainJson, visible, visibleLine } from "../src/terminal.ts";
import { cleanUp, cli } from "./harness.ts";
import { FakeNetwork, script } from "./support.ts";

afterEach(cleanUp);

/** Every character that a terminal acts on or that does not show, as this tool counts them. */
const UNSEEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]|(?! )\p{Zs}/gu;
const unseenIn = (text: string, keep: string[]): string[] =>
  [...text.matchAll(UNSEEN)].map((match) => match[0]).filter((character) => !keep.includes(character));

/** One of each kind: C0, DEL, C1, format, separators, ignorable, a space that is not the plain one, a tag character. */
const SAMPLES: Array<[character: string, shown: string, json: string]> = [
  ["\x1b", "\\u{1b}", "\\u001b"],
  ["\x07", "\\u{7}", "\\u0007"],
  ["\r", "\\u{d}", "\\r"],
  ["\x7f", "\\u{7f}", "\\u007f"],
  ["\x9b", "\\u{9b}", "\\u009b"],
  ["\u{ad}", "\\u{ad}", "\\u00ad"],
  ["\u{200b}", "\\u{200b}", "\\u200b"],
  ["\u{202e}", "\\u{202e}", "\\u202e"],
  ["\u{2028}", "\\u{2028}", "\\u2028"],
  ["\u{2029}", "\\u{2029}", "\\u2029"],
  ["\u{feff}", "\\u{feff}", "\\ufeff"],
  ["\u{fe0f}", "\\u{fe0f}", "\\ufe0f"],
  ["\u{34f}", "\\u{34f}", "\\u034f"],
  ["\u{3164}", "\\u{3164}", "\\u3164"],
  ["\u{a0}", "\\u{a0}", "\\u00a0"],
  ["\u{e0001}", "\\u{e0001}", "\\udb40\\udc01"],
];

describe("text that leaves the tool", () => {
  test("characters a terminal acts on, or that do not show, are written out", () => {
    for (const [character, shown] of SAMPLES) {
      expect(visibleLine(`a${character}b${character}c`), shown).toBe(`a${shown}b${shown}c`);
      expect(visible(`a${character}b${character}c`), shown).toBe(`a${shown}b${shown}c`);
    }
    // Ordinary text is left alone, in any script.
    for (const text of ["plain text, with: punctuation!", "caf\u{e9} na\u{ef}ve", "\u{65e5}\u{672c}\u{8a9e}", "a b"]) {
      expect(visibleLine(text)).toBe(text);
    }
    // A line break and a tab stay in text of several lines, and are written out in one line.
    expect(visible("one\n\ttwo")).toBe("one\n\ttwo");
    expect(visibleLine("one\n\ttwo")).toBe("one\\u{a}\\u{9}two");
  });

  test("in JSON they become JSON escapes, and the data stays what it was", () => {
    const value = { text: SAMPLES.map(([character]) => `<${character}>`).join(""), list: ["\x1b[2J", "ok"] };
    for (const json of [JSON.stringify(value), JSON.stringify(value, null, 2)]) {
      const plain = plainJson(json);
      expect(unseenIn(plain, ["\n"])).toEqual([]);
      expect(JSON.parse(plain)).toEqual(value);
    }
    // JSON.stringify writes the C0 characters as escapes by itself; the others are written as escapes here.
    for (const [character, , escaped] of SAMPLES) {
      expect(plainJson(JSON.stringify(character)), escaped).toBe(`"${escaped}"`);
    }
    expect(plainJson('{\n  "a": "b"\n}\n')).toBe('{\n  "a": "b"\n}\n');
  });
});

describe("reports and messages on the command line", () => {
  // What a bundle may hold: the same characters as escapes in its source, and as themselves.
  const BUNDLE = [
    'fetch("https://api.example.com/v1/items?color=\\x1b[31mred\\x9b31m\\x7f");',
    'const flags = { "new\\x1b[2Jcheckout": true, "rtl\\u202Etxt.exe": false };',
    'const raw = "https://cdn.example.com/a\x9b31m\x7f.js";',
    'const note = "see https://raw\x1b[31m.example.com/x and https://zero\u{200b}width.example.com/";',
  ].join("\n");

  test("nothing from the analysed code reaches a terminal as a control character", async () => {
    const run = await cli(["app.js", "-o", "out/report.json", "--markdown", "out/report.md", "--format", "markdown"], {
      files: { "app.js": BUNDLE },
    });
    expect(run.code).toBe(0);
    const json = await run.read("out/report.json");
    const markdown = await run.read("out/report.md");
    expect(run.stdout).toBe(markdown);
    expect(unseenIn(json, ["\n"])).toEqual([]);
    expect(unseenIn(markdown, ["\n", "\t"])).toEqual([]);
    expect(unseenIn(run.stderr, ["\n", "\t"])).toEqual([]);
    // The summary shows them written out, so that a reader sees that they are there.
    expect(markdown).toContain("color=\\u{1b}[31mred\\u{9b}31m\\u{7f}");
    expect(markdown).toContain("new\\u{1b}[2Jcheckout");
    expect(markdown).toContain("rtl\\u{202e}txt.exe");
    // The JSON report still holds the values as they are in the code.
    const report = JSON.parse(json) as Report;
    const urls = report.findings.urls.map((url) => url.url);
    expect(urls).toContain("https://api.example.com/v1/items?color=\x1b[31mred\x9b31m\x7f");
    expect(urls).toContain("https://cdn.example.com/a\x9b31m\x7f.js");
    expect(report.findings.flags.map((flag) => flag.name)).toContain("rtl\u{202e}txt.exe");

    const plain = await cli(["app.js", "-q", "--compact"], { files: { "app.js": BUNDLE } });
    expect(unseenIn(plain.stdout, ["\n"])).toEqual([]);
    expect(JSON.parse(plain.stdout)).toEqual(report);
  });

  test("messages do not carry them either", async () => {
    const missing = await cli(["no\x1b[31msuch\x9bfile.js", "app.js"], { files: { "app.js": "a();" } });
    expect(missing.code).toBe(4);
    expect(missing.stderr).toContain("no\\u{1b}[31msuch\\u{9b}file.js");
    expect(unseenIn(missing.stderr, ["\n", "\t"])).toEqual([]);

    const usage = await cli(["--form\x1bat"]);
    expect(usage.code).toBe(2);
    expect(unseenIn(usage.stderr, ["\n", "\t"])).toEqual([]);

    // In a scope file such a character is refused as it is (rule 25), and named by its number.
    const scope = await cli(["app.js", "--scope", "scope.yaml"], {
      files: {
        "app.js": "a();",
        "scope.yaml": 'version: 1\nprogrammes:\n  - name: a\n    include: ["exa\x1b[31mmple.com"]\n',
      },
    });
    expect(scope.code).toBe(3);
    expect(scope.stderr).toContain("The file has the character U+001B in it, at line 4.");
    expect(unseenIn(scope.stderr, ["\n", "\t"])).toEqual([]);

    // Written as an escape it arrives in the entry, and the message shows it written out.
    const escaped = await cli(["app.js", "--scope", "scope.yaml"], {
      files: {
        "app.js": "a();",
        "scope.yaml": 'version: 1\nprogrammes:\n  - name: a\n    include: ["exa\\x1b[31mmple.com"]\n',
      },
    });
    expect(escaped.code).toBe(3);
    expect(escaped.stderr).toContain('"exa\\u001b[31mmple.com" has a control character in it');
    expect(unseenIn(escaped.stderr, ["\n", "\t"])).toEqual([]);
  });

  test("a programme name with a control character is refused, and the message shows it written out", async () => {
    // The characters are written as escapes, as a scope file must write them (rule 25), and arrive in the name.
    const name = '"red\\x1b[31mname\\x9b31m\\x7f"';
    const network = new FakeNetwork().on("https://www.example.com/app.js", () => script('fetch("/api/x");'));
    const files = {
      "scope.yaml": `version: 1\nprogrammes:\n  - name: ${name}\n    include: ["www.example.com"]\n`,
    };
    const run = await cli(["--scope", "scope.yaml", "https://www.example.com/app.js"], { network, files });
    expect(run.code).toBe(3);
    expect(run.stdout).toBe("");
    expect(run.stderr).toContain('programmes[0].name: has a character in it that does not print ("\\u001b").');
    expect(unseenIn(run.stderr, ["\n", "\t"])).toEqual([]);
    expect(network.requests).toEqual([]);
  });

  test("a report of a run that used the network holds the programme name as the file has it", async () => {
    const network = new FakeNetwork().on("https://www.example.com/app.js", () => script('fetch("/api/x");'));
    const files = {
      "scope.yaml":
        'version: 1\nprogrammes:\n  - name: "  Example programme 2026  "\n    include: ["www.example.com"]\n',
    };
    const urls = ["https://www.example.com/app.js", "https://www.example.com/missing.js"];
    const run = await cli(["--scope", "scope.yaml", ...urls, "--markdown", "report.md"], { network, files });
    expect(run.code).toBe(4);
    const markdown = await run.read("report.md");
    expect(unseenIn(run.stdout, ["\n"])).toEqual([]);
    expect(unseenIn(markdown, ["\n", "\t"])).toEqual([]);
    const report = JSON.parse(run.stdout) as Report;
    expect(report.network?.programmes).toEqual(["Example programme 2026"]);
    expect(report.network?.downloaded[0]?.programme).toBe("Example programme 2026");
    expect(markdown).toContain("Example programme 2026");
  });
});
