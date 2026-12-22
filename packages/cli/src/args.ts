import { parseArgs } from "node:util";
import { TOOL_NAME, TOOL_VERSION } from "@repo/core";
import { UsageError } from "./meta.ts";

export interface Arguments {
  command: "analyze" | "diff" | "help" | "version";
  inputs: string[];
  scope: string | null;
  urlLists: string[];
  sites: string[];
  output: string | null;
  markdown: string | null;
  format: "json" | "markdown";
  compact: boolean;
  revealSecrets: boolean;
  sourcesDir: string | null;
  beautifyDir: string | null;
  sourceMaps: boolean;
  timestamp: boolean;
  maxBytes: number | null;
  timeoutSeconds: number;
  retries: number;
  maxRedirects: number;
  quiet: boolean;
  exitCode: boolean;
}

export function helpText(): string {
  const name = TOOL_NAME;
  return `${name} ${TOOL_VERSION}
Static analysis of front-end JavaScript bundles. It reads code, never runs it.
For systems you are authorised to test, within the programme's rules.

Usage
  ${name} [options] <input>...
  ${name} diff [options] <old> <new>

Inputs
  file.js             a JavaScript file
  directory           every .js, .mjs and .cjs file below it
  -                   JavaScript source on standard input
  https://...         an address to download (needs --scope)
  -u, --urls <file>   a list of addresses, one per line or as JSON Lines with a
                      "url" field. "-" reads the list from standard input.
                      Repeatable. Needs --scope.

Network
  -s, --scope <file>      the scope file (YAML). Required for anything that uses
                          the network. Addresses outside it are listed as seen,
                          not touched, and nothing is sent to them.
      --no-source-maps    do not load source maps that scripts refer to
      --timeout <seconds> how long to wait for an answer (default 30)
      --retries <n>       extra attempts after a failed request (default 2)
      --max-redirects <n> redirects to follow; each hop is checked against the
                          scope first (default 5)

Analysis
      --site <domain>     the site the bundle belongs to. Hosts under it are
                          grouped as same-site. Repeatable. Default: the site of
                          each downloaded address.
      --reveal-secrets    show secret candidates in full. Default: the first and
                          last characters only.
      --max-bytes <size>  refuse more input than this, for example 64m
                          (default 256m)
      --timestamp         put the time of the run in the report

Output
  -o, --output <file>     write the JSON report to a file (default: standard
                          output)
      --markdown <file>   also write a Markdown summary to a file
  -f, --format <kind>     what goes to standard output: json or markdown
                          (default json)
      --compact           JSON on one line
      --sources-dir <dir> rebuild the original sources from source maps that
                          embed them, into a new or empty directory
      --beautify-dir <dir>
                          write beautified copies of minified files into a new
                          or empty directory
  -q, --quiet             no progress messages
  -h, --help              show this text
  -V, --version           show the version

diff
  Compares two versions of a bundle (files or directories), or two JSON
  reports, and lists what is new and what is gone: endpoints, hosts, flags,
  secret candidates, GraphQL operations, parameters, sockets and cloud
  resources. Takes the analysis and output options above. It never uses the
  network.
      --exit-code         exit with 5 when the two sides differ

Exit codes
  0  done
  1  unexpected error
  2  wrong usage, including network input without --scope
  3  the scope file is invalid
  4  done, but some inputs could not be read or downloaded
  5  diff --exit-code: the two sides differ

Examples
  ${name} dist/app.js
  ${name} build/ --site example.com -o report.json --markdown report.md
  cat bundle.js | ${name} - --format markdown
  ${name} --scope scope.yaml --urls js-urls.txt -o report.json
  ${name} diff old/app.js new/app.js --format markdown
`;
}

function parseSize(text: string): number {
  const match = /^(\d+(?:\.\d+)?)\s*([kmg]?)b?$/i.exec(text.trim());
  if (match === null)
    throw new UsageError(`--max-bytes: "${text}" is not a size. Use a number of bytes, or a number with k, m or g.`);
  const unit = (match[2] ?? "").toLowerCase();
  const factor = unit === "k" ? 1024 : unit === "m" ? 1024 ** 2 : unit === "g" ? 1024 ** 3 : 1;
  const bytes = Math.floor(Number(match[1]) * factor);
  if (bytes < 1) throw new UsageError("--max-bytes: the size must be at least one byte.");
  return bytes;
}

function parseCount(name: string, text: string, minimum: number): number {
  if (!/^\d+$/.test(text.trim()) || Number(text) < minimum) {
    throw new UsageError(`--${name}: "${text}" is not a whole number of at least ${minimum}.`);
  }
  return Number(text);
}

/** Reads the command line. Throws UsageError with a message for the user. */
export function parseArguments(argv: readonly string[]): Arguments {
  let parsed;
  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: true,
      strict: true,
      options: {
        scope: { type: "string", short: "s" },
        urls: { type: "string", short: "u", multiple: true },
        site: { type: "string", multiple: true },
        output: { type: "string", short: "o" },
        markdown: { type: "string" },
        format: { type: "string", short: "f" },
        compact: { type: "boolean" },
        "reveal-secrets": { type: "boolean" },
        "sources-dir": { type: "string" },
        "beautify-dir": { type: "string" },
        "no-source-maps": { type: "boolean" },
        timestamp: { type: "boolean" },
        "max-bytes": { type: "string" },
        timeout: { type: "string" },
        retries: { type: "string" },
        "max-redirects": { type: "string" },
        quiet: { type: "boolean", short: "q" },
        "exit-code": { type: "boolean" },
        help: { type: "boolean", short: "h" },
        version: { type: "boolean", short: "V" },
      },
    });
  } catch (error) {
    throw new UsageError(error instanceof Error ? error.message : String(error));
  }
  const { values, positionals } = parsed;

  const format = values.format ?? "json";
  if (format !== "json" && format !== "markdown") {
    throw new UsageError(`--format: "${format}" is not a format. Use json or markdown.`);
  }

  let command: Arguments["command"] = "analyze";
  let inputs = positionals;
  if (values.help === true) command = "help";
  else if (values.version === true) command = "version";
  else if (positionals[0] === "diff") {
    command = "diff";
    inputs = positionals.slice(1);
  } else if (positionals[0] === "analyze") {
    inputs = positionals.slice(1);
  }

  return {
    command,
    inputs,
    scope: values.scope ?? null,
    urlLists: values.urls ?? [],
    sites: values.site ?? [],
    output: values.output ?? null,
    markdown: values.markdown ?? null,
    format,
    compact: values.compact === true,
    revealSecrets: values["reveal-secrets"] === true,
    sourcesDir: values["sources-dir"] ?? null,
    beautifyDir: values["beautify-dir"] ?? null,
    sourceMaps: values["no-source-maps"] !== true,
    timestamp: values.timestamp === true,
    maxBytes: values["max-bytes"] === undefined ? null : parseSize(values["max-bytes"]),
    timeoutSeconds: values.timeout === undefined ? 30 : parseCount("timeout", values.timeout, 1),
    retries: values.retries === undefined ? 2 : parseCount("retries", values.retries, 0),
    maxRedirects: values["max-redirects"] === undefined ? 5 : parseCount("max-redirects", values["max-redirects"], 0),
    quiet: values.quiet === true,
    exitCode: values["exit-code"] === true,
  };
}
