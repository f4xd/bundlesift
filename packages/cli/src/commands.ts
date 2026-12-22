import { readFile, stat } from "node:fs/promises";
import path from "node:path";
import {
  analyze,
  AnalysisError,
  diffReports,
  findSourceMapReferences,
  isReport,
  renderDiffMarkdown,
  renderMarkdown,
  TOOL_NAME,
  type AnalysisResult,
  type AnalyzeOptions,
  type InputFile,
  type Report,
} from "@repo/core";
import type { Arguments } from "./args.ts";
import { isUrlArgument, parseUrlList, readAll, readLocalInputs, type Problem } from "./inputs.ts";
import { DEFAULT_USER_AGENT, EXIT, UsageError } from "./meta.ts";
import { ScopedFetcher } from "./net/fetcher.ts";
import type { Clock } from "./net/limiter.ts";
import { requireEmptyDirectory, writeBeautified, writeSourceTrees, writeTextFile } from "./output.ts";
import { MAX_SCOPE_BYTES, parseScopeBytes, ScopeError, tooLong, type Scope } from "./scope/scope.ts";
import { plainJson, visible } from "./terminal.ts";

/** Everything the commands touch outside their arguments, so that tests can stand in for it. */
export interface Environment {
  cwd: string;
  stdin: AsyncIterable<Uint8Array | string>;
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  fetch?: typeof fetch;
  clock?: Clock;
  now?: () => Date;
}

const DEFAULT_MAX_BYTES = 256 * 1024 * 1024;

const WHY_SCOPE = [
  "This input needs the network, and the tool only sends requests that a scope file allows.",
  "Give one with --scope <file>. It lists the hosts you are authorised to test; see docs/scope-file.md.",
  "Local files, directories and standard input need no scope file.",
].join("\n");

class ScopeFileError extends Error {}

async function loadScope(file: string, cwd: string): Promise<Scope> {
  let bytes: Uint8Array;
  try {
    const location = path.resolve(cwd, file);
    // A scope file has at most 1 MiB. One that is larger is not read at all.
    const { size } = await stat(location);
    if (size > MAX_SCOPE_BYTES) throw new ScopeError([tooLong(size)]);
    bytes = await readFile(location);
  } catch (error) {
    if (error instanceof ScopeError) throw new ScopeFileError(notValid(file, error));
    throw new ScopeFileError(
      `The scope file ${file} cannot be read: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  try {
    // The bytes, not text: a file that is not UTF-8 is refused, not read with its wrong bytes replaced.
    return parseScopeBytes(bytes);
  } catch (error) {
    if (error instanceof ScopeError) throw new ScopeFileError(notValid(file, error));
    throw error;
  }
}

function notValid(file: string, error: ScopeError): string {
  return `The scope file ${file} is not valid:\n${error.problems.map((problem) => `  - ${problem}`).join("\n")}`;
}

function analyzeOptions(args: Arguments, environment: Environment): AnalyzeOptions {
  const options: AnalyzeOptions = {
    revealSecrets: args.revealSecrets,
    maxTotalBytes: args.maxBytes ?? DEFAULT_MAX_BYTES,
    includeBeautified: args.beautifyDir !== null,
  };
  if (args.sites.length > 0) {
    options.site = args.sites;
    // A site given by hand replaces the guess from the download address.
    options.siteFromUrl = false;
  }
  if (args.timestamp) options.generatedAt = (environment.now?.() ?? new Date()).toISOString();
  return options;
}

/**
 * Writes the report where the arguments say. The report quotes the analysed
 * code, which may hold characters that a terminal acts on. They leave the
 * tool as escapes: JSON escapes in the JSON report, where the data stays the
 * same, and visible ones in the Markdown summary.
 */
async function emit(args: Arguments, environment: Environment, json: unknown, markdown: () => string): Promise<void> {
  const text = plainJson((args.compact ? JSON.stringify(json) : JSON.stringify(json, null, 2)) + "\n");
  const summary = (): string => visible(markdown());
  if (args.output !== null) await writeTextFile(path.resolve(environment.cwd, args.output), text);
  if (args.markdown !== null) await writeTextFile(path.resolve(environment.cwd, args.markdown), summary());
  if (args.format === "markdown") environment.stdout(summary());
  else if (args.output === null) environment.stdout(text);
}

function runAnalysis(inputs: readonly InputFile[], options: AnalyzeOptions): AnalysisResult {
  try {
    return analyze(inputs, options);
  } catch (error) {
    if (error instanceof AnalysisError) throw new UsageError(error.message);
    throw error;
  }
}

function resolveAgainst(reference: string, base: string): string | null {
  try {
    return new URL(reference, base).href;
  } catch {
    return null;
  }
}

/** Downloads the in-scope addresses and the source maps they refer to. */
async function download(urls: readonly string[], fetcher: ScopedFetcher, sourceMaps: boolean): Promise<InputFile[]> {
  const results = await Promise.all(
    urls.map(async (url): Promise<InputFile | null> => {
      const script = await fetcher.get({ url, role: "script", via: "input", from: null });
      if (script === null) return null;
      const input: InputFile = { name: url, source: script.body, url: script.finalUrl };
      const header = script.headers.get("sourcemap") ?? script.headers.get("x-sourcemap");
      if (header !== null && header.length > 0) input.sourceMapHeader = header;
      if (sourceMaps) {
        const comment = findSourceMapReferences(script.body).findLast((reference) => !reference.inline)?.reference;
        const reference = comment ?? (header !== null && !header.startsWith("data:") ? header : undefined);
        if (reference !== undefined) {
          const resolved = resolveAgainst(reference, script.finalUrl);
          // A map is requested only when its own address is in scope; the fetcher checks, like for any address.
          if (resolved !== null) {
            const map = await fetcher.get({
              url: resolved,
              role: "source-map",
              via: "source-map",
              from: script.finalUrl,
            });
            if (map !== null) input.sourceMap = map.body;
          }
        }
      }
      return input;
    }),
  );
  return results.filter((input): input is InputFile => input !== null);
}

export async function analyzeCommand(args: Arguments, environment: Environment): Promise<number> {
  const info = (message: string): void => {
    if (!args.quiet) environment.stderr(`${message}\n`);
  };
  const problems: Problem[] = [];

  const localArguments = args.inputs.filter((input) => input !== "-" && !isUrlArgument(input));
  const urls = args.inputs.filter(isUrlArgument);
  const sourceFromStdin = args.inputs.includes("-");
  const listFromStdin = args.urlLists.includes("-");
  if (sourceFromStdin && listFromStdin) {
    throw new UsageError('Standard input can be the source ("-") or the address list ("--urls -"), not both.');
  }
  if (args.inputs.length === 0 && args.urlLists.length === 0) {
    throw new UsageError(
      `Nothing to analyse. Give a file, a directory, "-" for standard input, or --urls <file>. Try ${TOOL_NAME} --help.`,
    );
  }
  if (args.format === "markdown" && args.output === null && args.markdown === null && args.compact) {
    throw new UsageError("--compact applies to JSON, and no JSON output was asked for.");
  }

  // Refuse network input without a scope file before anything else happens.
  const needsNetwork = urls.length > 0 || args.urlLists.length > 0;
  if (needsNetwork && args.scope === null) throw new UsageError(WHY_SCOPE);
  const scope = args.scope === null ? null : await loadScope(args.scope, environment.cwd);

  if (args.sourcesDir !== null)
    await requireEmptyDirectory(path.resolve(environment.cwd, args.sourcesDir), "--sources-dir");
  if (args.beautifyDir !== null)
    await requireEmptyDirectory(path.resolve(environment.cwd, args.beautifyDir), "--beautify-dir");

  for (const list of args.urlLists) {
    let text: string;
    try {
      text =
        list === "-" ? await readAll(environment.stdin) : await readFile(path.resolve(environment.cwd, list), "utf8");
    } catch (error) {
      problems.push({ input: list, message: error instanceof Error ? error.message : String(error) });
      continue;
    }
    const parsed = parseUrlList(text, list === "-" ? "standard input" : list);
    urls.push(...parsed.urls);
    problems.push(...parsed.problems);
  }

  const local = await readLocalInputs(localArguments, environment.cwd, args.sourceMaps);
  problems.push(...local.problems);
  const inputs: InputFile[] = [...local.files];
  if (sourceFromStdin) inputs.push({ name: "stdin", source: await readAll(environment.stdin) });

  let fetcher: ScopedFetcher | null = null;
  if (scope !== null && urls.length > 0) {
    fetcher = new ScopedFetcher({
      scope,
      userAgent: DEFAULT_USER_AGENT,
      timeoutMs: args.timeoutSeconds * 1000,
      retries: args.retries,
      maxRedirects: args.maxRedirects,
      maxBytes: args.maxBytes ?? DEFAULT_MAX_BYTES,
      log: info,
      ...(environment.fetch !== undefined ? { fetch: environment.fetch } : {}),
      ...(environment.clock !== undefined ? { clock: environment.clock } : {}),
    });
    const unique = [...new Set(urls)];
    info(`Checking ${unique.length} ${unique.length === 1 ? "address" : "addresses"} against the scope file`);
    inputs.push(...(await download(unique, fetcher, args.sourceMaps)));
  }

  for (const problem of problems) environment.stderr(`${problem.input}: ${problem.message}\n`);

  const result = runAnalysis(inputs, analyzeOptions(args, environment));
  const report: Report = result.report;
  let failures = problems.length;
  if (fetcher !== null) {
    report.network = fetcher.report();
    failures += report.network.failed.length;
    info(
      `Network: ${report.network.downloaded.length} downloaded, ${report.network.seenNotTouched.length} out of scope (seen, not touched), ${report.network.failed.length} failed`,
    );
  }
  info(`Analysed ${report.summary.files} ${report.summary.files === 1 ? "file" : "files"}`);

  if (args.sourcesDir !== null) {
    const directory = path.resolve(environment.cwd, args.sourcesDir);
    const summaries = await writeSourceTrees(directory, inputs);
    for (const summary of summaries) {
      if (summary.error !== null) {
        environment.stderr(`${summary.file}: the source map could not be used: ${summary.error}\n`);
      } else {
        info(
          `${summary.file}: ${summary.written} source files written to ${summary.directory}, ${summary.skipped} skipped`,
        );
      }
    }
    if (summaries.length === 0) info("No source map with embedded sources was available; nothing was rebuilt.");
  }
  if (args.beautifyDir !== null) {
    const written = await writeBeautified(path.resolve(environment.cwd, args.beautifyDir), result.beautified);
    info(`${written} beautified ${written === 1 ? "copy" : "copies"} written to ${args.beautifyDir}`);
  }

  await emit(args, environment, report, () => renderMarkdown(report));
  return failures > 0 ? EXIT.partial : EXIT.ok;
}

/** One side of a comparison: a JSON report, or scripts to analyse. */
async function loadSide(input: string, args: Arguments, environment: Environment): Promise<Report> {
  if (input === "-" || isUrlArgument(input)) {
    throw new UsageError(
      "diff compares local files, directories or JSON reports. Analyse addresses first, then compare the two reports.",
    );
  }
  const file = path.resolve(environment.cwd, input);
  if (/\.json$/i.test(input)) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(await readFile(file, "utf8"));
    } catch (error) {
      throw new UsageError(
        `${input}: cannot be read as a JSON report: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    if (!isReport(parsed)) {
      throw new UsageError(
        `${input}: not an analysis report this version can read (expected kind "analysis", schema version 1.x).`,
      );
    }
    return parsed;
  }
  const local = await readLocalInputs([input], environment.cwd, args.sourceMaps);
  if (local.problems.length > 0) {
    throw new UsageError(local.problems.map((problem) => `${problem.input}: ${problem.message}`).join("\n"));
  }
  if (local.files.length === 0) throw new UsageError(`${input}: no JavaScript files found.`);
  return runAnalysis(local.files, analyzeOptions(args, environment)).report;
}

export async function diffCommand(args: Arguments, environment: Environment): Promise<number> {
  if (args.inputs.length !== 2) {
    throw new UsageError(`diff takes two inputs: the old version and the new one. Try ${TOOL_NAME} --help.`);
  }
  if (args.scope !== null || args.urlLists.length > 0) {
    throw new UsageError("diff never uses the network. Analyse addresses first, then compare the two reports.");
  }
  const [oldInput, newInput] = args.inputs as [string, string];
  const oldReport = await loadSide(oldInput, args, environment);
  const newReport = await loadSide(newInput, args, environment);
  const options = args.timestamp ? { generatedAt: (environment.now?.() ?? new Date()).toISOString() } : {};
  const diff = diffReports(oldReport, newReport, options);
  await emit(args, environment, diff, () => renderDiffMarkdown(diff));
  return args.exitCode && !diff.identical ? EXIT.different : EXIT.ok;
}

export { ScopeFileError };
