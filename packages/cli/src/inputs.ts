import { lstat, readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { findSourceMapReferences, type InputFile } from "@repo/core";

const SCRIPT_EXTENSION = /\.(?:js|mjs|cjs)$/i;
const SKIPPED_DIRECTORIES = new Set(["node_modules"]);

export interface Problem {
  input: string;
  message: string;
}

export interface UrlList {
  urls: string[];
  problems: Problem[];
}

/**
 * Reads a list of addresses: one per line, or JSON Lines with a "url" field
 * (the export of the recon tool). Blank lines and lines that start with # are
 * skipped. Both forms may be mixed. White space around a line is not part of
 * it. The value of a "url" field is taken as it stands: an address is checked
 * as it is written, so nothing is trimmed off one.
 */
export function parseUrlList(text: string, source: string): UrlList {
  const urls: string[] = [];
  const problems: Problem[] = [];
  const seen = new Set<string>();
  text.split(/\r?\n/).forEach((raw, index) => {
    const line = raw.trim();
    if (line.length === 0 || line.startsWith("#")) return;
    const where = `${source}:${index + 1}`;
    let candidate: unknown = line;
    if (line.startsWith("{")) {
      try {
        candidate = (JSON.parse(line) as { url?: unknown }).url;
      } catch {
        problems.push({ input: where, message: "The line starts like JSON and is not valid JSON." });
        return;
      }
      if (typeof candidate !== "string") {
        problems.push({ input: where, message: 'The JSON line has no "url" field with a string value.' });
        return;
      }
    }
    const url = candidate as string;
    if (!/^https?:\/\//i.test(url)) {
      problems.push({ input: where, message: "Not an http or https address." });
      return;
    }
    if (seen.has(url)) return;
    seen.add(url);
    urls.push(url);
  });
  return { urls, problems };
}

export function isUrlArgument(argument: string): boolean {
  return /^https?:\/\//i.test(argument);
}

function display(file: string): string {
  return file.split(path.sep).join("/");
}

async function walk(directory: string, shown: string, out: Array<{ file: string; name: string }>): Promise<void> {
  const entries = await readdir(directory, { withFileTypes: true });
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const entry of entries) {
    const file = path.join(directory, entry.name);
    const name = `${shown}/${entry.name}`;
    // Links are not followed, so a directory cannot lead the tool somewhere else on the disk.
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (entry.name.startsWith(".") || SKIPPED_DIRECTORIES.has(entry.name)) continue;
      await walk(file, name, out);
    } else if (entry.isFile() && SCRIPT_EXTENSION.test(entry.name)) {
      out.push({ file, name });
    }
  }
}

/**
 * The source map a local script refers to, when it sits next to the script.
 * Only plain relative names are accepted: a script cannot make the tool read
 * a file from somewhere else.
 */
async function adjacentSourceMap(file: string, source: string): Promise<string | undefined> {
  const reference = findSourceMapReferences(source).findLast((candidate) => !candidate.inline)?.reference;
  if (reference === undefined) return undefined;
  if (/^[a-z][a-z0-9+.-]*:/i.test(reference) || reference.startsWith("/") || reference.startsWith("\\"))
    return undefined;
  const relative = decodeSafely(reference.split(/[?#]/)[0] ?? "");
  if (relative.length === 0 || relative.split(/[\\/]/).includes("..")) return undefined;
  const directory = path.dirname(file);
  const target = path.resolve(directory, relative);
  if (path.relative(directory, target).startsWith("..")) return undefined;
  try {
    const stats = await lstat(target);
    if (!stats.isFile()) return undefined;
    return await readFile(target, "utf8");
  } catch {
    return undefined;
  }
}

function decodeSafely(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

export interface LocalInputs {
  files: InputFile[];
  problems: Problem[];
}

/** Reads files and directories given on the command line. */
export async function readLocalInputs(
  inputs: readonly string[],
  cwd: string,
  sourceMaps: boolean,
): Promise<LocalInputs> {
  const found: Array<{ file: string; name: string }> = [];
  const problems: Problem[] = [];
  for (const input of inputs) {
    const file = path.resolve(cwd, input);
    try {
      const stats = await lstat(file);
      if (stats.isDirectory()) {
        await walk(file, display(input).replace(/\/+$/, ""), found);
      } else if (stats.isFile()) {
        found.push({ file, name: display(input) });
      } else {
        problems.push({ input, message: "Not a file or a directory." });
      }
    } catch (error) {
      problems.push({
        input,
        message: (error as NodeJS.ErrnoException).code === "ENOENT" ? "No such file or directory." : describe(error),
      });
    }
  }
  const files: InputFile[] = [];
  const seen = new Set<string>();
  for (const { file, name } of found) {
    if (seen.has(file)) continue;
    seen.add(file);
    try {
      const source = await readFile(file, "utf8");
      const entry: InputFile = { name, source };
      if (sourceMaps) {
        const map = await adjacentSourceMap(file, source);
        if (map !== undefined) entry.sourceMap = map;
      }
      files.push(entry);
    } catch (error) {
      problems.push({ input: name, message: describe(error) });
    }
  }
  return { files, problems };
}

export async function readAll(stream: AsyncIterable<Uint8Array | string>): Promise<string> {
  const decoder = new TextDecoder("utf-8");
  let text = "";
  for await (const chunk of stream) text += typeof chunk === "string" ? chunk : decoder.decode(chunk, { stream: true });
  return text + decoder.decode();
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
