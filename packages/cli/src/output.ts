import { mkdir, open, readdir, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  decodeInlineSourceMap,
  findSourceMapReferences,
  parseSourceMap,
  rebuildSourceTree,
  sanitizeSourcePath,
  type BeautifiedFile,
  type InputFile,
} from "@repo/core";
import { UsageError } from "./meta.ts";

/**
 * Output directories for rebuilt sources and beautified copies must be new or
 * empty. File names there come from the analysed code, and this way nothing
 * that already exists can be overwritten.
 */
export async function requireEmptyDirectory(directory: string, option: string): Promise<void> {
  let entries: string[];
  try {
    entries = await readdir(directory);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
    throw new UsageError(
      `${option}: ${directory} cannot be used: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  if (entries.length > 0) {
    throw new UsageError(
      `${option}: ${directory} is not empty. Give a new or empty directory, so that no existing file can be overwritten.`,
    );
  }
}

/**
 * Creates one file below a root directory. The path is relative and already
 * made safe by the engine; this checks again that it stays inside the root,
 * and creates the file only if nothing is there yet.
 */
async function createInside(root: string, relative: string, content: string): Promise<boolean> {
  const target = path.resolve(root, ...relative.split("/"));
  const back = path.relative(root, target);
  if (back.length === 0 || back.startsWith("..") || path.isAbsolute(back)) return false;
  await mkdir(path.dirname(target), { recursive: true });
  let handle;
  try {
    // "wx" fails when the path exists, also when it is a link, so nothing is followed or replaced.
    handle = await open(target, "wx", 0o644);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") return false;
    throw error;
  }
  try {
    await handle.writeFile(content, "utf8");
  } finally {
    await handle.close();
  }
  return true;
}

function uniqueLabel(name: string, taken: Set<string>, suffix: string): string {
  const base = sanitizeSourcePath(name) + suffix;
  let label = base;
  for (let counter = 2; taken.has(label.toLowerCase()); counter++) label = `${base}~${counter}`;
  taken.add(label.toLowerCase());
  return label;
}

export interface RebuildSummary {
  file: string;
  directory: string;
  written: number;
  skipped: number;
  error: string | null;
}

/** Rebuilds the original source tree of every input that has a map with embedded sources. */
export async function writeSourceTrees(directory: string, inputs: readonly InputFile[]): Promise<RebuildSummary[]> {
  const summaries: RebuildSummary[] = [];
  const taken = new Set<string>();
  for (const input of inputs) {
    let mapText: string | null = input.sourceMap ?? null;
    if (mapText === null) {
      const inline = findSourceMapReferences(input.source).findLast((reference) => reference.inline);
      if (inline !== undefined) mapText = decodeInlineSourceMap(inline.reference);
    }
    if (mapText === null) continue;
    const label = uniqueLabel(input.name, taken, ".sources");
    const summary: RebuildSummary = {
      file: input.name,
      directory: path.join(directory, ...label.split("/")),
      written: 0,
      skipped: 0,
      error: null,
    };
    summaries.push(summary);
    try {
      const tree = rebuildSourceTree(parseSourceMap(mapText));
      summary.skipped = tree.skipped.length;
      for (const file of tree.files) {
        if (await createInside(directory, `${label}/${file.path}`, file.content)) summary.written++;
        else summary.skipped++;
      }
    } catch (error) {
      summary.error = error instanceof Error ? error.message : String(error);
    }
  }
  return summaries;
}

/** Writes the beautified copies. Returns how many were written. */
export async function writeBeautified(directory: string, files: readonly BeautifiedFile[]): Promise<number> {
  const taken = new Set<string>();
  let written = 0;
  for (const file of files) {
    if (await createInside(directory, uniqueLabel(file.name, taken, ""), file.source)) written++;
  }
  return written;
}

export async function writeTextFile(file: string, content: string): Promise<void> {
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, content, "utf8");
}
