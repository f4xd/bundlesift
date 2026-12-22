import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import type { Environment } from "../src/commands.ts";
import { main } from "../src/main.ts";
import { FakeClock, FakeNetwork } from "./support.ts";

export interface CliRun {
  code: number;
  stdout: string;
  stderr: string;
  /** The working directory of the run. */
  dir: string;
  read(file: string): Promise<string>;
  /** Every file below a directory of the run, as sorted relative paths. */
  list(directory: string): Promise<string[]>;
}

export interface CliSetup {
  /** Files to create in the working directory before the run. */
  files?: Record<string, string | Uint8Array>;
  stdin?: string;
  network?: FakeNetwork;
  fetch?: typeof fetch;
  /** A fake clock (the default, so nothing really waits), or "system" for real time. */
  clock?: FakeClock | "system";
  now?: () => Date;
  /** Reuse the directory of an earlier run. */
  dir?: string;
}

const created: string[] = [];

/** Removes the working directories of earlier runs. Call it from afterEach. */
export async function cleanUp(): Promise<void> {
  await Promise.all(created.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
}

async function listFiles(root: string, relative: string = ""): Promise<string[]> {
  const out: string[] = [];
  const entries = await readdir(path.join(root, relative), { withFileTypes: true });
  for (const entry of entries) {
    const name = relative === "" ? entry.name : `${relative}/${entry.name}`;
    if (entry.isDirectory()) out.push(...(await listFiles(root, name)));
    else out.push(name);
  }
  return out.sort();
}

/** Runs the command line tool in this process, in a fresh temporary directory, with no real network. */
export async function cli(argv: string[], setup: CliSetup = {}): Promise<CliRun> {
  let dir = setup.dir;
  if (dir === undefined) {
    dir = await mkdtemp(path.join(tmpdir(), "cli-test-"));
    created.push(dir);
  }
  for (const [name, content] of Object.entries(setup.files ?? {})) {
    const file = path.join(dir, name);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, content);
  }
  let stdout = "";
  let stderr = "";
  const network = setup.network ?? new FakeNetwork();
  const stdin = setup.stdin;
  const environment: Environment = {
    cwd: dir,
    stdin: (async function* () {
      if (stdin !== undefined) yield await Promise.resolve(stdin);
    })(),
    stdout: (text) => {
      stdout += text;
    },
    stderr: (text) => {
      stderr += text;
    },
    // Without a fake network given, any request fails the test at once.
    fetch: setup.fetch ?? network.fetch,
    ...(setup.clock === "system" ? {} : { clock: setup.clock ?? new FakeClock() }),
    ...(setup.now !== undefined ? { now: setup.now } : {}),
  };
  const code = await main(argv, environment);
  const root = dir;
  return {
    code,
    stdout,
    stderr,
    dir: root,
    read: (file) => readFile(path.join(root, file), "utf8"),
    list: (directory) => listFiles(path.join(root, directory)),
  };
}
