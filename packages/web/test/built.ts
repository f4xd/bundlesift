import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const DIST = fileURLToPath(new URL("../dist/", import.meta.url));

/** Reads a file of the built package. The tests of the build need "npm run build" first; "npm test" runs it. */
export function built(name: string): string {
  const file = DIST + name;
  if (!existsSync(file)) {
    throw new Error(`${file} is missing. Build first: npm run build (npm test does it for you).`);
  }
  return readFileSync(file, "utf8");
}
