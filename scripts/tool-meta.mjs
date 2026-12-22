import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * The tool name, version and home page live in the root package.json and
 * nowhere else. Builds and the test runner pass them to the source through
 * these defines.
 */
export function toolMeta() {
  const manifest = JSON.parse(readFileSync(fileURLToPath(new URL("../package.json", import.meta.url)), "utf8"));
  return { name: String(manifest.name), version: String(manifest.version), homepage: String(manifest.homepage ?? "") };
}

export function toolDefines() {
  const { name, version, homepage } = toolMeta();
  return {
    __TOOL_NAME__: JSON.stringify(name),
    __TOOL_VERSION__: JSON.stringify(version),
    __TOOL_HOMEPAGE__: JSON.stringify(homepage),
  };
}
