declare const __TOOL_NAME__: string | undefined;
declare const __TOOL_VERSION__: string | undefined;

/**
 * Name and version come from the root package.json. The builds and the test
 * runner inject them, so the name is not repeated in the source.
 */
export const TOOL_NAME: string = typeof __TOOL_NAME__ === "string" ? __TOOL_NAME__ : "unknown";
export const TOOL_VERSION: string = typeof __TOOL_VERSION__ === "string" ? __TOOL_VERSION__ : "0.0.0";

export const SCHEMA_VERSION = "1.0" as const;
