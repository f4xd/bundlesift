import { TOOL_NAME, TOOL_VERSION } from "@repo/core";

declare const __TOOL_HOMEPAGE__: string | undefined;

const HOMEPAGE: string = typeof __TOOL_HOMEPAGE__ === "string" ? __TOOL_HOMEPAGE__ : "";

/** Sent with requests for programmes that do not set their own user agent. It says what is asking and where to read about it. */
export const DEFAULT_USER_AGENT: string =
  HOMEPAGE.length > 0 ? `${TOOL_NAME}/${TOOL_VERSION} (+${HOMEPAGE})` : `${TOOL_NAME}/${TOOL_VERSION}`;

export const EXIT = {
  ok: 0,
  error: 1,
  usage: 2,
  scope: 3,
  partial: 4,
  different: 5,
} as const;

/** A problem with how the tool was called. The message is shown as it is. */
export class UsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UsageError";
  }
}
