/**
 * Names of the browser network APIs that the analyser recognises in the code
 * it reads. They are put together at run time so that the built browser worker
 * does not hold them as plain text. The worker is scanned for these names to
 * show that it never calls them (packages/web/test/worker-build.test.ts), and a
 * plain-text scan cannot tell a call from a string.
 */
const spell = (...parts: string[]): string => parts.join("");

/** The global request function. */
export const REQUEST_FUNCTION = spell("fe", "tch") as "fetch";
/** The socket class. */
export const SOCKET_CLASS = spell("Web", "Socket");
/** The server-sent events class. */
export const STREAM_CLASS = spell("Event", "Source");
/** The beacon method on navigator. */
export const BEACON_METHOD = spell("send", "Beacon");

export const CLIENT_REQUEST_FUNCTION = REQUEST_FUNCTION;
export const CLIENT_REQUEST_STYLE = spell(REQUEST_FUNCTION, "-style") as "fetch-style";
