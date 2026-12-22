import net from "node:net";

/**
 * The test suite must never touch the network. This guard makes that a hard
 * failure instead of a promise: any connection that is not to this machine
 * throws before it is opened.
 */
const LOOPBACK = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

function assertLocal(host: string): void {
  if (!LOOPBACK.has(host.toLowerCase())) {
    throw new Error(`A test tried to open a connection to "${host}". Tests must not use the network.`);
  }
}

type Connect = (this: net.Socket, ...args: unknown[]) => net.Socket;

// The original is only ever called with the socket as "this", through apply below.
// eslint-disable-next-line @typescript-eslint/unbound-method
const originalConnect = net.Socket.prototype.connect as Connect;
net.Socket.prototype.connect = function guardedConnect(this: net.Socket, ...args: unknown[]): net.Socket {
  const first = args[0];
  if (typeof first === "object" && first !== null) {
    const options = first as { host?: unknown; path?: unknown };
    // A path means a local pipe, which is not the network.
    if (typeof options.path !== "string") assertLocal(typeof options.host === "string" ? options.host : "localhost");
  } else if (typeof first === "number" || (typeof first === "string" && /^\d+$/.test(first))) {
    assertLocal(typeof args[1] === "string" ? args[1] : "localhost");
  }
  return originalConnect.apply(this, args);
};

const originalFetch = globalThis.fetch;
globalThis.fetch = function guardedFetch(input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) {
  const address = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  assertLocal(new URL(address).hostname);
  return originalFetch(input, init);
};
