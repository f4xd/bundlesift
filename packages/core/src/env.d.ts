/**
 * The engine relies on these globals and no others. They exist in Node, in
 * browsers and in Web Workers. Declaring them here, with no DOM or Node type
 * libraries loaded, lets the type checker prove that nothing else is used.
 */

declare class TextEncoder {
  encode(input?: string): Uint8Array;
}

declare class TextDecoder {
  constructor(label?: string, options?: { fatal?: boolean; ignoreBOM?: boolean });
  decode(input?: Uint8Array): string;
}

declare class URL {
  constructor(url: string, base?: string);
  readonly href: string;
  readonly protocol: string;
  readonly hostname: string;
}
