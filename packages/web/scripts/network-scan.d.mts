export const FORBIDDEN_NAMES: string[];
/** Returns what is wrong with the source of a worker. An empty list means it passed. */
export function findNetworkUse(source: string): string[];
