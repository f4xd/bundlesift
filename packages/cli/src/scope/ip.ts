/** IP addresses as numbers, for exact and range matching. No resolution: these functions only read literals. */

export interface IpAddress {
  version: 4 | 6;
  value: bigint;
}

export function parseIPv4(text: string): bigint | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (match === null) return null;
  let value = 0n;
  for (let i = 1; i <= 4; i++) {
    const part = match[i] ?? "";
    // No leading zeros: "010" is read as octal by some software and as decimal by other.
    if (part.length > 1 && part.startsWith("0")) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    value = (value << 8n) | BigInt(octet);
  }
  return value;
}

export function parseIPv6(input: string): bigint | null {
  let text = input.toLowerCase();
  if (text.startsWith("[") && text.endsWith("]")) text = text.slice(1, -1);
  if (text.length < 2 || !/^[0-9a-f:.]+$/.test(text) || !text.includes(":")) return null;

  // An IPv4 tail (::ffff:192.0.2.1) counts as the last two groups.
  let tail: bigint | null = null;
  const lastColon = text.lastIndexOf(":");
  const last = text.slice(lastColon + 1);
  if (last.includes(".")) {
    tail = parseIPv4(last);
    if (tail === null) return null;
    text = text.slice(0, lastColon + 1);
    if (!text.endsWith("::")) text = text.slice(0, -1);
  }
  const wanted = tail === null ? 8 : 6;

  const halves = text.split("::");
  if (halves.length > 2) return null;
  const groupsOf = (part: string): string[] | null => {
    if (part === "") return [];
    const groups = part.split(":");
    return groups.every((group) => /^[0-9a-f]{1,4}$/.test(group)) ? groups : null;
  };
  const head = groupsOf(halves[0] ?? "");
  const rest = halves.length === 2 ? groupsOf(halves[1] ?? "") : [];
  if (head === null || rest === null) return null;
  let groups: string[];
  if (halves.length === 2) {
    const missing = wanted - head.length - rest.length;
    if (missing < 1) return null;
    groups = [...head, ...Array.from({ length: missing }, () => "0"), ...rest];
  } else {
    if (head.length !== wanted) return null;
    groups = head;
  }
  let value = 0n;
  for (const group of groups) value = (value << 16n) | BigInt(Number.parseInt(group, 16));
  if (tail !== null) value = (value << 32n) | tail;
  return value;
}

const V4_MAPPED_PREFIX = 0xffffn;

/** Reads an IP literal. An IPv4-mapped IPv6 address is returned as the IPv4 address it stands for. */
export function parseIp(text: string): IpAddress | null {
  const v4 = parseIPv4(text);
  if (v4 !== null) return { version: 4, value: v4 };
  const v6 = parseIPv6(text);
  if (v6 === null) return null;
  if (v6 >> 32n === V4_MAPPED_PREFIX) return { version: 4, value: v6 & 0xffffffffn };
  return { version: 6, value: v6 };
}

export interface Cidr {
  version: 4 | 6;
  base: bigint;
  prefix: number;
}

export type CidrResult = { ok: true; cidr: Cidr } | { ok: false; reason: string };

export function parseCidr(text: string): CidrResult {
  const slash = text.indexOf("/");
  const addressText = text.slice(0, slash);
  const prefixText = text.slice(slash + 1);
  if (!/^\d{1,3}$/.test(prefixText)) return { ok: false, reason: "the prefix length is not a number" };
  const prefix = Number(prefixText);
  const v4 = parseIPv4(addressText);
  const v6 = v4 === null ? parseIPv6(addressText) : null;
  if (v4 === null && v6 === null) return { ok: false, reason: "the address part is not an IP address" };
  const version = v4 !== null ? 4 : 6;
  const bits = version === 4 ? 32 : 128;
  if (prefix > bits) return { ok: false, reason: `the prefix length is above ${bits}` };
  const base = (v4 ?? v6) as bigint;
  const hostBits = BigInt(bits - prefix);
  if (hostBits > 0n && (base & ((1n << hostBits) - 1n)) !== 0n) {
    return { ok: false, reason: "the address has bits set beyond the prefix length" };
  }
  // A range of IPv4-mapped addresses is the IPv4 range it stands for, as a single mapped address is.
  // Left as an IPv6 range it could match nothing, and an exclude written that way would exclude nothing.
  if (version === 6 && prefix >= 96 && base >> 32n === V4_MAPPED_PREFIX) {
    return { ok: true, cidr: { version: 4, base: base & 0xffffffffn, prefix: prefix - 96 } };
  }
  return { ok: true, cidr: { version, base, prefix } };
}

export function cidrContains(cidr: Cidr, address: IpAddress): boolean {
  if (cidr.version !== address.version) return false;
  const bits = cidr.version === 4 ? 32 : 128;
  const shift = BigInt(bits - cidr.prefix);
  return address.value >> shift === cidr.base >> shift;
}
