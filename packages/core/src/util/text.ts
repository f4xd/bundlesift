/** Code-unit comparison. Stable across platforms, unlike locale-aware comparison. */
export function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function uniqueSorted(values: Iterable<string>): string[] {
  return [...new Set(values)].sort(compareText);
}

/** Maps character offsets to 1-based line and column. Lines end at \n, \r\n or a lone \r. */
export class LineIndex {
  private readonly starts: number[];
  readonly length: number;
  readonly maxLineLength: number;

  constructor(text: string) {
    const starts = [0];
    let longest = 0;
    let lineStart = 0;
    const length = text.length;
    for (let i = 0; i < length; i++) {
      const code = text.charCodeAt(i);
      if (code === 10 || code === 13) {
        if (i - lineStart > longest) longest = i - lineStart;
        if (code === 13 && text.charCodeAt(i + 1) === 10) i++;
        lineStart = i + 1;
        starts.push(lineStart);
      }
    }
    if (length - lineStart > longest) longest = length - lineStart;
    this.starts = starts;
    this.length = length;
    this.maxLineLength = longest;
  }

  get lineCount(): number {
    return this.starts.length;
  }

  /** 0-based index of the line that holds the offset. */
  lineIndexOf(offset: number): number {
    const starts = this.starts;
    let low = 0;
    let high = starts.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if ((starts[mid] ?? 0) <= offset) low = mid;
      else high = mid - 1;
    }
    return low;
  }

  locate(offset: number): { line: number; column: number } {
    const clamped = offset < 0 ? 0 : offset > this.length ? this.length : offset;
    const index = this.lineIndexOf(clamped);
    return { line: index + 1, column: clamped - (this.starts[index] ?? 0) + 1 };
  }

  /** Start offset of a 0-based line. */
  lineStart(index: number): number {
    return this.starts[index] ?? this.length;
  }

  /** End offset of a 0-based line, before its line break. */
  lineEnd(index: number, text: string): number {
    const next = this.starts[index + 1];
    if (next === undefined) return this.length;
    let end = next - 1;
    if (end > 0 && text.charCodeAt(end) === 10 && text.charCodeAt(end - 1) === 13) end--;
    return end;
  }
}

export interface MaskSpan {
  start: number;
  end: number;
  replacement: string;
}

const DEFAULT_CONTEXT = 160;
const LEAD = 60;

/**
 * A short excerpt around an offset: the whole line when it is short, a window
 * otherwise. Spans in `masks` (sorted by start) are replaced, so that a secret
 * candidate is never shown through its neighbours.
 */
export function excerpt(
  text: string,
  lines: LineIndex,
  offset: number,
  masks: readonly MaskSpan[],
  maxLength: number = DEFAULT_CONTEXT,
): string {
  const lineIndex = lines.lineIndexOf(offset);
  const lineStart = lines.lineStart(lineIndex);
  const lineEnd = lines.lineEnd(lineIndex, text);
  let from = lineStart;
  let to = lineEnd;
  if (to - from > maxLength) {
    from = Math.max(lineStart, offset - LEAD);
    to = Math.min(lineEnd, from + maxLength);
    if (to - from < maxLength) from = Math.max(lineStart, to - maxLength);
  }
  let body = "";
  let cursor = from;
  for (const mask of masks) {
    if (mask.end <= from) continue;
    if (mask.start >= to) break;
    if (mask.start > cursor) body += text.slice(cursor, mask.start);
    const whole = mask.start >= from && mask.end <= to;
    body += whole ? mask.replacement : "[redacted]";
    cursor = Math.max(cursor, Math.min(mask.end, to));
  }
  if (cursor < to) body += text.slice(cursor, to);
  body = body.replace(/\s+/g, " ").trim();
  const prefix = from > lineStart ? "…" : "";
  const suffix = to < lineEnd ? "…" : "";
  return prefix + body + suffix;
}

/** Collapses whitespace and cuts with an ellipsis. */
export function clip(text: string, maxLength: number): string {
  const flat = text.replace(/\s+/g, " ").trim();
  return flat.length > maxLength ? flat.slice(0, maxLength - 1) + "…" : flat;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} kB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}
