import { TOKEN, type TokenBuffer } from "./parse.ts";

export interface Beautified {
  code: string;
  /** 1-based line in the beautified text for an offset in the original text. */
  lineOf(offset: number): number;
}

const INDENT = "  ";
const MAX_INDENT = 40;
/** A braced group shorter than this stays on one line. */
const INLINE_LIMIT = 60;

const indents: string[] = [""];
function indentation(level: number): string {
  const capped = level > MAX_INDENT ? MAX_INDENT : level < 0 ? 0 : level;
  for (let i = indents.length; i <= capped; i++) indents.push((indents[i - 1] ?? "") + INDENT);
  return indents[capped] ?? "";
}

/** Line breaks in a range. A plain loop on purpose: a search would run to the end of a one-line file. */
function countNewlines(text: string, from: number, to: number): number {
  let count = 0;
  for (let i = from; i < to; i++) if (text.charCodeAt(i) === 10) count++;
  return count;
}

const BRACE_BLOCK = 1;
const BRACE_INLINE = 2;
const PAREN = 3;
const BRACKET = 4;

/**
 * Re-lays out minified code for reading: one statement per line, indented by
 * nesting. It works on the token stream of a successful parse, so it never
 * guesses where a string, a regular expression or a template ends. Tokens are
 * copied as they are and never joined or split; only the white space between
 * them changes, and a line break that was there is kept as a line break.
 */
export function beautify(source: string, tokens: TokenBuffer): Beautified | null {
  const count = tokens.length;
  if (count === 0) return null;
  const { starts, ends, kinds } = tokens;

  // Pair every opening bracket and template with its close.
  const partner = new Int32Array(count).fill(-1);
  const open: number[] = [];
  for (let i = 0; i < count; i++) {
    const kind = kinds[i];
    if (kind === TOKEN.braceL || kind === TOKEN.dollarBraceL || kind === TOKEN.parenL || kind === TOKEN.bracketL) {
      open.push(i);
    } else if (kind === TOKEN.braceR || kind === TOKEN.parenR || kind === TOKEN.bracketR) {
      const opener = open.pop();
      if (opener === undefined) return null;
      partner[opener] = i;
    } else if (kind === TOKEN.backQuote) {
      const top = open[open.length - 1];
      if (top !== undefined && kinds[top] === TOKEN.backQuote) {
        open.pop();
        partner[top] = i;
      } else {
        open.push(i);
      }
    }
  }
  if (open.length > 0) return null;

  const lines = new Int32Array(count);
  const groups: number[] = [];
  let out = "";
  let line = 1;
  let level = 0;
  let breakBefore = false;
  let previousKind: number = TOKEN.other;
  let previousEnd = 0;

  for (let i = 0; i < count; i++) {
    const kind = kinds[i] as number;
    const start = starts[i] as number;
    let end = ends[i] as number;
    let last = i;
    if (kind === TOKEN.backQuote) {
      // A template is copied whole: white space inside it is content.
      last = partner[i] as number;
      end = ends[last] as number;
    }

    const closesBlock = kind === TOKEN.braceR && groups[groups.length - 1] === BRACE_BLOCK;
    if (closesBlock) {
      level--;
      breakBefore = true;
    }

    // What goes between the previous token and this one.
    if (i > 0) {
      let gapHasBreak = false;
      for (let p = previousEnd; p < start; p++) {
        const code = source.charCodeAt(p);
        if (code === 10 || code === 13 || code === 0x2028 || code === 0x2029) {
          gapHasBreak = true;
          break;
        }
      }
      if (breakBefore || gapHasBreak) {
        out += "\n" + indentation(level);
        line++;
      } else if (start > previousEnd) {
        out += " ";
      } else if (
        previousKind === TOKEN.comma ||
        previousKind === TOKEN.semi ||
        previousKind === TOKEN.colon ||
        previousKind === TOKEN.operator ||
        previousKind === TOKEN.arrow ||
        previousKind === TOKEN.question ||
        previousKind === TOKEN.continuation ||
        kind === TOKEN.operator ||
        kind === TOKEN.arrow ||
        kind === TOKEN.question ||
        kind === TOKEN.continuation ||
        (kind === TOKEN.braceL && (previousKind === TOKEN.parenR || previousKind === TOKEN.word))
      ) {
        // Cosmetic: both sides are separate tokens already, so a space changes nothing.
        out += " ";
      }
    }
    breakBefore = false;

    // Tokens inside a template share its text; each still gets the line it is on.
    let cursor = start;
    for (let t = i; t <= last; t++) {
      const tokenStart = starts[t] as number;
      if (tokenStart > cursor) {
        line += countNewlines(source, cursor, tokenStart);
        cursor = tokenStart;
      }
      lines[t] = line;
    }
    out += source.slice(start, end);
    // Templates, comments and strings with line continuations can span lines.
    if (end > cursor + 1) line += countNewlines(source, cursor, end);

    switch (kind) {
      case TOKEN.braceL: {
        const close = partner[i] as number;
        const closeEnd = ends[close] as number;
        const inline =
          close === i + 1 ||
          (closeEnd - start <= INLINE_LIMIT &&
            countNewlines(source, start, closeEnd) === 0 &&
            !hasLineComment(kinds, i, close));
        groups.push(inline ? BRACE_INLINE : BRACE_BLOCK);
        if (!inline) {
          level++;
          breakBefore = true;
        }
        break;
      }
      case TOKEN.braceR: {
        const closed = groups.pop();
        const around = groups[groups.length - 1];
        // A short group that stayed on one line still ends a statement when it sits directly in a block.
        if (closed === BRACE_BLOCK || (closed === BRACE_INLINE && (around === undefined || around === BRACE_BLOCK))) {
          const next = i + 1 < count ? kinds[i + 1] : TOKEN.other;
          // A closing brace is followed by a line break unless the statement visibly goes on.
          breakBefore = !(
            next === TOKEN.comma ||
            next === TOKEN.semi ||
            next === TOKEN.parenR ||
            next === TOKEN.bracketR ||
            next === TOKEN.parenL ||
            next === TOKEN.dot ||
            next === TOKEN.colon ||
            next === TOKEN.operator ||
            next === TOKEN.question ||
            next === TOKEN.continuation ||
            next === TOKEN.backQuote
          );
        }
        break;
      }
      case TOKEN.parenL:
        groups.push(PAREN);
        break;
      case TOKEN.bracketL:
        groups.push(BRACKET);
        break;
      case TOKEN.parenR:
      case TOKEN.bracketR:
        groups.pop();
        break;
      case TOKEN.semi: {
        // Semicolons inside for (...) do not end a statement.
        const inside = groups[groups.length - 1];
        if (inside !== PAREN && inside !== BRACE_INLINE) breakBefore = true;
        break;
      }
      case TOKEN.comma: {
        const inside = groups[groups.length - 1];
        if (inside === undefined || inside === BRACE_BLOCK) breakBefore = true;
        break;
      }
      case TOKEN.lineComment:
        breakBefore = true;
        break;
      default:
        break;
    }

    previousKind = kind === TOKEN.backQuote ? TOKEN.other : kind;
    previousEnd = end;
    i = last;
  }

  const code = out + "\n";
  return {
    code,
    lineOf(offset: number): number {
      // The last token that starts at or before the offset.
      let low = 0;
      let high = count - 1;
      while (low < high) {
        const mid = (low + high + 1) >> 1;
        if ((starts[mid] as number) <= offset) low = mid;
        else high = mid - 1;
      }
      const tokenStart = starts[low] as number;
      const base = lines[low] as number;
      if (offset <= tokenStart) return base;
      const tokenEnd = ends[low] as number;
      return base + countNewlines(source, tokenStart, Math.min(offset, tokenEnd));
    },
  };
}

function hasLineComment(kinds: Uint8Array, from: number, to: number): boolean {
  for (let i = from + 1; i < to; i++) if (kinds[i] === TOKEN.lineComment) return true;
  return false;
}
