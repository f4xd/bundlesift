import { parse as parseStrict, tokTypes, type Options, type TokenType } from "acorn";
import { parse as parseLoose } from "acorn-loose";
import type { Node } from "./ast/walk.ts";
import type { ParseIssue, ParseMode } from "./types.ts";

/** Token kinds the beautifier tells apart. */
export const TOKEN = {
  other: 0,
  braceL: 1,
  braceR: 2,
  parenL: 3,
  parenR: 4,
  bracketL: 5,
  bracketR: 6,
  semi: 7,
  comma: 8,
  backQuote: 9,
  dollarBraceL: 10,
  lineComment: 11,
  blockComment: 12,
  colon: 13,
  operator: 14,
  question: 15,
  arrow: 16,
  dot: 17,
  /** else, catch, finally: they stay on the line of the brace before them. */
  continuation: 18,
  word: 19,
} as const;

const KINDS = new Map<TokenType, number>([
  [tokTypes.braceL, TOKEN.braceL],
  [tokTypes.braceR, TOKEN.braceR],
  [tokTypes.parenL, TOKEN.parenL],
  [tokTypes.parenR, TOKEN.parenR],
  [tokTypes.bracketL, TOKEN.bracketL],
  [tokTypes.bracketR, TOKEN.bracketR],
  [tokTypes.semi, TOKEN.semi],
  [tokTypes.comma, TOKEN.comma],
  [tokTypes.backQuote, TOKEN.backQuote],
  [tokTypes.dollarBraceL, TOKEN.dollarBraceL],
  [tokTypes.colon, TOKEN.colon],
  [tokTypes.question, TOKEN.question],
  [tokTypes.arrow, TOKEN.arrow],
  [tokTypes.dot, TOKEN.dot],
  [tokTypes.questionDot, TOKEN.dot],
  [tokTypes.eq, TOKEN.operator],
  [tokTypes.assign, TOKEN.operator],
  [tokTypes.logicalOR, TOKEN.operator],
  [tokTypes.logicalAND, TOKEN.operator],
  [tokTypes.coalesce, TOKEN.operator],
  [tokTypes.equality, TOKEN.operator],
  [tokTypes.relational, TOKEN.operator],
  [tokTypes._else, TOKEN.continuation],
  [tokTypes._catch, TOKEN.continuation],
  [tokTypes._finally, TOKEN.continuation],
  [tokTypes.name, TOKEN.word],
]);

/** Token positions and kinds in typed arrays: a large bundle has millions of tokens. */
export class TokenBuffer {
  starts = new Int32Array(1 << 16);
  ends = new Int32Array(1 << 16);
  kinds = new Uint8Array(1 << 16);
  length = 0;

  push(start: number, end: number, kind: number): void {
    // Comments and tokens arrive in source order; anything that goes backwards is a re-read and is dropped.
    if (this.length > 0 && start < (this.ends[this.length - 1] ?? 0)) return;
    if (this.length === this.starts.length) {
      const size = this.length * 2;
      const starts = new Int32Array(size);
      const ends = new Int32Array(size);
      const kinds = new Uint8Array(size);
      starts.set(this.starts);
      ends.set(this.ends);
      kinds.set(this.kinds);
      this.starts = starts;
      this.ends = ends;
      this.kinds = kinds;
    }
    this.starts[this.length] = start;
    this.ends[this.length] = end;
    this.kinds[this.length] = kind;
    this.length++;
  }

  reset(): void {
    this.length = 0;
  }
}

export interface CommentRecord {
  text: string;
  start: number;
}

export interface ParseOutcome {
  mode: ParseMode;
  /** Null in pattern-only mode. */
  program: Node | null;
  issues: ParseIssue[];
  /** Comments that mention a source map. */
  mapComments: CommentRecord[];
  /** Filled only when asked for and only for a normal parse. */
  tokens: TokenBuffer | null;
}

interface PositionedError {
  message?: unknown;
  loc?: { line?: unknown; column?: unknown };
}

function issueFrom(stage: ParseIssue["stage"], error: unknown): ParseIssue {
  if (error instanceof RangeError) {
    return { stage, message: "The code nests too deeply for the parser.", line: null, column: null };
  }
  const positioned = (typeof error === "object" && error !== null ? error : {}) as PositionedError;
  const raw = typeof positioned.message === "string" ? positioned.message : String(error);
  const line = typeof positioned.loc?.line === "number" ? positioned.loc.line : null;
  const column = typeof positioned.loc?.column === "number" ? positioned.loc.column + 1 : null;
  // The parser appends "(line:column)" to its messages; the position is reported separately.
  return { stage, message: raw.replace(/\s*\(\d+:\d+\)$/, ""), line, column };
}

export interface ParseRequest {
  /** Record tokens for the beautifier. */
  collectTokens: boolean;
  /** Skip the parser altogether. */
  patternOnly: boolean;
  patternOnlyReason?: string;
}

/**
 * Parses as a module, then as a script, then with the error-tolerant parser.
 * When all three fail the outcome is pattern-only and the caller falls back to
 * text patterns. Each failure is kept as an issue, so the report can say why.
 */
export function parseSource(source: string, request: ParseRequest): ParseOutcome {
  const issues: ParseIssue[] = [];
  if (request.patternOnly) {
    issues.push({
      stage: "size",
      message: request.patternOnlyReason ?? "The file was not parsed.",
      line: null,
      column: null,
    });
    return { mode: "pattern-only", program: null, issues, mapComments: [], tokens: null };
  }

  const tokens = request.collectTokens ? new TokenBuffer() : null;
  const mapComments: CommentRecord[] = [];
  const base: Options = {
    ecmaVersion: "latest",
    allowHashBang: true,
    allowReturnOutsideFunction: true,
    allowImportExportEverywhere: true,
    allowSuperOutsideMethod: true,
    checkPrivateFields: false,
    onComment: (block, text, start, end) => {
      if (text.includes("sourceMappingURL=")) mapComments.push({ text, start });
      if (tokens !== null) tokens.push(start, end, block ? TOKEN.blockComment : TOKEN.lineComment);
    },
  };
  if (tokens !== null) {
    base.onToken = (token) => {
      tokens.push(token.start, token.end, KINDS.get(token.type) ?? TOKEN.other);
    };
  }

  for (const mode of ["module", "script"] as const) {
    tokens?.reset();
    mapComments.length = 0;
    try {
      const program = parseStrict(source, { ...base, sourceType: mode, allowAwaitOutsideFunction: mode === "module" });
      return { mode, program, issues, mapComments, tokens };
    } catch (error) {
      issues.push(issueFrom(mode, error));
    }
  }

  mapComments.length = 0;
  try {
    const program = parseLoose(source, {
      ecmaVersion: "latest",
      sourceType: "module",
      allowHashBang: true,
      onComment: (_block, text, start) => {
        if (text.includes("sourceMappingURL=")) mapComments.push({ text, start });
      },
    });
    return { mode: "tolerant", program, issues, mapComments, tokens: null };
  } catch (error) {
    issues.push(issueFrom("tolerant", error));
  }
  return { mode: "pattern-only", program: null, issues, mapComments: [], tokens: null };
}
