/**
 * Hand-written GraphQL tokenizer and recursive-descent parser for the decoy resolver.
 *
 * No regular expression is ever applied to query text: the tokenizer is one forward charCodeAt loop
 * and every budget is a plain counter, so parsing is O(n) with bounded recursion on any input.
 */

export const GQL_LIMITS = {
  queryChars: 16_384,
  tokens: 2_000,
  selectionDepth: 16,
  valueDepth: 8,
  fragments: 24,
  nameLength: 64,
} as const;

export type GqlValue =
  | { kind: 'lit'; value: string | number | boolean | null }
  | { kind: 'var'; name: string }
  /** Lists, input objects and enums: accepted and ignored. */
  | { kind: 'other' };

export interface GqlField {
  type: 'field';
  name: string;
  alias?: string;
  args: Map<string, GqlValue>;
  selections: GqlSelection[] | null;
  line: number;
  column: number;
}

export type GqlSelection = GqlField | { type: 'spread'; name: string } | { type: 'inline'; selections: GqlSelection[] };

export interface GqlOperation {
  type: 'query' | 'mutation' | 'subscription';
  name?: string;
  selections: GqlSelection[];
  /** Default values of declared variables. */
  varDefaults: Map<string, GqlValue>;
}

export interface GqlDocument {
  operations: GqlOperation[];
  fragments: Map<string, GqlSelection[]>;
}

export type GqlParseResult =
  | { ok: true; doc: GqlDocument }
  | { ok: false; message: string; line: number; column: number; budget: boolean };

/** Token kinds (plain constants: enums are not erasable syntax). */
const T = { Eof: 0, Punct: 1, Name: 2, Number: 3, String: 4 } as const;
type TokenKind = (typeof T)[keyof typeof T];

interface Token {
  t: TokenKind;
  v: string;
  line: number;
  column: number;
}

class GqlSyntaxError extends Error {
  readonly line: number;
  readonly column: number;
  readonly budget: boolean;
  constructor(message: string, line: number, column: number, budget = false) {
    super(message);
    this.line = line;
    this.column = column;
    this.budget = budget;
  }
}

const tooComplex = (line: number, column: number) => new GqlSyntaxError('Query is too complex.', line, column, true);

function isNameStart(c: number): boolean {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
}

function isDigit(c: number): boolean {
  return c >= 48 && c <= 57;
}

const PUNCTUATORS = '{}()[]:$@!=|&';

function tokenize(src: string): Token[] {
  const tokens: Token[] = [];
  const n = src.length;
  let i = 0;
  let line = 1;
  let lineStart = 0;
  const push = (t: TokenKind, v: string, start: number) => {
    if (tokens.length >= GQL_LIMITS.tokens) throw tooComplex(line, start - lineStart + 1);
    tokens.push({ t, v, line, column: start - lineStart + 1 });
  };

  while (i < n) {
    const c = src.charCodeAt(i);
    // Insignificant: space, tab, comma, CR, BOM
    if (c === 32 || c === 9 || c === 44 || c === 13 || c === 0xfeff) {
      i++;
    } else if (c === 10) {
      i++;
      line++;
      lineStart = i;
    } else if (c === 35) {
      // Comment to end of line
      while (i < n && src.charCodeAt(i) !== 10) i++;
    } else if (isNameStart(c)) {
      const start = i;
      i++;
      while (i < n && (isNameStart(src.charCodeAt(i)) || isDigit(src.charCodeAt(i)))) i++;
      if (i - start > GQL_LIMITS.nameLength) throw tooComplex(line, start - lineStart + 1);
      push(T.Name, src.slice(start, i), start);
    } else if (isDigit(c) || c === 45) {
      const start = i;
      i++;
      // Digits, '.', 'e', 'E', '+', '-': validated by Number() below
      while (i < n) {
        const d = src.charCodeAt(i);
        if (isDigit(d) || d === 46 || d === 101 || d === 69 || d === 43 || d === 45) i++;
        else break;
      }
      const text = src.slice(start, i);
      if (i - start > 32 || !Number.isFinite(Number(text))) {
        throw new GqlSyntaxError(`Syntax Error: Invalid number, unexpected "${text.slice(0, 16)}".`, line, start - lineStart + 1);
      }
      push(T.Number, text, start);
    } else if (c === 34) {
      const start = i;
      const startLine = line;
      const startCol = start - lineStart + 1;
      if (src.charCodeAt(i + 1) === 34 && src.charCodeAt(i + 2) === 34) {
        // Block string: runs to the next unescaped """
        i += 3;
        let closed = false;
        while (i < n) {
          const d = src.charCodeAt(i);
          if (d === 92 && src.startsWith('"""', i + 1)) {
            i += 4;
          } else if (d === 34 && src.charCodeAt(i + 1) === 34 && src.charCodeAt(i + 2) === 34) {
            closed = true;
            break;
          } else {
            if (d === 10) {
              line++;
              lineStart = i + 1;
            }
            i++;
          }
        }
        if (!closed) throw new GqlSyntaxError('Syntax Error: Unterminated string.', startLine, startCol);
        tokens.push({ t: T.String, v: src.slice(start + 3, i), line: startLine, column: startCol });
        if (tokens.length > GQL_LIMITS.tokens) throw tooComplex(startLine, startCol);
        i += 3;
      } else {
        i++;
        let closed = false;
        while (i < n) {
          const d = src.charCodeAt(i);
          if (d === 92) {
            i += 2;
          } else if (d === 34) {
            closed = true;
            break;
          } else if (d === 10) {
            break;
          } else {
            i++;
          }
        }
        if (!closed) throw new GqlSyntaxError('Syntax Error: Unterminated string.', startLine, startCol);
        let value: unknown;
        try {
          // A GraphQL string literal without raw control characters is also a JSON string literal
          value = JSON.parse(src.slice(start, i + 1));
        } catch {
          throw new GqlSyntaxError('Syntax Error: Invalid character within String.', startLine, startCol);
        }
        push(T.String, String(value), start);
        i++;
      }
    } else if (c === 46) {
      if (src.charCodeAt(i + 1) !== 46 || src.charCodeAt(i + 2) !== 46) {
        throw new GqlSyntaxError('Syntax Error: Unexpected character: ".".', line, i - lineStart + 1);
      }
      push(T.Punct, '...', i);
      i += 3;
    } else if (PUNCTUATORS.includes(src[i]!)) {
      push(T.Punct, src[i]!, i);
      i++;
    } else {
      const shown = c < 32 || c > 126 ? `U+${c.toString(16).toUpperCase().padStart(4, '0')}` : `"${src[i]}"`;
      throw new GqlSyntaxError(`Syntax Error: Unexpected character: ${shown}.`, line, i - lineStart + 1);
    }
  }
  tokens.push({ t: T.Eof, v: '<EOF>', line, column: n - lineStart + 1 });
  return tokens;
}

class Parser {
  private readonly tokens: Token[];
  private pos = 0;

  constructor(tokens: Token[]) {
    this.tokens = tokens;
  }

  private peek(): Token {
    return this.tokens[this.pos]!;
  }

  private describe(tok: Token): string {
    if (tok.t === T.Eof) return '<EOF>';
    if (tok.t === T.Name) return `Name "${tok.v}"`;
    if (tok.t === T.String) return 'String';
    if (tok.t === T.Number) return `Number "${tok.v}"`;
    return `"${tok.v}"`;
  }

  private fail(expected?: string): never {
    const tok = this.peek();
    const found = this.describe(tok);
    throw new GqlSyntaxError(
      expected ? `Syntax Error: Expected ${expected}, found ${found}.` : `Syntax Error: Unexpected ${found}.`,
      tok.line,
      tok.column,
    );
  }

  private isPunct(v: string): boolean {
    const tok = this.peek();
    return tok.t === T.Punct && tok.v === v;
  }

  private eat(v: string): boolean {
    if (!this.isPunct(v)) return false;
    this.pos++;
    return true;
  }

  private expect(v: string): void {
    if (!this.eat(v)) this.fail(`"${v}"`);
  }

  private name(): string {
    const tok = this.peek();
    if (tok.t !== T.Name) this.fail('Name');
    this.pos++;
    return tok.v;
  }

  parseDocument(): GqlDocument {
    const doc: GqlDocument = { operations: [], fragments: new Map() };
    while (this.peek().t !== T.Eof) {
      const tok = this.peek();
      if (tok.t === T.Punct && tok.v === '{') {
        doc.operations.push({ type: 'query', selections: this.selectionSet(1), varDefaults: new Map() });
      } else if (tok.t === T.Name && (tok.v === 'query' || tok.v === 'mutation' || tok.v === 'subscription')) {
        this.pos++;
        const op: GqlOperation = { type: tok.v, selections: [], varDefaults: new Map() };
        if (this.peek().t === T.Name) op.name = this.name();
        if (this.eat('(')) this.variableDefinitions(op.varDefaults);
        this.directives();
        op.selections = this.selectionSet(1);
        doc.operations.push(op);
      } else if (tok.t === T.Name && tok.v === 'fragment') {
        this.pos++;
        const fragName = this.name();
        if (this.name() !== 'on') {
          this.pos--;
          this.fail('"on"');
        }
        this.name();
        this.directives();
        if (doc.fragments.size >= GQL_LIMITS.fragments) throw tooComplex(tok.line, tok.column);
        doc.fragments.set(fragName, this.selectionSet(1));
      } else {
        this.fail();
      }
    }
    if (doc.operations.length === 0 && doc.fragments.size === 0) this.fail();
    return doc;
  }

  private variableDefinitions(defaults: Map<string, GqlValue>): void {
    do {
      this.expect('$');
      const varName = this.name();
      this.expect(':');
      this.typeRef(0);
      if (this.eat('=')) defaults.set(varName, this.value(0));
      this.directives();
    } while (!this.isPunct(')') && this.peek().t !== T.Eof);
    this.expect(')');
  }

  private typeRef(depth: number): void {
    if (depth > GQL_LIMITS.valueDepth) throw tooComplex(this.peek().line, this.peek().column);
    if (this.eat('[')) {
      this.typeRef(depth + 1);
      this.expect(']');
    } else {
      this.name();
    }
    this.eat('!');
  }

  private directives(): void {
    while (this.eat('@')) {
      this.name();
      if (this.eat('(')) this.argumentList();
    }
  }

  private argumentList(): Map<string, GqlValue> {
    const args = new Map<string, GqlValue>();
    do {
      const argName = this.name();
      this.expect(':');
      args.set(argName, this.value(0));
    } while (!this.isPunct(')') && this.peek().t !== T.Eof);
    this.expect(')');
    return args;
  }

  private value(depth: number): GqlValue {
    const tok = this.peek();
    if (depth > GQL_LIMITS.valueDepth) throw tooComplex(tok.line, tok.column);
    if (tok.t === T.Punct) {
      if (this.eat('$')) return { kind: 'var', name: this.name() };
      if (this.eat('[')) {
        while (!this.isPunct(']') && this.peek().t !== T.Eof) this.value(depth + 1);
        this.expect(']');
        return { kind: 'other' };
      }
      if (this.eat('{')) {
        while (!this.isPunct('}') && this.peek().t !== T.Eof) {
          this.name();
          this.expect(':');
          this.value(depth + 1);
        }
        this.expect('}');
        return { kind: 'other' };
      }
      this.fail();
    }
    if (tok.t === T.Eof) this.fail();
    this.pos++;
    if (tok.t === T.Number) return { kind: 'lit', value: Number(tok.v) };
    if (tok.t === T.String) return { kind: 'lit', value: tok.v };
    if (tok.v === 'true' || tok.v === 'false') return { kind: 'lit', value: tok.v === 'true' };
    if (tok.v === 'null') return { kind: 'lit', value: null };
    return { kind: 'other' };
  }

  private selectionSet(depth: number): GqlSelection[] {
    const open = this.peek();
    if (depth > GQL_LIMITS.selectionDepth) throw tooComplex(open.line, open.column);
    this.expect('{');
    const selections: GqlSelection[] = [];
    while (!this.isPunct('}')) {
      if (this.peek().t === T.Eof) this.fail('Name');
      if (this.eat('...')) {
        const tok = this.peek();
        if (tok.t === T.Name && tok.v !== 'on') {
          this.pos++;
          this.directives();
          selections.push({ type: 'spread', name: tok.v });
        } else {
          if (tok.t === T.Name) {
            this.pos++;
            this.name();
          }
          this.directives();
          selections.push({ type: 'inline', selections: this.selectionSet(depth + 1) });
        }
        continue;
      }
      const first = this.peek();
      let fieldName = this.name();
      let alias: string | undefined;
      if (this.eat(':')) {
        alias = fieldName;
        fieldName = this.name();
      }
      const args = this.eat('(') ? this.argumentList() : new Map<string, GqlValue>();
      this.directives();
      const sub = this.isPunct('{') ? this.selectionSet(depth + 1) : null;
      selections.push({ type: 'field', name: fieldName, alias, args, selections: sub, line: first.line, column: first.column });
    }
    if (selections.length === 0) this.fail('Name');
    this.expect('}');
    return selections;
  }
}

/** Parses a GraphQL document within GQL_LIMITS. Never throws. */
export function parseGraphql(query: string): GqlParseResult {
  if (query.length > GQL_LIMITS.queryChars) {
    return { ok: false, message: 'Query is too complex.', line: 1, column: 1, budget: true };
  }
  try {
    return { ok: true, doc: new Parser(tokenize(query)).parseDocument() };
  } catch (err) {
    if (err instanceof GqlSyntaxError) {
      return { ok: false, message: err.message, line: err.line, column: err.column, budget: err.budget };
    }
    return { ok: false, message: 'Syntax Error: Unexpected input.', line: 1, column: 1, budget: false };
  }
}
