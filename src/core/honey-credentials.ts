/**
 * BYO real honey credentials (v1.2.0 G1).
 *
 * Operators may supply real-but-powerless credentials (an AWS IAM key with no permissions, a GitHub PAT on an
 * empty account, OpenAI / Anthropic keys with zero quota) whose provider-side use the operator already
 * monitors. TokenMire embeds them in matching decoys and detects their replay statelessly: the values come
 * from config, so every isolate recognises them with zero KV reads or writes.
 *
 * The raw values are secrets. They are never registered as canaries, never persisted to KV, and never written
 * to telemetry: events carry only maskHoneyValue() hints, and scrubHoneyValues() strips them from logged text.
 */
import type { CanaryArtifact, TarpitConfig } from './types.ts';

/** Shortest value treated as a honey credential (anything shorter would match far too much text). */
const MIN_HONEY_LEN = 12;

export interface HoneyCredentialSet {
  /** Every configured value (both AWS halves included), deduplicated, longest first. */
  readonly values: readonly string[];
  /** AWS pair, only when BOTH halves are configured. */
  readonly aws?: { accessKeyId: string; secretAccessKey: string };
  readonly githubToken?: string;
  readonly openaiApiKey?: string;
  readonly anthropicApiKey?: string;
}

function clean(v: string | undefined): string | undefined {
  const t = v?.trim();
  return t && t.length >= MIN_HONEY_LEN && !/[\s"'\\]/.test(t) ? t : undefined;
}

/** Normalised BYO honey credentials of a config. Values shorter than 12 chars or containing quotes/whitespace are ignored. */
export function honeyCredentials(config: TarpitConfig): HoneyCredentialSet {
  const accessKeyId = clean(config.honeyAwsAccessKeyId);
  const secretAccessKey = clean(config.honeyAwsSecretAccessKey);
  const githubToken = clean(config.honeyGithubToken);
  const openaiApiKey = clean(config.honeyOpenaiApiKey);
  const anthropicApiKey = clean(config.honeyAnthropicApiKey);
  const values = [...new Set([accessKeyId, secretAccessKey, githubToken, openaiApiKey, anthropicApiKey].filter((v): v is string => Boolean(v)))];
  // Longest first so scrubbing a value that contains another never leaves a partial secret behind
  values.sort((a, b) => b.length - a.length);
  return {
    values,
    aws: accessKeyId && secretAccessKey ? { accessKeyId, secretAccessKey } : undefined,
    githubToken,
    openaiApiKey,
    anthropicApiKey,
  };
}

/** Values at least this long get the 6 + 4 hint; shorter ones reveal 2 + 2 so most of the value stays hidden. */
const FULL_HINT_MIN_LEN = 20;

/**
 * Telemetry-safe hint: first 6 + '***' + last 4 characters (first 2 + last 2 for values under 20 chars, where
 * 6 + 4 would disclose most of the secret). Never the full value.
 */
export function maskHoneyValue(value: string): string {
  if (value.length < MIN_HONEY_LEN) return '***';
  return value.length >= FULL_HINT_MIN_LEN ? `${value.slice(0, 6)}***${value.slice(-4)}` : `${value.slice(0, 2)}***${value.slice(-2)}`;
}

/** Hex digit as a case-insensitive character class (percent-encoding and \u escapes accept either case). */
function hexClass(digit: string): string {
  return /[a-f]/i.test(digit) ? `[${digit.toLowerCase()}${digit.toUpperCase()}]` : digit;
}

/**
 * Every spelling of one character a log or decoder would turn back into it: the literal, %XX (either hex
 * case, any char, not just the ones encodeURIComponent escapes), one level of double encoding (%25XX), a
 * JSON \u00XX escape, and JSON's optional \/ for '/'. Non-ASCII characters match literally only.
 */
function charAlternatives(ch: string): string {
  const literal = ch.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
  if (ch.charCodeAt(0) > 0x7f) return literal;
  const hex = ch.charCodeAt(0).toString(16).padStart(2, '0');
  const h = `${hexClass(hex[0]!)}${hexClass(hex[1]!)}`;
  const alts = [literal, `%${h}`, `%25${h}`, `\\\\u00${h}`];
  if (ch === '/') alts.push('\\\\/');
  return `(?:${alts.join('|')})`;
}

const PATTERN_CACHE = new Map<string, RegExp>();
const MAX_PATTERN_CACHE = 64;

/** Global regex matching a honey value in any of its decodable spellings (cached per value). */
function encodedPattern(value: string): RegExp {
  let re = PATTERN_CACHE.get(value);
  if (!re) {
    re = new RegExp(Array.from(value, charAlternatives).join(''), 'g');
    if (PATTERN_CACHE.size >= MAX_PATTERN_CACHE) {
      const oldest = PATTERN_CACHE.keys().next().value;
      if (oldest !== undefined) PATTERN_CACHE.delete(oldest);
    }
    PATTERN_CACHE.set(value, re);
  }
  re.lastIndex = 0;
  return re;
}

const TEXT_ENCODER = new TextEncoder();

/** Literal base64 spellings of one alignment of a value, plus a regex for its escaped spellings. */
interface Base64Matcher {
  /** Standard and URL-safe alphabet spellings (identical when the core has no '+' or '/'). */
  literals: string[];
  /** The same core with every character in any percent / JSON-escaped spelling. */
  pattern: RegExp;
  /** The character before / after the core also carries bits of the value (shared with a neighbouring byte). */
  lead: boolean;
  trail: boolean;
}

/** A [start, end) span of text holding a base64 core, and whether its neighbours carry value bits too. */
interface Base64Span {
  start: number;
  end: number;
  lead: boolean;
  trail: boolean;
}

const BASE64_CACHE = new Map<string, Base64Matcher[]>();

/**
 * Base64 "cores" of a value: for each of the three byte alignments it can have inside an encoded string
 * (alone, or after a `user:` prefix as in Basic auth), the run of base64 characters determined by the value
 * alone, whatever precedes or follows it. A text carries the value base64-encoded exactly when it contains one
 * of them, so no decoding of attacker-controlled text is ever needed.
 */
function base64Matchers(value: string): Base64Matcher[] {
  let matchers = BASE64_CACHE.get(value);
  if (matchers) return matchers;
  const bytes = TEXT_ENCODER.encode(value);
  matchers = [];
  for (let offset = 0; offset < 3; offset++) {
    let bin = '\0'.repeat(offset);
    for (const b of bytes) bin += String.fromCharCode(b);
    const bits = (offset + bytes.length) * 8;
    // Characters touched by the padding prefix or by whatever byte follows the value are not part of the core
    const core = btoa(bin).replace(/=+$/, '').slice(Math.ceil((offset * 8) / 6), Math.floor(bits / 6));
    if (core.length < MIN_HONEY_LEN) continue;
    const urlSafe = core.replace(/\+/g, '-').replace(/\//g, '_');
    const source = Array.from(core, (ch) =>
      ch === '+' ? `(?:${charAlternatives(ch)}|-)` : ch === '/' ? `(?:${charAlternatives(ch)}|_)` : charAlternatives(ch),
    ).join('');
    matchers.push({
      literals: urlSafe === core ? [core] : [core, urlSafe],
      pattern: new RegExp(source, 'g'),
      lead: offset > 0,
      trail: bits % 6 !== 0,
    });
  }
  if (BASE64_CACHE.size >= MAX_PATTERN_CACHE) {
    const oldest = BASE64_CACHE.keys().next().value;
    if (oldest !== undefined) BASE64_CACHE.delete(oldest);
  }
  BASE64_CACHE.set(value, matchers);
  return matchers;
}

/**
 * Spans of `text` holding a base64 encoding of `value` (standard or URL-safe alphabet, any byte alignment,
 * optionally percent / JSON-escaped). Plain substring probes unless the text carries an escape character.
 */
function base64Spans(text: string, value: string): Base64Span[] {
  const spans: Base64Span[] = [];
  if (text.length < MIN_HONEY_LEN) return spans;
  const escaped = text.includes('%') || text.includes('\\');
  for (const { literals, pattern, lead, trail } of base64Matchers(value)) {
    for (const literal of literals) {
      for (let i = text.indexOf(literal); i >= 0; i = text.indexOf(literal, i + literal.length)) {
        spans.push({ start: i, end: i + literal.length, lead, trail });
      }
    }
    if (!escaped) continue;
    pattern.lastIndex = 0;
    for (let m = pattern.exec(text); m; m = pattern.exec(text)) spans.push({ start: m.index, end: m.index + m[0].length, lead, trail });
  }
  return spans;
}

/** Length of the base64 character (literal, or a percent-encoded '+' / '/' / '=') ending at / starting from `at`. */
function base64CharBefore(text: string, at: number, min: number): number {
  if (at - 1 >= min && /[A-Za-z0-9+/_-]/.test(text[at - 1]!)) return 1;
  return at - 3 >= min && /^%2[bf]$/i.test(text.slice(at - 3, at)) ? 3 : 0;
}

function base64CharAfter(text: string, at: number, padding: boolean): number {
  const ch = text[at];
  if (ch !== undefined && (padding ? ch === '=' : /[A-Za-z0-9+/_-]/.test(ch))) return 1;
  return (padding ? /^%3d$/i : /^%2[bf]$/i).test(text.slice(at, at + 3)) ? 3 : 0;
}

/**
 * Replaces every base64 encoding of `value` in `text` with `mask`: the core, the neighbouring character on
 * each side that shares bits with the value's first / last byte, and trailing padding. The rest of the run
 * encodes other bytes (a `user:` prefix, the other half of a key pair) and is left to its own scrub.
 */
function scrubBase64(text: string, value: string, mask: string): string {
  const spans = base64Spans(text, value);
  if (spans.length === 0) return text;
  spans.sort((a, b) => a.start - b.start);
  let out = '';
  let cursor = 0;
  for (const span of spans) {
    if (span.end <= cursor) continue;
    let start = Math.max(span.start, cursor);
    let end = span.end;
    if (span.lead) start -= base64CharBefore(text, start, cursor);
    if (span.trail) end += base64CharAfter(text, end, false);
    for (let pad = 0; pad < 2; pad++) {
      const len = base64CharAfter(text, end, true);
      if (len === 0) break;
      end += len;
    }
    out += text.slice(cursor, start) + mask;
    cursor = end;
  }
  return out + text.slice(cursor);
}

/** True when `text` carries `value` raw, in any decodable spelling (percent, double-percent, JSON escapes) or base64-encoded. */
export function containsHoneyValue(text: string, value: string): boolean {
  if (text.includes(value)) return true;
  if (encodedPattern(value).test(text)) return true;
  return base64Spans(text, value).length > 0;
}

/**
 * Replaces every honey value in `text` (raw, canonical or non-canonical percent-encoding such as %41KIA,
 * %2f / %2F, one level of double encoding, JSON \u00XX / \/ escapes, and base64 / base64url at any byte
 * alignment, e.g. a logged `Basic` credential) with its masked hint. Callers must scrub BEFORE truncating, so
 * a value straddling a cut can never survive as a partial.
 */
export function scrubHoneyValues(text: string, values: readonly string[]): string {
  let out = text;
  for (const v of values) {
    const mask = maskHoneyValue(v);
    if (out.includes(v)) out = out.split(v).join(mask);
    out = out.replace(encodedPattern(v), mask);
    out = scrubBase64(out, v, mask);
  }
  return out;
}

/** True when a token emitted by a decoy overlaps a honey value (either contains the other). */
export function overlapsHoneyValue(token: string, values: readonly string[]): boolean {
  return token.length > 0 && values.some((h) => h.includes(token) || token.includes(h));
}

/** Decoded `Authorization: Basic` credentials (how git sends a ghp_ token), or '' when absent/malformed. */
export function decodeBasicAuth(header: string | null | undefined): string {
  const m = /^Basic\s+([A-Za-z0-9+/=]{4,8192})$/i.exec((header ?? '').trim());
  if (!m) return '';
  try {
    return atob(m[1]!);
  } catch {
    return '';
  }
}

/**
 * Stateless BYO replay detection over request text (query, decoded query values, body, auth headers).
 * Encoded spellings count too. Returns one artifact per distinct honey value present; `value` holds the
 * masked hint only.
 */
export function detectHoneyReplays(haystack: string, values: readonly string[], nowMs: number): CanaryArtifact[] {
  if (values.length === 0 || !haystack) return [];
  const hits: CanaryArtifact[] = [];
  for (const v of values) {
    if (!containsHoneyValue(haystack, v)) continue;
    hits.push({
      type: 'byo_honey_key',
      value: maskHoneyValue(v),
      issuedToIp: 'unknown',
      issuedPath: 'stateless:byo-honey',
      issuedAt: new Date(nowMs).toISOString(),
    });
  }
  return hits;
}

/**
 * Extra .env-family pairs for the BYO GitHub / OpenAI / Anthropic keys. A name already used by the AI
 * breadcrumbs (OPENAI_API_KEY is the gateway key) gets a _BATCH suffix instead of shadowing it, and a value
 * already present (e.g. a honey Anthropic key placed as the stack's provider key) is not repeated.
 */
export function honeyEnvPairs(honey: HoneyCredentialSet, existing: ReadonlyArray<[string, string]>): Array<[string, string]> {
  const names = new Set(existing.map(([k]) => k));
  const present = new Set(existing.map(([, v]) => v));
  const out: Array<[string, string]> = [];
  const add = (name: string, value: string | undefined) => {
    if (!value || present.has(value)) return;
    const finalName = names.has(name) ? name.replace(/_API_KEY$|_TOKEN$/, '_BATCH$&') : name;
    names.add(finalName);
    present.add(value);
    out.push([finalName, value]);
  };
  add('GITHUB_TOKEN', honey.githubToken);
  add('OPENAI_API_KEY', honey.openaiApiKey);
  add('ANTHROPIC_API_KEY', honey.anthropicApiKey);
  return out;
}
