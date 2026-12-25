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

/** Telemetry-safe hint: first 6 + '***' + last 4 characters. Never the full value. */
export function maskHoneyValue(value: string): string {
  return value.length >= MIN_HONEY_LEN ? `${value.slice(0, 6)}***${value.slice(-4)}` : '***';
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

/** True when `text` carries `value` raw or in any decodable spelling (percent, double-percent, JSON escapes). */
export function containsHoneyValue(text: string, value: string): boolean {
  if (text.includes(value)) return true;
  return encodedPattern(value).test(text);
}

/**
 * Replaces every honey value in `text` (raw, canonical or non-canonical percent-encoding such as %41KIA,
 * %2f / %2F, one level of double encoding, and JSON \u00XX / \/ escapes) with its masked hint. Callers must
 * scrub BEFORE truncating, so a value straddling a cut can never survive as a partial.
 */
export function scrubHoneyValues(text: string, values: readonly string[]): string {
  let out = text;
  for (const v of values) {
    const mask = maskHoneyValue(v);
    if (out.includes(v)) out = out.split(v).join(mask);
    out = out.replace(encodedPattern(v), mask);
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
