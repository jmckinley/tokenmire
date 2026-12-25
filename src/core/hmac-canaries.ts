/**
 * HMAC-SHA256 stateless canaries (v1.2.0 G2).
 *
 * Every value here is a pure function of the deployment seed (plus a rotation window id where noted), so any
 * isolate that shares the seed can recognise a replayed canary with zero KV reads and zero KV writes, even a
 * brand-new TarpitEngine that never issued it. WebCrypto only (crypto.subtle): runs unchanged on Node.js >= 22
 * and Cloudflare Workers with no runtime dependencies.
 *
 * Domain separation: every HMAC message starts with a versioned, purpose-specific prefix ('akia:v1:',
 * 'planted:v1:', 'timed:v1:') and variable-length fields are length-prefixed, so no message of one kind can
 * collide with a message of another kind.
 */

const TEXT_ENCODER = new TextEncoder();

/** Bounded pool of AKIA key pairs per rotation window: replay lookup is one Map probe per window. */
export const HMAC_AKIA_SLOTS = 32;

const MAX_KEY_CACHE = 64;
const MAX_POOL_CACHE = 64;
const AKIA_RE = /^AKIA[A-Z2-7]{16}$/;
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const PLANTED_TAG_LEN = 16;
const TIMED_MAC_LEN = 32;
/** Upper bound on a timed token we will even parse (payload is base64url, so ~3 KB of payload). */
const MAX_TIMED_TOKEN_LEN = 4096;
/** Windows checked per verification call (current + previous is the normal case). */
const MAX_VERIFY_WINDOWS = 4;
/** Tolerated clock skew for a timed token's issue time when the caller supplies a clock. */
const TIMED_FUTURE_SKEW_SEC = 60;

export interface HmacAkiaKeyPair {
  accessKeyId: string;
  secretAccessKey: string;
}

export interface HmacAkiaPoolEntry extends HmacAkiaKeyPair {
  slot: number;
}

export interface HmacAkiaMatch extends HmacAkiaPoolEntry {
  windowId: number;
}

interface CachedPool {
  entries: ReadonlyArray<HmacAkiaPoolEntry>;
  byAccessKeyId: ReadonlyMap<string, HmacAkiaPoolEntry>;
}

/** LRU of imported HMAC keys keyed by seed. Promises are cached so concurrent callers share one import. */
const KEY_CACHE = new Map<string, Promise<CryptoKey>>();
/** LRU of per-(seed, windowId) AKIA pools. */
const POOL_CACHE = new Map<string, Promise<CachedPool>>();

/** Get-with-LRU-touch plus bounded insert (oldest first eviction) shared by both caches. */
function lruGet<V>(cache: Map<string, V>, key: string, max: number, create: () => V): V {
  const hit = cache.get(key);
  if (hit !== undefined) {
    cache.delete(key);
    cache.set(key, hit);
    return hit;
  }
  const value = create();
  if (cache.size >= max) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(key, value);
  return value;
}

/** Lone-surrogate matcher: in /u mode a well-formed pair is one code point, so only unpaired halves match. */
const LONE_SURROGATE_RE = /\p{Surrogate}/u;

/**
 * True when `text` is well-formed UTF-16 (no lone surrogates). TextEncoder silently maps lone surrogates to
 * U+FFFD, so 'a\uD800' and 'a\uD801' would otherwise MAC identically.
 */
export function isWellFormedText(text: string): boolean {
  const native = (text as string & { isWellFormed?: () => boolean }).isWellFormed;
  return typeof native === 'function' ? native.call(text) : !LONE_SURROGATE_RE.test(text);
}

function assertWellFormed(name: string, value: string): void {
  if (typeof value !== 'string' || !isWellFormedText(value)) {
    throw new TypeError(`${name} must be a well-formed string (no lone surrogates)`);
  }
}

function getHmacKey(seed: string): Promise<CryptoKey> {
  return lruGet(KEY_CACHE, seed, MAX_KEY_CACHE, () => {
    const pending = crypto.subtle.importKey('raw', TEXT_ENCODER.encode(seed), { name: 'HMAC', hash: 'SHA-256' }, false, [
      'sign',
    ]);
    // A failed import must not poison the cache for this seed
    pending.catch(() => {
      if (KEY_CACHE.get(seed) === pending) KEY_CACHE.delete(seed);
    });
    return pending;
  });
}

/**
 * Constant-time string comparison: the running time depends only on the longer input's length, never on
 * where the first mismatch is. A length mismatch still returns false (after a full pass).
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const len = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < len; i++) {
    diff |= (i < a.length ? a.charCodeAt(i) : 0) ^ (i < b.length ? b.charCodeAt(i) : 0);
  }
  return diff === 0;
}

/** Raw HMAC-SHA256. Throws TypeError for a seed or message containing lone surrogates (see isWellFormedText). */
export async function hmacSha256Bytes(seed: string, message: string): Promise<Uint8Array> {
  assertWellFormed('seed', seed);
  assertWellFormed('message', message);
  const key = await getHmacKey(seed);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, TEXT_ENCODER.encode(message)));
}

function toHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i]!.toString(16).padStart(2, '0');
  return out;
}

/** Lowercase hex HMAC, truncated to hexLen chars (clamped to 1..64; default the full 64). */
export async function hmacSha256Hex(seed: string, message: string, hexLen = 64): Promise<string> {
  const len = Number.isFinite(hexLen) ? Math.min(64, Math.max(1, Math.floor(hexLen))) : 64;
  return toHex(await hmacSha256Bytes(seed, message)).slice(0, len);
}

/** RFC 4648 Base32 (no padding) of the first `chars * 5` bits of `bytes`. */
function base32(bytes: Uint8Array, chars: number): string {
  let out = '';
  let buffer = 0;
  let bits = 0;
  let idx = 0;
  while (out.length < chars) {
    if (bits < 5) {
      buffer = ((buffer << 8) | bytes[idx++]!) & 0xffff;
      bits += 8;
    }
    out += BASE32_ALPHABET[(buffer >>> (bits - 5)) & 31]!;
    bits -= 5;
  }
  return out;
}

function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

function base64UrlEncode(text: string): string {
  return toBase64(TEXT_ENCODER.encode(text)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlDecode(b64url: string): string | null {
  if (!/^[A-Za-z0-9_-]*$/.test(b64url) || b64url.length % 4 === 1) return null;
  try {
    const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    // ignoreBOM: a payload that starts with U+FEFF must round-trip instead of losing its first character
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
}

function isWindowId(n: number): boolean {
  return Number.isSafeInteger(n) && n >= 0;
}

function assertSlot(windowId: number, slot: number): void {
  if (!isWindowId(windowId)) throw new RangeError(`windowId must be a non-negative safe integer, got ${windowId}`);
  if (!Number.isInteger(slot) || slot < 0 || slot >= HMAC_AKIA_SLOTS) {
    throw new RangeError(`slot must be an integer in [0, ${HMAC_AKIA_SLOTS}), got ${slot}`);
  }
}

/**
 * Deterministic AWS-shaped key pair for (seed, windowId, slot):
 * accessKeyId matches ^AKIA[A-Z2-7]{16}$ and secretAccessKey is 40 chars of standard Base64 [A-Za-z0-9+/].
 */
export async function deriveHmacAkiaKeyPair(seed: string, windowId: number, slot: number): Promise<HmacAkiaKeyPair> {
  assertSlot(windowId, slot);
  const base = `akia:v1:${windowId}:${slot}`;
  const [idMac, secretMac] = await Promise.all([
    hmacSha256Bytes(seed, `${base}:id`),
    hmacSha256Bytes(seed, `${base}:secret`),
  ]);
  return {
    accessKeyId: `AKIA${base32(idMac, 16)}`,
    // 30 bytes encode to exactly 40 Base64 chars with no '=' padding
    secretAccessKey: toBase64(secretMac.subarray(0, 30)),
  };
}

async function buildPool(seed: string, windowId: number): Promise<CachedPool> {
  const pairs = await Promise.all(
    Array.from({ length: HMAC_AKIA_SLOTS }, (_, slot) => deriveHmacAkiaKeyPair(seed, windowId, slot)),
  );
  const entries = Object.freeze(pairs.map((p, slot) => Object.freeze({ slot, ...p })));
  return { entries, byAccessKeyId: new Map(entries.map((e) => [e.accessKeyId, e])) };
}

function getCachedPool(seed: string, windowId: number): Promise<CachedPool> {
  if (!isWindowId(windowId)) return Promise.reject(new RangeError(`windowId must be a non-negative safe integer, got ${windowId}`));
  // seed is arbitrary text, so the window id goes first where it cannot be confused with seed characters
  const cacheKey = `${windowId}\u0000${seed}`;
  return lruGet(POOL_CACHE, cacheKey, MAX_POOL_CACHE, () => {
    const pending = buildPool(seed, windowId);
    pending.catch(() => {
      if (POOL_CACHE.get(cacheKey) === pending) POOL_CACHE.delete(cacheKey);
    });
    return pending;
  });
}

/**
 * All HMAC_AKIA_SLOTS key pairs of a window. The first call per (seed, windowId) costs 64 HMACs; later calls
 * hit a bounded LRU and do no crypto at all. Returned entries are frozen and shared: do not mutate.
 */
export async function getWindowAkiaPool(seed: string, windowId: number): Promise<HmacAkiaPoolEntry[]> {
  return [...(await getCachedPool(seed, windowId)).entries];
}

/**
 * Recognises an AKIA id issued from this seed in any of `windows` (at most MAX_VERIFY_WINDOWS are checked).
 * One Map probe per window after the pool is cached; never touches KV. The Map lookup itself is a
 * variable-time match, so this is NOT a constant-time comparison. That is acceptable here because AKIA ids
 * are public identifiers (the secret half is never compared); the trailing equality check is only a
 * defensive re-confirmation of the Map hit.
 */
export async function verifyStatelessAkia(seed: string, windows: number[], candidate: string): Promise<HmacAkiaMatch | null> {
  if (typeof candidate !== 'string' || !AKIA_RE.test(candidate)) return null;
  const checked = [...new Set(windows.filter(isWindowId))].slice(0, MAX_VERIFY_WINDOWS);
  for (const windowId of checked) {
    const entry = (await getCachedPool(seed, windowId)).byAccessKeyId.get(candidate);
    if (entry && entry.accessKeyId === candidate) return { windowId, ...entry };
  }
  return null;
}

/**
 * Length-prefixed field encoding so ("a:b", "c") and ("a", "b:c") produce different messages. Callers reject
 * lone surrogates first, so UTF-16 lengths map one-to-one onto the UTF-8 bytes actually MACed.
 */
function fields(...parts: string[]): string {
  return parts.map((p) => `${p.length}:${p}`).join('|');
}

/**
 * Non-rotating planted tag: 16 lowercase hex chars that depend only on (seed, kind, label), never on the
 * rotation window, so artifacts planted once (repo files, docs, wiki pages) stay attributable forever.
 */
export async function derivePlantedTag(seed: string, kind: string, label: string): Promise<string> {
  assertWellFormed('kind', kind);
  assertWellFormed('label', label);
  return hmacSha256Hex(seed, `planted:v1:${fields(kind, label)}`, PLANTED_TAG_LEN);
}

export async function verifyPlantedTag(seed: string, kind: string, label: string, tag: string): Promise<boolean> {
  if (typeof tag !== 'string' || tag.length !== PLANTED_TAG_LEN) return false;
  if (![seed, kind, label].every((v) => typeof v === 'string' && isWellFormedText(v))) return false;
  return constantTimeEqual(await derivePlantedTag(seed, kind, label), tag.toLowerCase());
}

function timedMac(seed: string, purpose: string, payloadB64: string, issuedAtSec: number): Promise<string> {
  return hmacSha256Hex(seed, `timed:v1:${fields(purpose, String(issuedAtSec), payloadB64)}`, TIMED_MAC_LEN);
}

/**
 * Signed, purpose-bound token `<base64url(payload)>.<issuedAtSec>.<32 hex HMAC>`. The purpose is bound into
 * the MAC so a token minted for one job type never verifies for another. Throws RangeError when the token
 * would exceed MAX_TIMED_TOKEN_LEN (verifyTimedToken would always reject it) and TypeError for lone surrogates.
 */
export async function signTimedToken(seed: string, purpose: string, payload: string, issuedAtSec: number): Promise<string> {
  if (!Number.isSafeInteger(issuedAtSec) || issuedAtSec < 0) {
    throw new RangeError(`issuedAtSec must be a non-negative safe integer, got ${issuedAtSec}`);
  }
  assertWellFormed('purpose', purpose);
  assertWellFormed('payload', payload);
  const payloadB64 = base64UrlEncode(payload);
  const tokenLen = payloadB64.length + String(issuedAtSec).length + TIMED_MAC_LEN + 2;
  if (tokenLen > MAX_TIMED_TOKEN_LEN) {
    throw new RangeError(`timed token would be ${tokenLen} chars, above the ${MAX_TIMED_TOKEN_LEN} limit`);
  }
  return `${payloadB64}.${issuedAtSec}.${await timedMac(seed, purpose, payloadB64, issuedAtSec)}`;
}

export interface VerifyTimedTokenOptions {
  /** Reject tokens issued more than this many seconds before nowSec. */
  maxAgeSec?: number;
  /** Clock in epoch seconds (default: Date.now()). Supplying any option also rejects tokens dated > 60 s ahead. */
  nowSec?: number;
}

/**
 * Verifies a token from signTimedToken. Without options only the MAC is checked; pass `{ maxAgeSec }` (and
 * optionally `nowSec`) to enforce expiry and to reject future-dated tokens beyond TIMED_FUTURE_SKEW_SEC.
 */
export async function verifyTimedToken(
  seed: string,
  purpose: string,
  token: string,
  options?: VerifyTimedTokenOptions,
): Promise<{ payload: string; issuedAtSec: number } | null> {
  if (options?.maxAgeSec !== undefined && !(Number.isFinite(options.maxAgeSec) && options.maxAgeSec >= 0)) {
    throw new RangeError(`maxAgeSec must be a non-negative finite number, got ${options.maxAgeSec}`);
  }
  if (options?.nowSec !== undefined && !Number.isFinite(options.nowSec)) {
    throw new RangeError(`nowSec must be a finite number, got ${options.nowSec}`);
  }
  if (typeof token !== 'string' || token.length > MAX_TIMED_TOKEN_LEN) return null;
  if (typeof seed !== 'string' || typeof purpose !== 'string' || !isWellFormedText(seed) || !isWellFormedText(purpose)) {
    return null;
  }
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [payloadB64, issuedRaw, mac] = parts as [string, string, string];
  // Canonical decimal only (no sign, no leading zeros, no exponent) so one token has exactly one spelling
  if (!/^(?:0|[1-9]\d{0,15})$/.test(issuedRaw) || !/^[0-9a-f]{32}$/.test(mac)) return null;
  const issuedAtSec = Number(issuedRaw);
  if (!Number.isSafeInteger(issuedAtSec)) return null;
  const payload = base64UrlDecode(payloadB64);
  // Re-encoding must reproduce the token bytes exactly (rejects non-canonical base64url spellings)
  if (payload === null || base64UrlEncode(payload) !== payloadB64) return null;
  if (options && (options.maxAgeSec !== undefined || options.nowSec !== undefined)) {
    const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
    if (issuedAtSec > nowSec + TIMED_FUTURE_SKEW_SEC) return null;
    if (options.maxAgeSec !== undefined && nowSec - issuedAtSec > options.maxAgeSec) return null;
  }
  const expected = await timedMac(seed, purpose, payloadB64, issuedAtSec);
  return constantTimeEqual(expected, mac) ? { payload, issuedAtSec } : null;
}

/** Test-only: drops both caches so cold-path behaviour can be exercised. */
export function clearHmacCachesForTests(): void {
  KEY_CACHE.clear();
  POOL_CACHE.clear();
}

/** Test-only: current cache sizes, to assert the LRU bounds hold. */
export function hmacCacheSizesForTests(): { keys: number; pools: number } {
  return { keys: KEY_CACHE.size, pools: POOL_CACHE.size };
}
