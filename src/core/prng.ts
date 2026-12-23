/**
 * Zero-dependency deterministic PRNG + cryptographic random fallback.
 * Runs identically in Node.js, Cloudflare Workers, Deno, Bun, and browsers.
 */

export type Rng = () => number;

const TEXT_ENCODER = new TextEncoder();

export function hashString(input: string, init = 0x811c9dc5): number {
  let h = init >>> 0;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  // Avalanche mix
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  h ^= h >>> 16;
  return h >>> 0;
}

/**
 * Derives 128 bits of state (4 independent 32-bit lanes) from an arbitrary-length seed string
 * so long TARPIT_SEED values are not bottlenecked to 32-bit entropy.
 */
function seedTo128(seed: string): [number, number, number, number] {
  const s0 = hashString(`lane0:${seed.length}:${seed}`, 0x811c9dc5);
  const s1 = hashString(`lane1:${seed}:${seed.length}`, 0x9e3779b9);
  const s2 = hashString(`${seed}:lane2:${s0}`, 0x85ebca6b);
  const s3 = hashString(`${s1}:lane3:${seed}`, 0xc2b2ae35);
  return [s0, s1, s2, s3];
}

/** 128-bit seeded tag generator (4-lane sfc32) for stateless labyrinth hop signatures. */
export function keyedTag(seed: string, value: string, length = 10): string {
  const rng = createRng(`ktag:v3:${seed}:${value}:${seed.length}`);
  const alphabet = '0123456789abcdefghijklmnopqrstuvwxyz';
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[Math.floor(rng() * alphabet.length)];
  }
  return out;
}

/**
 * 128-bit state deterministic PRNG (sfc32) with 15 warm-up rounds.
 * Preserves 128 bits of seed entropy while remaining 100% synchronous and zero-dependency.
 */
export function createRng(seed: string): Rng {
  let [a, b, c, d] = seedTo128(seed);
  const next = (): number => {
    a |= 0;
    b |= 0;
    c |= 0;
    d |= 0;
    const t = (((a + b) | 0) + d) | 0;
    d = (d + 1) | 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) | 0;
    c = (c << 21) | (c >>> 11);
    c = (c + t) | 0;
    return (t >>> 0) / 4294967296;
  };
  for (let i = 0; i < 15; i++) next();
  return next;
}

export function randInt(rng: Rng, minInclusive: number, maxInclusive: number): number {
  return minInclusive + Math.floor(rng() * (maxInclusive - minInclusive + 1));
}

export function pick<T>(rng: Rng, items: readonly T[]): T {
  return items[Math.floor(rng() * items.length)]!;
}

export function pickN<T>(rng: Rng, items: readonly T[], count: number): T[] {
  const copy = [...items];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = copy[i]!;
    copy[i] = copy[j]!;
    copy[j] = tmp;
  }
  return copy.slice(0, Math.min(count, copy.length));
}

export function randFromAlphabet(rng: Rng, alphabet: string, length: number): string {
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[Math.floor(rng() * alphabet.length)];
  }
  return out;
}

export function randHex(rng: Rng, length: number): string {
  return randFromAlphabet(rng, '0123456789abcdef', length);
}

export function randAlnum(rng: Rng, length: number): string {
  return randFromAlphabet(rng, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789', length);
}

export function randBase32(rng: Rng, length: number): string {
  return randFromAlphabet(rng, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', length);
}

export function randBcryptChars(rng: Rng, length: number): string {
  return randFromAlphabet(rng, './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789', length);
}

export function randBase64Url(rng: Rng, length: number): string {
  return randFromAlphabet(rng, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_', length);
}

export function encodeBase64Url(input: string): string {
  const bytes = TEXT_ENCODER.encode(input);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function generateEphemeralSeed(): string {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}
