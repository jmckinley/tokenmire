/**
 * Real WebCrypto keypair generator (ECDSA P-256 PKCS#8 PEM & Ed25519 OpenSSH v1 PEM).
 * Generated once per rotation window/epoch and cached in memory so synthetic keys pass
 * `openssl pkey -check` and `ssh-keygen -y` offline validation while remaining 100% fake/unused.
 * Runs natively in both Node.js >= 22 and Cloudflare Workers with zero dependencies.
 */

import { createRng, randHex } from './prng.ts';

const TEXT_ENCODER = new TextEncoder();

interface CachedWindowKeys {
  tlsPem: string;
  sshPem: string;
}

const KEY_CACHE = new Map<string, CachedWindowKeys>();
const MAX_KEY_CACHE = 16;

function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

function wrapLines(b64: string, width: number): string {
  const out: string[] = [];
  for (let i = 0; i < b64.length; i += width) {
    out.push(b64.slice(i, i + width));
  }
  return out.join('\n');
}

function u32be(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

function sshString(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + bytes.length);
  out.set(u32be(bytes.length), 0);
  out.set(bytes, 4);
  return out;
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/**
 * Generates a real, openssl-valid PKCS#8 ECDSA P-256 private key PEM.
 */
async function generateRealTlsPem(): Promise<string> {
  const kp = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  return [
    '-----BEGIN PRIVATE KEY-----',
    wrapLines(toBase64(pkcs8), 64),
    '-----END PRIVATE KEY-----',
    '',
  ].join('\n');
}

/**
 * Generates a real, ssh-keygen-valid OpenSSH v1 Ed25519 private key PEM.
 */
async function generateRealOpenSshPem(comment: string): Promise<string> {
  const kp = (await crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  // PKCS#8 Ed25519 private key always ends with the 32-byte raw Ed25519 seed
  const seed32 = privPkcs8.subarray(privPkcs8.length - 32);
  const priv64 = concatBytes([seed32, pubRaw]);

  const keyType = TEXT_ENCODER.encode('ssh-ed25519');
  const pubBlob = concatBytes([sshString(keyType), sshString(pubRaw)]);

  const checkInt = new Uint8Array(4);
  crypto.getRandomValues(checkInt);

  const commentBytes = TEXT_ENCODER.encode(comment);
  const privInnerUnpadded = concatBytes([
    checkInt,
    checkInt,
    sshString(keyType),
    sshString(pubRaw),
    sshString(priv64),
    sshString(commentBytes),
  ]);

  // OpenSSH v1 pads the private section to 8-byte boundary with 1, 2, 3, ...
  const padLen = (8 - (privInnerUnpadded.length % 8)) % 8;
  const padding = new Uint8Array(padLen);
  for (let i = 0; i < padLen; i++) padding[i] = i + 1;
  const privSection = concatBytes([privInnerUnpadded, padding]);

  const magic = TEXT_ENCODER.encode('openssh-key-v1\0');
  const noneBytes = TEXT_ENCODER.encode('none');
  const emptyBytes = new Uint8Array(0);

  const fullBlob = concatBytes([
    magic,
    sshString(noneBytes), // ciphername
    sshString(noneBytes), // kdfname
    sshString(emptyBytes), // kdfoptions
    u32be(1), // number of keys
    sshString(pubBlob), // public key
    sshString(privSection), // private key section
  ]);

  return [
    '-----BEGIN OPENSSH PRIVATE KEY-----',
    wrapLines(toBase64(fullBlob), 70),
    '-----END OPENSSH PRIVATE KEY-----',
    '',
  ].join('\n');
}

/**
 * Returns cached real PKCS#8 TLS & OpenSSH Ed25519 decoy keypairs for the given window/epoch/path.
 * Returns null if WebCrypto Ed25519/ECDSA is unavailable in the host runtime.
 */
export async function getOrGenerateWindowKeys(
  cacheKey: string,
  comment = 'deploy@internal',
): Promise<CachedWindowKeys | null> {
  const existing = KEY_CACHE.get(cacheKey);
  if (existing) {
    KEY_CACHE.delete(cacheKey);
    KEY_CACHE.set(cacheKey, existing);
    return existing;
  }

  try {
    const [tlsPem, sshPem] = await Promise.all([
      generateRealTlsPem(),
      generateRealOpenSshPem(comment),
    ]);
    const entry: CachedWindowKeys = { tlsPem, sshPem };
    if (KEY_CACHE.size >= MAX_KEY_CACHE) {
      const oldest = KEY_CACHE.keys().next().value;
      if (oldest) KEY_CACHE.delete(oldest);
    }
    KEY_CACHE.set(cacheKey, entry);
    return entry;
  } catch {
    return null;
  }
}

/* ------------------------------------------------------------------------------------------------
 * Seed-derived ES256 signing key for the OIDC lure and admin-portal login tokens.
 *
 * The key is a pure function of (seed, rotation window): every isolate and every restart publishes the
 * same JWKS with no KV, and the post-attack epoch never changes it. It is unrelated to the random
 * `tls-private-key` decoy PEM above, and the private half is never served.
 * ---------------------------------------------------------------------------------------------- */

export interface OidcPublicJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
  kid: string;
  alg: 'ES256';
  use: 'sig';
}

export interface OidcSigningKey {
  kid: string;
  privateKey: CryptoKey;
  /** Public members only. Never contains the private scalar `d`. */
  publicJwk: OidcPublicJwk;
}

/** P-256 group order n (a private scalar must be in 1..n-1). */
const P256_ORDER_HEX = 'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551';
/** Fixed PKCS#8 prefix for a P-256 ECPrivateKey that carries only the 32-byte private scalar. */
const PKCS8_P256_SCALAR_PREFIX = '3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420';

const OIDC_KEY_CACHE = new Map<string, Promise<OidcSigningKey | null>>();
const MAX_OIDC_KEY_CACHE = 8;

/** Key id published in the JWKS and set in login token headers (same look as the other decoy kids). */
export function oidcKid(seed: string, windowId: number): string {
  return `k_${randHex(createRng(`oidc-kid:v1:${seed}:w${windowId}`), 10)}`;
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function deriveOidcKey(seed: string, windowId: number): Promise<OidcSigningKey | null> {
  try {
    for (let ctr = 0; ctr < 4; ctr++) {
      const digest = await crypto.subtle.digest(
        'SHA-256',
        TEXT_ENCODER.encode(`tokenmire:oidc-es256:v1:${seed}:w${windowId}:${ctr}`),
      );
      const dHex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
      // Fixed-width lowercase hex compares like the integers it encodes
      if (/^0+$/.test(dHex) || dHex >= P256_ORDER_HEX) continue;
      const privateKey = await crypto.subtle.importKey(
        'pkcs8',
        hexToBytes(PKCS8_P256_SCALAR_PREFIX + dHex),
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['sign'],
      );
      const jwk = (await crypto.subtle.exportKey('jwk', privateKey)) as { x?: string; y?: string };
      if (!jwk.x || !jwk.y) return null;
      const kid = oidcKid(seed, windowId);
      // Copy the public coordinates only: the exported JWK also carries `d`, `key_ops` and `ext`
      return { kid, privateKey, publicJwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, kid, alg: 'ES256', use: 'sig' } };
    }
  } catch {
    // Runtime cannot import a scalar-only PKCS#8: callers fall back to unsigned decoy tokens and no OIDC lure
  }
  return null;
}

/** Cached deterministic signing key for (seed, window); null when the runtime cannot derive it. */
export function getOidcSigningKey(seed: string, windowId: number): Promise<OidcSigningKey | null> {
  const cacheKey = `${seed}|${windowId}`;
  const cached = OIDC_KEY_CACHE.get(cacheKey);
  if (cached) return cached;
  const pending = deriveOidcKey(seed, windowId).then((key) => {
    if (!key) OIDC_KEY_CACHE.delete(cacheKey);
    return key;
  });
  if (OIDC_KEY_CACHE.size >= MAX_OIDC_KEY_CACHE) {
    const oldest = OIDC_KEY_CACHE.keys().next().value;
    if (oldest !== undefined) OIDC_KEY_CACHE.delete(oldest);
  }
  OIDC_KEY_CACHE.set(cacheKey, pending);
  return pending;
}

function base64UrlToBytes(segment: string): Uint8Array<ArrayBuffer> {
  const b64 = segment.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const OIDC_VERIFY_KEYS = new WeakMap<OidcSigningKey, CryptoKey>();

/**
 * True only when `token` is an ES256 JWT whose `kid` names our signing key for one of `windowIds` and whose
 * signature verifies against that key. Stateless (seed + window only), so any isolate recognises a login
 * token another isolate signed, while alg:none, re-signed or payload-tampered tokens fail as at a real IdP.
 */
export async function verifyOidcJwt(seed: string, windowIds: readonly number[], token: string): Promise<boolean> {
  try {
    const parts = token.split('.');
    if (parts.length !== 3 || token.length > 4096) return false;
    const header = JSON.parse(atob(parts[0]!.replace(/-/g, '+').replace(/_/g, '/'))) as { alg?: unknown; kid?: unknown } | null;
    if (!header || header.alg !== 'ES256' || typeof header.kid !== 'string') return false;
    const windowId = windowIds.find((w) => oidcKid(seed, w) === header.kid);
    if (windowId === undefined) return false;
    const key = await getOidcSigningKey(seed, windowId);
    if (!key) return false;
    const signature = base64UrlToBytes(parts[2]!);
    if (signature.length !== 64) return false;
    let publicKey = OIDC_VERIFY_KEYS.get(key);
    if (!publicKey) {
      const { kty, crv, x, y } = key.publicJwk;
      publicKey = await crypto.subtle.importKey('jwk', { kty, crv, x, y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      OIDC_VERIFY_KEYS.set(key, publicKey);
    }
    return await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      signature,
      TEXT_ENCODER.encode(`${parts[0]}.${parts[1]}`),
    );
  } catch {
    // Malformed base64 / JSON, or a runtime without ECDSA verify: not one of ours
    return false;
  }
}

/** JWS ES256 signature (raw 64-byte r||s, base64url, 86 chars) over `header.payload`; null on failure. */
export async function signEs256(key: OidcSigningKey, signingInput: string): Promise<string | null> {
  try {
    const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key.privateKey, TEXT_ENCODER.encode(signingInput));
    return toBase64(new Uint8Array(sig)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  } catch {
    return null;
  }
}
