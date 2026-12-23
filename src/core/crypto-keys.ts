/**
 * Real WebCrypto keypair generator (ECDSA P-256 PKCS#8 PEM & Ed25519 OpenSSH v1 PEM).
 * Generated once per rotation window/epoch and cached in memory so synthetic keys pass
 * `openssl pkey -check` and `ssh-keygen -y` offline validation while remaining 100% fake/unused.
 * Runs natively in both Node.js >= 22 and Cloudflare Workers with zero dependencies.
 */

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
