import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { GeneratedDecoy, KvNamespaceLike, TarpitConfig } from '../src/core/types.ts';
import {
  clearHmacCachesForTests,
  constantTimeEqual,
  deriveHmacAkiaKeyPair,
  derivePlantedTag,
  getWindowAkiaPool,
  HMAC_AKIA_SLOTS,
  hmacCacheSizesForTests,
  hmacSha256Bytes,
  hmacSha256Hex,
  signTimedToken,
  verifyPlantedTag,
  verifyStatelessAkia,
  verifyTimedToken,
} from '../src/core/hmac-canaries.ts';
import { buildDecoyCatalog, getWindowId } from '../src/core/path-generator.ts';
import { generateDecoyPayload } from '../src/core/decoy-responses.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';

const BASE = 'https://app.example.com';
const T0 = Date.UTC(2026, 11, 23, 12, 0, 0);
const DAY = 86_400_000;
const SEED = 'v1-2-phase1-hmac-seed';
const AKIA_RE = /^AKIA[A-Z2-7]{16}$/;
const AKIA_SCAN = /\bAKIA[A-Z2-7]{16}\b/g;
const SECRET_RE = /^[A-Za-z0-9+/]{40}$/;

function makeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  return {
    ...DEFAULT_CONFIG,
    seed: SEED,
    baseTtfbMs: 0,
    dripDelayMs: 0,
    dripChunks: 1,
    epochRefreshCooldownMin: 0,
    ...overrides,
  };
}

/** KV double that records every call, so tests can assert zero reads and zero writes. */
function countingKv(): KvNamespaceLike & { gets: string[]; puts: string[] } {
  const gets: string[] = [];
  const puts: string[] = [];
  return {
    gets,
    puts,
    async get(key) {
      gets.push(key);
      return null;
    },
    async put(key) {
      puts.push(key);
    },
  };
}

async function fetchText(engine: TarpitEngine, path: string, nowMs = T0, init: RequestInit = {}, ip = '198.51.100.7') {
  const res = await engine.handle(new Request(new URL(path, BASE), init), { nowMs, remoteAddress: ip });
  return { res, text: res.response ? await res.response.text() : '' };
}

/** An env_config decoy whose body advertises an AKIA id, plus that id. */
async function issueEnvAkia(engine: TarpitEngine, config: TarpitConfig, nowMs = T0): Promise<{ path: string; akia: string; text: string }> {
  const catalog = buildDecoyCatalog(config, nowMs, 0);
  for (const decoy of catalog.decoys.filter((d) => d.category === 'env_config')) {
    const { text } = await fetchText(engine, decoy.path, nowMs);
    const akia = text.match(AKIA_SCAN)?.[0];
    if (akia) return { path: decoy.path, akia, text };
  }
  throw new Error('no env_config decoy advertised an AKIA id');
}

describe('v1.2 Phase 1: HMAC primitives', () => {
  it('constantTimeEqual matches only identical strings', () => {
    assert.equal(constantTimeEqual('', ''), true);
    assert.equal(constantTimeEqual('abc', 'abc'), true);
    assert.equal(constantTimeEqual('abc', 'abd'), false);
    assert.equal(constantTimeEqual('abc', 'ab'), false);
    assert.equal(constantTimeEqual('ab', 'abc'), false);
    assert.equal(constantTimeEqual('a\u0000', 'a'), false, 'NUL padding must not equal a shorter string');
  });

  it('hmacSha256 matches the RFC 4231 test case 2 vector', async () => {
    const hex = await hmacSha256Hex('Jefe', 'what do ya want for nothing?');
    assert.equal(hex, '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');
    const bytes = await hmacSha256Bytes('Jefe', 'what do ya want for nothing?');
    assert.equal(bytes.length, 32);
    assert.equal(Buffer.from(bytes).toString('hex'), hex);
  });

  it('hmacSha256Hex truncates and clamps hexLen', async () => {
    const full = await hmacSha256Hex(SEED, 'm');
    assert.match(full, /^[0-9a-f]{64}$/);
    assert.equal(await hmacSha256Hex(SEED, 'm', 16), full.slice(0, 16));
    assert.equal(await hmacSha256Hex(SEED, 'm', 0), full.slice(0, 1));
    assert.equal(await hmacSha256Hex(SEED, 'm', 999), full);
    assert.equal(await hmacSha256Hex(SEED, 'm', Number.NaN), full);
    assert.equal(await hmacSha256Hex(SEED, 'm', 7.9), full.slice(0, 7));
  });

  it('different seeds give different MACs', async () => {
    assert.notEqual(await hmacSha256Hex('seed-a', 'm'), await hmacSha256Hex('seed-b', 'm'));
  });

  it('keeps the CryptoKey and pool caches bounded at 64 entries', async () => {
    clearHmacCachesForTests();
    for (let i = 0; i < 80; i++) await hmacSha256Hex(`lru-seed-${i}`, 'x');
    assert.equal(hmacCacheSizesForTests().keys, 64);
    for (let w = 0; w < 70; w++) await getWindowAkiaPool(SEED, w);
    assert.equal(hmacCacheSizesForTests().pools, 64);
    // A recently used entry survives further inserts (LRU, not FIFO)
    const first = await getWindowAkiaPool(SEED, 69);
    for (let w = 100; w < 160; w++) await getWindowAkiaPool(SEED, w);
    assert.deepEqual(await getWindowAkiaPool(SEED, 69), first);
    clearHmacCachesForTests();
    assert.deepEqual(hmacCacheSizesForTests(), { keys: 0, pools: 0 });
  });
});

describe('v1.2 Phase 1: HMAC AKIA key pairs', () => {
  it('derives exact AWS-shaped pairs, deterministic per (seed, window, slot)', async () => {
    for (const windowId of [0, 1, 20_445, 2 ** 40]) {
      for (const slot of [0, 1, HMAC_AKIA_SLOTS - 1]) {
        const pair = await deriveHmacAkiaKeyPair(SEED, windowId, slot);
        assert.match(pair.accessKeyId, AKIA_RE);
        assert.match(pair.secretAccessKey, SECRET_RE);
        assert.deepEqual(await deriveHmacAkiaKeyPair(SEED, windowId, slot), pair);
      }
    }
    const a = await deriveHmacAkiaKeyPair(SEED, 5, 0);
    assert.notEqual(a.accessKeyId, (await deriveHmacAkiaKeyPair(SEED, 5, 1)).accessKeyId, 'slot changes the id');
    assert.notEqual(a.accessKeyId, (await deriveHmacAkiaKeyPair(SEED, 6, 0)).accessKeyId, 'window changes the id');
    assert.notEqual(a.accessKeyId, (await deriveHmacAkiaKeyPair('other-seed', 5, 0)).accessKeyId, 'seed changes the id');
  });

  it('rejects out-of-range windows and slots', async () => {
    for (const [w, s] of [[-1, 0], [1.5, 0], [Number.NaN, 0], [0, -1], [0, HMAC_AKIA_SLOTS], [0, 0.5]] as const) {
      await assert.rejects(deriveHmacAkiaKeyPair(SEED, w, s), RangeError);
    }
    await assert.rejects(getWindowAkiaPool(SEED, -3), RangeError);
  });

  it('getWindowAkiaPool returns HMAC_AKIA_SLOTS unique pairs and is served from cache', async () => {
    assert.equal(HMAC_AKIA_SLOTS, 32);
    clearHmacCachesForTests();
    const pool = await getWindowAkiaPool(SEED, 42);
    assert.equal(pool.length, HMAC_AKIA_SLOTS);
    assert.deepEqual(pool.map((p) => p.slot), [...Array(HMAC_AKIA_SLOTS).keys()]);
    assert.equal(new Set(pool.map((p) => p.accessKeyId)).size, HMAC_AKIA_SLOTS);
    for (const p of pool) {
      assert.deepEqual({ accessKeyId: p.accessKeyId, secretAccessKey: p.secretAccessKey }, await deriveHmacAkiaKeyPair(SEED, 42, p.slot));
    }

    // Warm path: no WebCrypto call at all
    const subtle = crypto.subtle;
    const origSign = subtle.sign;
    const origImport = subtle.importKey;
    let calls = 0;
    subtle.sign = ((...args: Parameters<SubtleCrypto['sign']>) => {
      calls++;
      return origSign.apply(subtle, args);
    }) as SubtleCrypto['sign'];
    subtle.importKey = ((...args: Parameters<SubtleCrypto['importKey']>) => {
      calls++;
      return (origImport as (...a: unknown[]) => Promise<CryptoKey>).apply(subtle, args);
    }) as SubtleCrypto['importKey'];
    try {
      const again = await getWindowAkiaPool(SEED, 42);
      assert.deepEqual(again, pool);
      assert.ok(await verifyStatelessAkia(SEED, [42], pool[7]!.accessKeyId));
      assert.equal(calls, 0, 'repeated pool access in the same window does zero crypto');
    } finally {
      subtle.sign = origSign;
      subtle.importKey = origImport;
    }

    // Mutating the returned array does not corrupt the cache
    pool.length = 0;
    assert.equal((await getWindowAkiaPool(SEED, 42)).length, HMAC_AKIA_SLOTS);
  });

  it('verifyStatelessAkia finds the window and slot, and rejects forgeries', async () => {
    const pool = await getWindowAkiaPool(SEED, 100);
    const target = pool[13]!;
    assert.deepEqual(await verifyStatelessAkia(SEED, [101, 100], target.accessKeyId), { windowId: 100, ...target });

    // Wrong window set, wrong seed, malformed and look-alike candidates
    assert.equal(await verifyStatelessAkia(SEED, [101, 102], target.accessKeyId), null);
    assert.equal(await verifyStatelessAkia('different-seed', [100], target.accessKeyId), null);
    const lastChar = target.accessKeyId.at(-1)!;
    const flipped = target.accessKeyId.slice(0, -1) + (lastChar === 'A' ? 'B' : 'A');
    for (const bad of [flipped, 'AKIAABCDEFGHIJKLMNOP', target.accessKeyId.toLowerCase(), `${target.accessKeyId}X`, ` ${target.accessKeyId}`, '', 'ASIA' + target.accessKeyId.slice(4)]) {
      assert.equal(await verifyStatelessAkia(SEED, [100], bad), null, `rejects ${bad}`);
    }
    // Invalid window ids are ignored, not thrown
    assert.equal(await verifyStatelessAkia(SEED, [-1, Number.NaN, 1.5], target.accessKeyId), null);
    assert.deepEqual((await verifyStatelessAkia(SEED, [-1, 100], target.accessKeyId))?.slot, 13);
    // Bounded: at most 4 windows are checked
    assert.equal(await verifyStatelessAkia(SEED, [1, 2, 3, 4, 100], target.accessKeyId), null);
    assert.equal((await verifyStatelessAkia(SEED, [1, 1, 1, 1, 100], target.accessKeyId))?.windowId, 100, 'duplicates collapse');
  });
});

describe('v1.2 Phase 1: non-rotating planted namespace', () => {
  it('derives a 16 lowercase hex tag that ignores the rotation window', async () => {
    const tag = await derivePlantedTag(SEED, 'repo-file', 'infra/terraform.tfvars');
    assert.match(tag, /^[0-9a-f]{16}$/);
    assert.equal(await derivePlantedTag(SEED, 'repo-file', 'infra/terraform.tfvars'), tag);
    assert.equal(tag, (await hmacSha256Hex(SEED, 'planted:v1:9:repo-file|22:infra/terraform.tfvars')).slice(0, 16));
    // No window input exists: still the same after any amount of time / window churn
    await getWindowAkiaPool(SEED, getWindowId(makeConfig(), T0 + 400 * DAY));
    assert.equal(await derivePlantedTag(SEED, 'repo-file', 'infra/terraform.tfvars'), tag);
  });

  it('separates kind and label unambiguously', async () => {
    assert.notEqual(await derivePlantedTag(SEED, 'a:b', 'c'), await derivePlantedTag(SEED, 'a', 'b:c'));
    assert.notEqual(await derivePlantedTag(SEED, 'a|1:b', 'c'), await derivePlantedTag(SEED, 'a', 'b|1:c'));
    assert.notEqual(await derivePlantedTag(SEED, 'doc', 'x'), await derivePlantedTag(SEED, 'wiki', 'x'));
    assert.notEqual(await derivePlantedTag(SEED, 'doc', 'x'), await derivePlantedTag('other', 'doc', 'x'));
  });

  it('verifyPlantedTag accepts only the exact tag', async () => {
    const tag = await derivePlantedTag(SEED, 'wiki', 'runbook');
    assert.equal(await verifyPlantedTag(SEED, 'wiki', 'runbook', tag), true);
    assert.equal(await verifyPlantedTag(SEED, 'wiki', 'runbook', tag.toUpperCase()), true, 'hex is case-insensitive');
    const flip = tag.slice(0, -1) + (tag.at(-1) === '0' ? '1' : '0');
    for (const bad of [flip, tag.slice(0, 15), `${tag}0`, '', 'zzzzzzzzzzzzzzzz']) {
      assert.equal(await verifyPlantedTag(SEED, 'wiki', 'runbook', bad), false, `rejects ${bad}`);
    }
    assert.equal(await verifyPlantedTag(SEED, 'wiki', 'other', tag), false);
    assert.equal(await verifyPlantedTag('other-seed', 'wiki', 'runbook', tag), false);
    assert.equal(await verifyPlantedTag(SEED, 'wiki', 'runbook', 42 as unknown as string), false);
  });
});

describe('v1.2 Phase 1: signed timed tokens', () => {
  it('round-trips payload and issue time, including unicode and delimiter characters', async () => {
    for (const payload of ['', 'job-123', 'a.b.c', '{"id":1,"k":"v"}', 'ünïcødé ✓ 🔑', 'x'.repeat(1000)]) {
      const token = await signTimedToken(SEED, 'async-job', payload, 1_766_000_000);
      assert.match(token, /^[A-Za-z0-9_-]*\.1766000000\.[0-9a-f]{32}$/);
      assert.deepEqual(await verifyTimedToken(SEED, 'async-job', token), { payload, issuedAtSec: 1_766_000_000 });
    }
    assert.deepEqual(await verifyTimedToken(SEED, 'p', await signTimedToken(SEED, 'p', 'x', 0)), { payload: 'x', issuedAtSec: 0 });
  });

  it('binds seed and purpose', async () => {
    const token = await signTimedToken(SEED, 'scan-job', 'payload', 1000);
    assert.equal(await verifyTimedToken(SEED, 'report-job', token), null);
    assert.equal(await verifyTimedToken('other-seed', 'scan-job', token), null);
  });

  it('rejects tampered, malformed and non-canonical tokens', async () => {
    const token = await signTimedToken(SEED, 'job', 'hello', 1234);
    const [p, t, mac] = token.split('.') as [string, string, string];
    const other = await signTimedToken(SEED, 'job', 'world', 1234);
    const flipMac = mac.slice(0, -1) + (mac.at(-1) === '0' ? '1' : '0');
    const bad = [
      `${other.split('.')[0]}.${t}.${mac}`, // payload swap
      `${p}.1235.${mac}`, // issue time bumped
      `${p}.${t}.${flipMac}`,
      `${p}.${t}.${mac.toUpperCase()}`,
      `${p}.${t}.${mac.slice(0, 31)}`,
      `${p}.01234.${mac}`, // leading zero
      `${p}.+1234.${mac}`,
      `${p}.-1.${mac}`,
      `${p}.1e3.${mac}`,
      `${p}.99999999999999999.${mac}`, // beyond safe integer
      `${p}.${t}`,
      `${p}.${t}.${mac}.extra`,
      `${p}=.${t}.${mac}`, // padding is not canonical base64url
      `${p}+.${t}.${mac}`,
      `a.${t}.${mac}`, // invalid base64url length
      `_w.${t}.${mac}`, // non-canonical trailing bits
      `${Buffer.from([0xff, 0xfe]).toString('base64url')}.${t}.${mac}`, // invalid UTF-8
      'x'.repeat(5000),
      '',
    ];
    for (const b of bad) assert.equal(await verifyTimedToken(SEED, 'job', b), null, `rejects ${b.slice(0, 60)}`);
    assert.equal(await verifyTimedToken(SEED, 'job', null as unknown as string), null);
  });

  it('refuses to sign an invalid issue time', async () => {
    for (const bad of [-1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 2]) {
      await assert.rejects(signTimedToken(SEED, 'job', 'x', bad), RangeError);
    }
  });
});

describe('v1.2 Phase 1: decoy generation stays pure and backward compatible', () => {
  const config = makeConfig();
  const windowId = getWindowId(config, T0);
  const url = (p: string) => new URL(p, BASE);
  const envDecoy: GeneratedDecoy = { path: '/.env.production', category: 'env_config', template: 'dotenv-env', label: 'env', advertisedInRobots: false };
  const tfDecoy: GeneratedDecoy = { path: '/terraform/prod/billing.tfstate', category: 'crypto_infra', template: 'terraform-state', label: 'tf', advertisedInRobots: false };
  const sshDecoy: GeneratedDecoy = { path: '/.ssh/id_ed25519', category: 'crypto_infra', template: 'ssh-private-key', label: 'ssh', advertisedInRobots: false };

  it('emits a pool pair for env_config and terraform-state, deterministically, and changes nothing else', async () => {
    const pool = await getWindowAkiaPool(SEED, windowId);
    const ids = new Set(pool.map((p) => p.accessKeyId));
    for (const decoy of [envDecoy, tfDecoy]) {
      const opts = { nowMs: T0, windowId, epoch: 0 };
      const plain = generateDecoyPayload(config, decoy, url(decoy.path), 'GET', opts);
      const withPool = generateDecoyPayload(config, decoy, url(decoy.path), 'GET', { ...opts, hmacAkiaPool: pool });
      assert.ok(!(withPool instanceof Promise), 'generateDecoyPayload stays synchronous');
      const plainIds = plain.body.match(AKIA_SCAN) ?? [];
      const poolIds = withPool.body.match(AKIA_SCAN) ?? [];
      assert.ok(plainIds.length > 0 && poolIds.length > 0, `${decoy.template} advertises an AKIA id`);
      assert.ok(poolIds.every((id) => ids.has(id)), `${decoy.template} uses only pool ids`);
      const pair = pool.find((p) => p.accessKeyId === poolIds[0])!;
      assert.ok(withPool.body.includes(pair.secretAccessKey), 'the matching secret is emitted too');
      // Only the key pair differs from the legacy body
      const plainSecret = plain.body.match(/[A-Za-z0-9+/]{40}/g)!.find((s) => !withPool.body.includes(s));
      let normalised = withPool.body.split(pair.accessKeyId).join(plainIds[0]!);
      if (plainSecret) normalised = normalised.split(pair.secretAccessKey).join(plainSecret);
      assert.equal(normalised, plain.body);
      // Deterministic, and HEAD matches GET
      assert.equal(generateDecoyPayload(config, decoy, url(decoy.path), 'GET', { ...opts, hmacAkiaPool: pool }).body, withPool.body);
      assert.equal(generateDecoyPayload(config, decoy, url(decoy.path), 'HEAD', { ...opts, hmacAkiaPool: pool }).body, withPool.body);
    }
  });

  it('ignores the pool for other decoys and when empty', async () => {
    const pool = await getWindowAkiaPool(SEED, windowId);
    const opts = { nowMs: T0, windowId, epoch: 0 };
    assert.equal(
      generateDecoyPayload(config, sshDecoy, url(sshDecoy.path), 'GET', { ...opts, hmacAkiaPool: pool }).body,
      generateDecoyPayload(config, sshDecoy, url(sshDecoy.path), 'GET', opts).body,
    );
    assert.equal(
      generateDecoyPayload(config, envDecoy, url(envDecoy.path), 'GET', { ...opts, hmacAkiaPool: [] }).body,
      generateDecoyPayload(config, envDecoy, url(envDecoy.path), 'GET', opts).body,
    );
  });

  it('spreads different env paths across pool slots', async () => {
    const pool = await getWindowAkiaPool(SEED, windowId);
    const seen = new Set<string>();
    for (let i = 0; i < 24; i++) {
      const decoy = { ...envDecoy, path: `/config/svc${i}.env` };
      const body = generateDecoyPayload(config, decoy, url(decoy.path), 'GET', { nowMs: T0, windowId, epoch: 0, hmacAkiaPool: pool }).body;
      seen.add(body.match(AKIA_SCAN)![0]);
    }
    assert.ok(seen.size >= 8, `expected spread over slots, got ${seen.size}`);
  });
});

describe('v1.2 Phase 1: engine cross-isolate zero-KV AKIA detection', () => {
  it('a brand-new engine recognises an env_config AKIA with zero KV reads and writes', async () => {
    const config = makeConfig();
    const issuer = new TarpitEngine(config);
    const { akia, path } = await issueEnvAkia(issuer, config);
    const match = await verifyStatelessAkia(SEED, [getWindowId(config, T0)], akia);
    assert.ok(match, 'the advertised id comes from the HMAC pool');

    const kv = countingKv();
    const events: Array<{ canaryReplays: Array<{ type: string; value: string; originallyIssuedToIp: string }> }> = [];
    const fresh = new TarpitEngine(config, { canaryStore: kv, onEvent: (e) => events.push(e) });
    const replayed = await fresh.inspectRealRouteReplay(
      new Request(`${BASE}/api/v1/account`, { headers: { 'x-api-key': akia } }),
      new URL(`${BASE}/api/v1/account`),
      'GET',
      { nowMs: T0 + 60_000, remoteAddress: '203.0.113.99' },
    );
    assert.equal(replayed, true);
    assert.equal(kv.gets.length, 0, 'zero KV reads');
    assert.equal(kv.puts.length, 0, 'zero KV writes');
    assert.equal(events.length, 1);
    assert.deepEqual(events[0]!.canaryReplays, [{ type: 'aws_access_key', value: akia, originallyIssuedToIp: 'unknown' }]);
    assert.ok(path);
  });

  it('detects the replay in body and query on a decoy hit and escalates to critical', async () => {
    const config = makeConfig();
    const { akia } = await issueEnvAkia(new TarpitEngine(config), config);
    const kv = countingKv();
    const fresh = new TarpitEngine(config, { canaryStore: kv });
    const catalog = buildDecoyCatalog(config, T0, 0);
    const admin = catalog.decoys.find((d) => d.category === 'admin_portal')!;
    const { res } = await fetchText(fresh, `${admin.path}?aws_key=${akia}`, T0 + 1000, {}, '203.0.113.5');
    assert.ok(res.event!.artexIndicators.includes('canary:replayed:aws_access_key'));
    assert.equal(res.event!.severity, 'critical');
    assert.equal(kv.gets.length, 0);
  });

  it('follows the window rollover: two windows back still detected, three windows back is not', async () => {
    const config = makeConfig({ rotationWindowHours: 24 });
    const { akia } = await issueEnvAkia(new TarpitEngine(config), config, T0);
    const probe = async (nowMs: number) =>
      new TarpitEngine(config).inspectRealRouteReplay(
        new Request(`${BASE}/x`, { headers: { authorization: `Bearer ${akia}` } }),
        new URL(`${BASE}/x`),
        'GET',
        { nowMs, remoteAddress: '203.0.113.1' },
      );
    assert.equal(await probe(T0), true, 'same window');
    assert.equal(await probe(T0 + DAY), true, 'next window: previous window still honoured');
    assert.equal(await probe(T0 + 2 * DAY), true, 'two windows later: W-2 still honoured (overlap-issued ids)');
    assert.equal(await probe(T0 + 3 * DAY), false, 'three windows later the id has rotated out');
    assert.equal(await probe(T0 - DAY), false, 'a future window id is never honoured');
  });

  it('works with rotation disabled (window 0 forever)', async () => {
    const config = makeConfig({ rotationWindowHours: 0 });
    const { akia } = await issueEnvAkia(new TarpitEngine(config), config, T0);
    assert.ok(await verifyStatelessAkia(SEED, [0], akia));
    const replayed = await new TarpitEngine(config).inspectRealRouteReplay(
      new Request(`${BASE}/x?key=${akia}`),
      new URL(`${BASE}/x?key=${akia}`),
      'GET',
      { nowMs: T0 + 900 * DAY },
    );
    assert.equal(replayed, true);
  });

  it('rejects forged and foreign AKIA ids without touching KV', async () => {
    const config = makeConfig();
    const kv = countingKv();
    const engine = new TarpitEngine(config, { canaryStore: kv });
    const otherSeedPool = await getWindowAkiaPool('some-other-deployment', getWindowId(config, T0));
    const forged = ['AKIAABCDEFGHIJKLMNOP', 'AKIA2222222222222222', otherSeedPool[0]!.accessKeyId];
    for (const id of forged) {
      const replayed = await engine.inspectRealRouteReplay(
        new Request(`${BASE}/x`, { headers: { 'x-api-key': id } }),
        new URL(`${BASE}/x`),
        'GET',
        { nowMs: T0 },
      );
      assert.equal(replayed, false, `forged ${id} is not a replay`);
    }
    assert.equal(kv.gets.length, 0, 'AKIA-shaped values never cost a KV read');
    assert.equal(kv.puts.length, 0);
  });

  it('does not double-report an AKIA the issuing isolate already registered', async () => {
    const config = makeConfig();
    const engine = new TarpitEngine(config);
    const { akia } = await issueEnvAkia(engine, config);
    const events: Array<{ canaryReplays: Array<{ value: string; originallyIssuedToIp: string }> }> = [];
    const watched = new TarpitEngine(config, { onEvent: (e) => events.push(e) });
    // Same engine: the local registry already knows it (issuer IP preserved)
    const res = await engine.handle(new Request(`${BASE}/nope`, { headers: { 'x-api-key': akia } }), { nowMs: T0, remoteAddress: '203.0.113.2' });
    assert.equal(res.matched, false);
    const list = (engine as unknown as { canaryRegistry: { list(): Array<{ value: string; issuedToIp: string }> } }).canaryRegistry.list();
    assert.equal(list.filter((c) => c.value === akia).length, 1);
    assert.equal(list.find((c) => c.value === akia)!.issuedToIp, '198.51.100.7');
    // Several copies of the same id in one request yield one replay
    await watched.inspectRealRouteReplay(
      new Request(`${BASE}/x?key=${akia}`, { headers: { 'x-api-key': akia, authorization: `Bearer ${akia}` } }),
      new URL(`${BASE}/x?key=${akia}`),
      'GET',
      { nowMs: T0 },
    );
    assert.equal(events[0]!.canaryReplays.length, 1);
  });

  it('a terraform-state decoy advertises an HMAC pool id that another isolate detects', async () => {
    let found: { config: TarpitConfig; path: string } | null = null;
    for (let i = 0; i < 200 && !found; i++) {
      const config = makeConfig({ seed: `${SEED}-tf-${i}` });
      const tf = buildDecoyCatalog(config, T0, 0).decoys.find((d) => d.template === 'terraform-state');
      if (tf) found = { config, path: tf.path };
    }
    assert.ok(found, 'some seed yields a terraform-state decoy');
    const { text } = await fetchText(new TarpitEngine(found.config), found.path);
    const akia = text.match(AKIA_SCAN)?.[0];
    assert.ok(akia, 'terraform state carries an AKIA id');
    const match = await verifyStatelessAkia(found.config.seed, [getWindowId(found.config, T0)], akia);
    assert.ok(match, 'and it is an HMAC pool id');
    assert.ok(text.includes(match.secretAccessKey));
    const kv = countingKv();
    assert.equal(
      await new TarpitEngine(found.config, { canaryStore: kv }).inspectRealRouteReplay(
        new Request(`${BASE}/x`, { headers: { 'x-api-key': akia } }),
        new URL(`${BASE}/x`),
        'GET',
        { nowMs: T0 },
      ),
      true,
    );
    assert.equal(kv.gets.length + kv.puts.length, 0);
  });

  it('serves identical env bytes on repeat fetches and across isolates', async () => {
    const config = makeConfig();
    const a = await issueEnvAkia(new TarpitEngine(config), config);
    const b = await issueEnvAkia(new TarpitEngine(config), config);
    assert.equal(a.path, b.path);
    assert.equal(a.text, b.text);
  });

  it('falls back to registry-only detection when WebCrypto HMAC fails', async () => {
    const config = makeConfig({ seed: `${SEED}-crypto-down` });
    clearHmacCachesForTests();
    const subtle = crypto.subtle;
    const origImport = subtle.importKey;
    subtle.importKey = (() => Promise.reject(new Error('no hmac'))) as unknown as SubtleCrypto['importKey'];
    try {
      const engine = new TarpitEngine(config);
      // Decoy still served (PRNG key) and the issuing isolate still detects its own replay
      const { akia } = await issueEnvAkia(engine, config);
      assert.match(akia, AKIA_RE);
      const res = await engine.inspectRealRouteReplay(
        new Request(`${BASE}/x`, { headers: { 'x-api-key': akia } }),
        new URL(`${BASE}/x`),
        'GET',
        { nowMs: T0 },
      );
      assert.equal(res, true);
      // A fresh isolate cannot verify statelessly while crypto is down, and does not throw
      const fresh = await new TarpitEngine(config).inspectRealRouteReplay(
        new Request(`${BASE}/x`, { headers: { 'x-api-key': akia } }),
        new URL(`${BASE}/x`),
        'GET',
        { nowMs: T0 },
      );
      assert.equal(fresh, false);
      assert.equal(hmacCacheSizesForTests().keys, 0, 'failed imports are not cached');
    } finally {
      subtle.importKey = origImport;
      clearHmacCachesForTests();
    }
  });
});

// ---------------------------------------------------------------------------------------------------------
// Regression tests for the Phase 1 adversarial review (P1.1, P1.2, P2.3, P2.6-P2.10)
// ---------------------------------------------------------------------------------------------------------

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** KV double pre-seeded with canary records (keyed exactly as the engine keys them), counting every call. */
async function seededKv(records: Array<{ type: string; value: string; issuedToIp: string; issuedPath: string }>) {
  const store = new Map<string, string>();
  for (const r of records) {
    store.set(`canary:sha256:${await sha256Hex(r.value)}`, JSON.stringify({ ...r, issuedAt: new Date(T0 - 60_000).toISOString() }));
  }
  const gets: string[] = [];
  const puts: string[] = [];
  const kv: KvNamespaceLike & { gets: string[]; puts: string[] } = {
    gets,
    puts,
    async get(key) {
      gets.push(key);
      return store.get(key) ?? null;
    },
    async put(key) {
      puts.push(key);
    },
  };
  return kv;
}

/** Deterministic junk AKIA ids (fixed, non-HMAC pattern); callers filter out any accidental pool member. */
function junkAkia(n: number): string[] {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  return Array.from({ length: n }, (_, i) => {
    let tail = '';
    for (let k = 0; k < 16; k++) tail += alphabet[((i + 1) * 7 + k * 13 + ((i * k) % 5)) % 32];
    return `AKIA${tail}`;
  });
}

type ReplayEvent = { canaryReplays: Array<{ type: string; value: string; originallyIssuedToIp: string }> };

describe('v1.2 Phase 1 review P1.1: no candidate cap', () => {
  it('more than 8 junk AKIA ids in Cookie cannot hide a real one in x-api-key on a fresh isolate', async () => {
    const config = makeConfig();
    const { akia } = await issueEnvAkia(new TarpitEngine(config), config);
    const pool = new Set((await getWindowAkiaPool(SEED, getWindowId(config, T0))).map((p) => p.accessKeyId));
    for (const padCount of [8, 9, 50, 150]) {
      const junk = [...new Set(junkAkia(padCount))].filter((j) => !pool.has(j));
      assert.ok(junk.length >= Math.min(padCount, 9) - 1, `enough distinct junk ids (${junk.length})`);
      const cookie = junk.map((j, i) => `k${i}=${j}`).join('; ');
      const kv = countingKv();
      const events: ReplayEvent[] = [];
      const fresh = new TarpitEngine(config, { canaryStore: kv, onEvent: (e) => events.push(e) });
      const replayed = await fresh.inspectRealRouteReplay(
        new Request(`${BASE}/api/v1/account`, { headers: { cookie, 'x-api-key': akia } }),
        new URL(`${BASE}/api/v1/account`),
        'GET',
        { nowMs: T0 + 1000, remoteAddress: '203.0.113.40' },
      );
      assert.equal(replayed, true, `${padCount} junk ids must not hide the real AKIA`);
      assert.deepEqual(events[0]!.canaryReplays.map((c) => c.value), [akia], 'only the real id is reported');
      assert.equal(kv.gets.length, 0, 'AKIA-only requests still cost zero KV reads');
    }
  });

  it('also finds the real id when it is the last of many in a request body on a decoy hit', async () => {
    const config = makeConfig();
    const { akia } = await issueEnvAkia(new TarpitEngine(config), config);
    const admin = buildDecoyCatalog(config, T0, 0).decoys.find((d) => d.category === 'admin_portal')!;
    const body = JSON.stringify({ keys: [...junkAkia(40), akia] });
    const { res } = await fetchText(
      new TarpitEngine(config),
      admin.path,
      T0 + 1000,
      { method: 'POST', body, headers: { 'content-type': 'application/json' } },
      '203.0.113.41',
    );
    assert.ok(res.event!.artexIndicators.includes('canary:replayed:aws_access_key'));
  });
});

describe('v1.2 Phase 1 review P1.2: AKIA hits do not short-circuit KV', () => {
  const SK = ['sk_live_', '51HkvOnlyCanaryValue0123456789'].join('');
  const skRecord = { type: 'api_secret', value: SK, issuedToIp: '198.51.100.50', issuedPath: '/.env.production' };

  it('a KV-only sk_live_ bearer is still looked up and merged when a pool AKIA rides along', async () => {
    const config = makeConfig();
    const { akia } = await issueEnvAkia(new TarpitEngine(config), config);
    const kv = await seededKv([skRecord]);
    const events: ReplayEvent[] = [];
    const fresh = new TarpitEngine(config, { canaryStore: kv, onEvent: (e) => events.push(e) });
    const replayed = await fresh.inspectRealRouteReplay(
      new Request(`${BASE}/api/v1/charges`, { headers: { authorization: `Bearer ${SK}`, 'x-api-key': akia } }),
      new URL(`${BASE}/api/v1/charges`),
      'GET',
      { nowMs: T0 + 5000, remoteAddress: '203.0.113.50' },
    );
    assert.equal(replayed, true);
    assert.equal(kv.gets.length, 1, 'exactly one KV read: the sk_live_ candidate (AKIA never costs a read)');
    assert.equal(kv.puts.length, 0);
    const byType = new Map(events[0]!.canaryReplays.map((c) => [c.type, c]));
    assert.equal(byType.get('aws_access_key')?.value, akia);
    assert.equal(byType.get('api_secret')?.value, SK, 'the high-value canary keeps its type');
    assert.equal(byType.get('api_secret')?.originallyIssuedToIp, '198.51.100.50', 'and its issuer IP');
    assert.equal(events[0]!.canaryReplays.length, 2, 'merged without duplicates');
  });

  it('reports the same KV canary with or without the AKIA alongside', async () => {
    const config = makeConfig();
    const kv = await seededKv([skRecord]);
    const events: ReplayEvent[] = [];
    await new TarpitEngine(config, { canaryStore: kv, onEvent: (e) => events.push(e) }).inspectRealRouteReplay(
      new Request(`${BASE}/x`, { headers: { authorization: `Bearer ${SK}` } }),
      new URL(`${BASE}/x`),
      'GET',
      { nowMs: T0 },
    );
    assert.deepEqual(events[0]!.canaryReplays, [{ type: 'api_secret', value: SK, originallyIssuedToIp: '198.51.100.50' }]);
  });

  it('on a decoy hit both canaries are reported and the session escalates to critical', async () => {
    const config = makeConfig();
    const { akia } = await issueEnvAkia(new TarpitEngine(config), config);
    const kv = await seededKv([skRecord]);
    const admin = buildDecoyCatalog(config, T0, 0).decoys.find((d) => d.category === 'admin_portal')!;
    const { res } = await fetchText(
      new TarpitEngine(config, { canaryStore: kv }),
      `${admin.path}?aws_key=${akia}`,
      T0 + 1000,
      { headers: { authorization: `Bearer ${SK}` } },
      '203.0.113.51',
    );
    const ind = res.event!.artexIndicators;
    assert.ok(ind.includes('canary:replayed:aws_access_key'));
    assert.ok(ind.includes('canary:replayed:api_secret'), 'the KV canary is not lost behind the AKIA hit');
    assert.equal(res.event!.severity, 'critical');
  });

  it('a stateless AI canary hit does not suppress the KV lookup either', async () => {
    const config = makeConfig();
    const { statelessLlmCanaries } = await import('../src/core/ai-canaries.ts');
    const aiKey = [...statelessLlmCanaries(SEED, getWindowId(config, T0)).keys()][0]!;
    const kv = await seededKv([{ ...skRecord, issuedToIp: '198.51.100.51' }]);
    const events: ReplayEvent[] = [];
    await new TarpitEngine(config, { canaryStore: kv, onEvent: (e) => events.push(e) }).inspectRealRouteReplay(
      new Request(`${BASE}/x`, { headers: { authorization: `Bearer ${SK}`, 'x-api-key': aiKey } }),
      new URL(`${BASE}/x`),
      'GET',
      { nowMs: T0 },
    );
    const values = events[0]!.canaryReplays.map((c) => c.value);
    assert.ok(values.includes(aiKey) && values.includes(SK), 'stateless + KV results merged');
    assert.equal(kv.gets.length, 1, 'the stateless-shaped key itself is never looked up');
  });

  it('a registered high-value hit with full attribution still settles locally (no extra KV read)', async () => {
    const config = makeConfig();
    const kv = await seededKv([skRecord]);
    const engine = new TarpitEngine(config, { canaryStore: kv });
    const req = () => new Request(`${BASE}/x`, { headers: { authorization: `Bearer ${SK}` } });
    await engine.inspectRealRouteReplay(req(), new URL(`${BASE}/x`), 'GET', { nowMs: T0 });
    assert.equal(kv.gets.length, 1);
    await engine.inspectRealRouteReplay(req(), new URL(`${BASE}/x`), 'GET', { nowMs: T0 + 1 });
    assert.equal(kv.gets.length, 1, 'second replay is answered from the registry');
  });
});

describe('v1.2 Phase 1 review P2.3: overlap-catalog ids survive rollover', () => {
  it('an id issued from the previous-window catalog 1 s before rollover is detected 2 s later by a fresh isolate', async () => {
    const config = makeConfig({ rotationWindowHours: 24 });
    const W = getWindowId(config, T0);
    const rollover = (W + 1) * DAY;
    const tIssue = rollover - 1000; // still window W
    const current = buildDecoyCatalog(config, tIssue, 0);
    const previous = buildDecoyCatalog(config, tIssue - DAY, 0);
    let issued: { akia: string; path: string } | null = null;
    for (const decoy of previous.decoys.filter((d) => d.category === 'env_config' && !current.byPath.has(d.path))) {
      const { res, text } = await fetchText(new TarpitEngine(config), decoy.path, tIssue);
      const akia = text.match(AKIA_SCAN)?.[0];
      if (res.matched && akia) {
        issued = { akia, path: decoy.path };
        break;
      }
    }
    assert.ok(issued, 'a previous-window env decoy is served through the overlap');
    assert.equal((await verifyStatelessAkia(SEED, [W - 1], issued.akia))?.windowId, W - 1, 'issued from pool W-1');

    const akia = issued.akia;
    const probe = (nowMs: number) =>
      new TarpitEngine(config).inspectRealRouteReplay(
        new Request(`${BASE}/x`, { headers: { 'x-api-key': akia } }),
        new URL(`${BASE}/x`),
        'GET',
        { nowMs, remoteAddress: '203.0.113.60' },
      );
    assert.equal(await probe(rollover + 1000), true, 'detected 2 s after issue, right after rollover (W+1 checks W-1)');
    assert.equal(await probe(rollover + DAY - 1000), true, 'and for the whole of window W+1');
    assert.equal(await probe(rollover + DAY + 1000), false, 'gone once W-1 is three windows back');
  });

  it('windows 0, 1 and 2 never ask for negative windows and still honour window 0', async () => {
    const config = makeConfig({ rotationWindowHours: 24 });
    const pool0 = await getWindowAkiaPool(SEED, 0);
    for (const nowMs of [1000, DAY + 1000, 2 * DAY + 1000]) {
      const ok = await new TarpitEngine(config).inspectRealRouteReplay(
        new Request(`${BASE}/x`, { headers: { 'x-api-key': pool0[3]!.accessKeyId } }),
        new URL(`${BASE}/x`),
        'GET',
        { nowMs },
      );
      assert.equal(ok, true, `window ${getWindowId(config, nowMs)} still honours window 0`);
    }
  });
});

describe('v1.2 Phase 1 review P2.10: one candidate scan per request', () => {
  it('detectReplays runs the candidate regexes once even when every detector and KV are involved', async () => {
    const config = makeConfig();
    const { akia } = await issueEnvAkia(new TarpitEngine(config), config);
    const { statelessLlmCanaries } = await import('../src/core/ai-canaries.ts');
    const aiKey = [...statelessLlmCanaries(SEED, getWindowId(config, T0)).keys()][0]!;
    const kv = await seededKv([]);
    const engine = new TarpitEngine(config, { canaryStore: kv });
    // Non-empty registry so the registry detector runs too
    await issueEnvAkia(engine, config);
    const req = new Request(`${BASE}/x?token=deadbeefdeadbeefdeadbeef`, {
      headers: { authorization: `Bearer ${['sk_live_', '51HscanCountCheck0123456'].join('')}`, 'x-api-key': akia, 'x-goog-api-key': aiKey },
    });
    const akiaSource = /\bAKIA[A-Z2-7]{16}\b/g.source;
    const orig = String.prototype.matchAll;
    let scans = 0;
    String.prototype.matchAll = function (this: string, re: RegExp) {
      if (re instanceof RegExp && re.source === akiaSource) scans++;
      return orig.call(this, re);
    } as typeof String.prototype.matchAll;
    try {
      assert.equal(await engine.inspectRealRouteReplay(req, new URL(req.url), 'GET', { nowMs: T0 }), true);
    } finally {
      String.prototype.matchAll = orig;
    }
    assert.equal(scans, 1, 'extractReplayCandidates ran exactly once');
    assert.ok(kv.gets.length >= 1, 'and KV was still consulted for the structured candidates');
  });
});

describe('v1.2 Phase 1 review P2.6-P2.9: hmac-canaries hardening', () => {
  it('RFC 4231 test case 6 (key longer than the 64-byte block): long keys are hashed first', async () => {
    const { createHmac } = await import('node:crypto');
    const msg = 'Test Using Larger Than Block-Size Key - Hash Key First';
    // The RFC key (0xaa x 131) is not valid UTF-8 text, so pin the node:crypto oracle to the RFC vector...
    assert.equal(
      createHmac('sha256', Buffer.alloc(131, 0xaa)).update(msg).digest('hex'),
      '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54',
    );
    // ...then prove our UTF-8 seed path agrees with it for keys above, at and below the 64-byte block
    for (const len of [131, 200, 65, 64, 63]) {
      const key = 'k'.repeat(len - 1) + 'Z';
      const oracle = createHmac('sha256', Buffer.from(key, 'utf8')).update(msg).digest('hex');
      assert.equal(await hmacSha256Hex(key, msg), oracle, `key length ${len}`);
    }
    // Multi-byte key: 80 UTF-8 bytes (> block) but only 40 UTF-16 units
    const mb = 'é'.repeat(40);
    assert.equal(await hmacSha256Hex(mb, msg), createHmac('sha256', Buffer.from(mb, 'utf8')).update(msg).digest('hex'));
  });

  it('rejects lone surrogates instead of collapsing them to U+FFFD', async () => {
    // Before the fix 'a\uD800' / 'a\uD801' gave the same tag and 's\uD800' / 's\uDBFF' the same key
    await assert.rejects(derivePlantedTag(SEED, 'doc', 'a\uD800'), TypeError);
    await assert.rejects(derivePlantedTag(SEED, 'doc', 'a\uD801'), TypeError);
    await assert.rejects(derivePlantedTag(SEED, '\uDC00kind', 'x'), TypeError);
    await assert.rejects(derivePlantedTag('s\uD800', 'doc', 'x'), TypeError);
    await assert.rejects(hmacSha256Hex('s\uDBFF', 'm'), TypeError);
    await assert.rejects(hmacSha256Bytes(SEED, 'm\uDFFF'), TypeError);
    await assert.rejects(signTimedToken(SEED, 'job', 'pay\uD800load', 1), TypeError);
    await assert.rejects(signTimedToken(SEED, 'j\uD800', 'payload', 1), TypeError);
    await assert.rejects(signTimedToken('s\uD800', 'job', 'payload', 1), TypeError);
    // Verifiers fail closed without throwing
    const tag = await derivePlantedTag(SEED, 'doc', 'a�');
    assert.equal(await verifyPlantedTag(SEED, 'doc', 'a\uD800', tag), false, 'no longer collides with U+FFFD');
    assert.equal(await verifyPlantedTag('s\uD800', 'doc', 'a', tag), false);
    const token = await signTimedToken(SEED, 'job', 'x', 1);
    assert.equal(await verifyTimedToken(SEED, 'job\uD800', token), null);
    assert.equal(await verifyTimedToken('s\uDBFF', 'job', token), null);
    // Well-formed astral characters (valid surrogate pairs) still work
    assert.notEqual(await derivePlantedTag(SEED, 'doc', 'a🔑'), tag);
    const astral = await signTimedToken(SEED, 'job', '🔑', 5);
    assert.deepEqual(await verifyTimedToken(SEED, 'job', astral), { payload: '🔑', issuedAtSec: 5 });
  });

  it('round-trips payloads that start with (or are only) U+FEFF', async () => {
    for (const payload of ['﻿', '﻿hello', '﻿﻿double', 'mid﻿dle']) {
      const token = await signTimedToken(SEED, 'bom', payload, 42);
      assert.deepEqual(await verifyTimedToken(SEED, 'bom', token), { payload, issuedAtSec: 42 }, JSON.stringify(payload));
    }
  });

  it('signTimedToken refuses tokens that verifyTimedToken could never accept', async () => {
    // 4000 chars of payload used to sign into a 5370-char token that always failed verification
    await assert.rejects(signTimedToken(SEED, 'job', 'x'.repeat(4000), 1_766_000_000), RangeError);
    await assert.rejects(signTimedToken(SEED, 'job', '\u{1F511}'.repeat(800), 1), RangeError);
    // The largest payload that fits the 4096 limit signs and verifies
    const fixed = '.1766000000.'.length + 32;
    const maxB64 = Math.floor((4096 - fixed) / 4) * 4;
    const payload = 'y'.repeat((maxB64 / 4) * 3);
    const token = await signTimedToken(SEED, 'job', payload, 1_766_000_000);
    assert.ok(token.length <= 4096);
    assert.deepEqual(await verifyTimedToken(SEED, 'job', token), { payload, issuedAtSec: 1_766_000_000 });
    await assert.rejects(signTimedToken(SEED, 'job', `${payload}yyyy`, 1_766_000_000), RangeError, 'one block more is rejected');
  });

  it('verifyTimedToken enforces maxAgeSec and rejects future-dated tokens when given a clock', async () => {
    const issued = 1_766_000_000;
    const token = await signTimedToken(SEED, 'job', 'p', issued);
    const ok = { payload: 'p', issuedAtSec: issued };
    assert.deepEqual(await verifyTimedToken(SEED, 'job', token), ok, 'no options: MAC only (backward compatible)');
    assert.deepEqual(await verifyTimedToken(SEED, 'job', token, { maxAgeSec: 300, nowSec: issued + 300 }), ok, 'exactly at max age');
    assert.equal(await verifyTimedToken(SEED, 'job', token, { maxAgeSec: 300, nowSec: issued + 301 }), null, 'expired');
    assert.deepEqual(await verifyTimedToken(SEED, 'job', token, { nowSec: issued - 60 }), ok, '60 s of skew tolerated');
    assert.equal(await verifyTimedToken(SEED, 'job', token, { nowSec: issued - 61 }), null, 'future-dated beyond skew');
    assert.equal(await verifyTimedToken(SEED, 'job', token, { maxAgeSec: 10 }), null, 'nowSec defaults to the real clock');
    const fresh = await signTimedToken(SEED, 'job', 'p', Math.floor(Date.now() / 1000));
    assert.ok(await verifyTimedToken(SEED, 'job', fresh, { maxAgeSec: 60 }));
    await assert.rejects(verifyTimedToken(SEED, 'job', token, { maxAgeSec: -1 }), RangeError);
    await assert.rejects(verifyTimedToken(SEED, 'job', token, { maxAgeSec: Number.NaN }), RangeError);
    await assert.rejects(verifyTimedToken(SEED, 'job', token, { nowSec: Number.POSITIVE_INFINITY }), RangeError);
  });

  it('verifyStatelessAkia docs no longer claim a constant-time compare', async () => {
    const { readFile } = await import('node:fs/promises');
    const src = await readFile(new URL('../src/core/hmac-canaries.ts', import.meta.url), 'utf8');
    const fnAt = src.indexOf('export async function verifyStatelessAkia');
    const doc = src.slice(src.lastIndexOf('/**', fnAt), fnAt);
    assert.match(doc, /NOT a constant-time comparison/);
    assert.doesNotMatch(doc, /then a constant-time confirm/);
  });
});

describe('v1.2 Phase 1 review: engine.handle HEAD parity for HMAC-keyed decoys', () => {
  it('HEAD on env_config matches GET status, headers and Content-Length, with zero body bytes', async () => {
    const config = makeConfig();
    const envs = buildDecoyCatalog(config, T0, 0).decoys.filter((d) => d.category === 'env_config');
    assert.ok(envs.length > 0);
    let sawAkia = false;
    for (const decoy of envs) {
      const opts = { nowMs: T0, remoteAddress: '198.51.100.9' };
      const getRes = await new TarpitEngine(config).handle(new Request(new URL(decoy.path, BASE)), opts);
      const headRes = await new TarpitEngine(config).handle(new Request(new URL(decoy.path, BASE), { method: 'HEAD' }), opts);
      assert.equal(headRes.matched, true);
      assert.equal(headRes.response!.status, getRes.response!.status);
      const getBytes = new Uint8Array(await getRes.response!.arrayBuffer());
      const headBytes = new Uint8Array(await headRes.response!.arrayBuffer());
      assert.equal(headBytes.length, 0, 'HEAD carries no body');
      const strip = (h: Headers) => [...h].filter(([k]) => k !== 'content-length');
      assert.deepEqual(strip(headRes.response!.headers), strip(getRes.response!.headers), `${decoy.path}: identical headers`);
      assert.equal(Number(headRes.response!.headers.get('content-length')), getBytes.length, 'HEAD Content-Length equals GET body bytes');
      const akia = new TextDecoder().decode(getBytes).match(AKIA_SCAN)?.[0];
      if (akia) {
        sawAkia = true;
        assert.ok(await verifyStatelessAkia(SEED, [getWindowId(config, T0)], akia), 'GET advertises a pool id');
      }
    }
    assert.ok(sawAkia);
  });
});
