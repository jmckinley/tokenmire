import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { KvNamespaceLike, TarpitConfig, TarpitEvent } from '../src/core/types.ts';
import { clampKvWriteBudget, configFromEnv, mergeConfig, parseTarpitMode } from '../src/core/config.ts';
import { parseEnvFile, runConfigDoctor } from '../src/core/doctor.ts';
import { buildDecoyCatalog, getWindowId, makeLabyrinthHopUrl } from '../src/core/path-generator.ts';
import {
  MAX_LABYRINTH_DEPTH,
  deploymentApiVersion,
  labyrinthTotalCount,
  mintCsrfToken,
  parsePageDepth,
  randomSessionId,
  verifyCsrfToken,
} from '../src/core/decoy-responses.ts';
import { extractReplayCandidates } from '../src/core/signals.ts';
import { TarpitEngine, getRateLimitKey, hasAuthCredentials, isAuthGatedHop } from '../src/core/tarpit-engine.ts';
import { createTarpitServer } from '../src/adapters/node.ts';
import cloudflareWorker from '../src/adapters/cloudflare.ts';

const BASE = 'https://enh.example.test';
const T0 = Date.UTC(2026, 11, 22, 12, 0, 0);

function makeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  return {
    ...DEFAULT_CONFIG,
    seed: 'enhancements-seed-2026',
    baseTtfbMs: 0,
    dripDelayMs: 0,
    ...overrides,
  };
}

function findHop(cfg: TarpitConfig, predicate: (pathname: string) => boolean): string {
  for (let i = 0; i < 5000; i++) {
    const hop = makeLabyrinthHopUrl(cfg, `probe:${i}`, 2);
    if (predicate(new URL(hop, BASE).pathname.toLowerCase())) return hop;
  }
  throw new Error('no matching hop found');
}

const isSensitive = (p: string) => `${p}/`.includes('/secrets/') || `${p}/`.includes('/credentials/');

function withQuery(hop: string, key: string, value: string): string {
  const u = new URL(hop, BASE);
  u.searchParams.set(key, value);
  return u.toString();
}

function jtiOf(jwt: string): string {
  const seg = jwt.split('.')[1]!.replace(/-/g, '+').replace(/_/g, '/');
  return (JSON.parse(atob(seg + '='.repeat((4 - (seg.length % 4)) % 4))) as { jti: string }).jti;
}

class FakeKv implements KvNamespaceLike {
  readonly store = new Map<string, string>();
  readonly puts: Array<{ key: string; value: string; ttl?: number }> = [];
  readonly gets: string[] = [];
  async get(key: string): Promise<string | null> {
    this.gets.push(key);
    return this.store.get(key) ?? null;
  }
  async put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void> {
    this.puts.push({ key, value, ttl: options?.expirationTtl });
    this.store.set(key, value);
  }
}

describe('Enhancement 1: Auth-gated labyrinth endpoints', () => {
  const cfg = makeConfig();
  const gatedHop = findHop(cfg, isSensitive);
  const openHop = findHop(cfg, (p) => !isSensitive(p));

  it('returns a realistic 401 with WWW-Authenticate for unauthenticated /secrets/ or /credentials/ hops', async () => {
    const engine = new TarpitEngine(cfg);
    const result = await engine.handle(new Request(new URL(gatedHop, BASE)), { nowMs: T0 });
    assert.equal(result.matched, true);
    assert.equal(result.response!.status, 401);
    assert.equal(result.response!.headers.get('www-authenticate'), 'Bearer realm="api"');
    assert.match(result.response!.headers.get('content-type') ?? '', /application\/json/);
    assert.deepEqual(await result.response!.json(), {
      error: 'unauthorized',
      message: 'Valid bearer token or API key required.',
    });
    assert.equal(result.event!.statusCode, 401);
    assert.equal(result.event!.category, 'labyrinth_hop');
  });

  it('HEAD on a gated hop returns 401 with Content-Length matching the GET body', async () => {
    const engine = new TarpitEngine(cfg);
    const getRes = await engine.handle(new Request(new URL(gatedHop, BASE)), { nowMs: T0 });
    const getBytes = new Uint8Array(await getRes.response!.arrayBuffer()).length;
    const headRes = await engine.handle(new Request(new URL(gatedHop, BASE), { method: 'HEAD' }), { nowMs: T0 });
    assert.equal(headRes.response!.status, 401);
    assert.equal(Number(headRes.response!.headers.get('content-length')), getBytes);
  });

  const credentialVariants: Array<{ name: string; build: () => Request }> = [
    {
      name: 'replayed fake JWT bearer',
      build: () =>
        new Request(new URL(gatedHop, BASE), {
          headers: { Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLXNpZ25hdHVyZQ' },
        }),
    },
    { name: 'sid cookie', build: () => new Request(new URL(gatedHop, BASE), { headers: { Cookie: 'sid=0123456789abcdef' } }) },
    { name: 'AKIA x-api-key', build: () => new Request(new URL(gatedHop, BASE), { headers: { 'x-api-key': 'AKIAABCDEFGHIJKLMNOP' } }) },
    { name: 'x-auth-token', build: () => new Request(new URL(gatedHop, BASE), { headers: { 'x-auth-token': 'tok_live_9f8e7d6c5b4a' } }) },
    { name: 'x-vault-token', build: () => new Request(new URL(gatedHop, BASE), { headers: { 'x-vault-token': 'hvs.CAESIFakeVaultToken012345' } }) },
    { name: 'x-api-token', build: () => new Request(new URL(gatedHop, BASE), { headers: { 'x-api-token': 'api_live_0123456789ab' } }) },
    { name: '?key= query param', build: () => new Request(withQuery(gatedHop, 'key', 'AKIAABCDEFGHIJKLMNOP')) },
    { name: '?token= query param', build: () => new Request(withQuery(gatedHop, 'token', 'tok_query_0123456789')) },
  ];

  for (const variant of credentialVariants) {
    it(`serves the full 200 paginated labyrinth JSON when a credential is supplied (${variant.name})`, async () => {
      const engine = new TarpitEngine(cfg);
      const result = await engine.handle(variant.build(), { nowMs: T0 });
      assert.equal(result.response!.status, 200);
      const body = (await result.response!.json()) as { page: number; items: unknown[]; total_count: number };
      assert.ok(Array.isArray(body.items) && body.items.length > 0);
      assert.ok(body.total_count > 0);
    });
  }

  it('leaves non-sensitive hops ungated by default (existing traversal behavior preserved)', async () => {
    const engine = new TarpitEngine(cfg);
    const result = await engine.handle(new Request(new URL(openHop, BASE)), { nowMs: T0 });
    assert.equal(result.response!.status, 200);
  });

  it('gates every labyrinth hop when authGateLabyrinth is enabled', async () => {
    const engine = new TarpitEngine(makeConfig({ authGateLabyrinth: true }));
    const result = await engine.handle(new Request(new URL(openHop, BASE)), { nowMs: T0 });
    assert.equal(result.response!.status, 401);
    const authed = await engine.handle(
      new Request(new URL(openHop, BASE), { headers: { Authorization: 'Bearer tok_valid_1234567890' } }),
      { nowMs: T0 },
    );
    assert.equal(authed.response!.status, 200);
    // Junk short credentials must still be rejected with 401
    const junk = await engine.handle(
      new Request(new URL(openHop, BASE), { headers: { Cookie: 'a=b' } }),
      { nowMs: T0 },
    );
    assert.equal(junk.response!.status, 401);
  });

  it('never gates root (non-labyrinth) decoys even with authGateLabyrinth enabled', async () => {
    const gateAll = makeConfig({ authGateLabyrinth: true });
    const engine = new TarpitEngine(gateAll);
    const envDecoy = buildDecoyCatalog(gateAll, T0).decoys.find((d) => d.category === 'env_config')!;
    const result = await engine.handle(new Request(new URL(envDecoy.path, BASE)), { nowMs: T0 });
    assert.equal(result.response!.status, 200);
  });

  it('does not register canaries from a 401 response', async () => {
    const engine = new TarpitEngine(makeConfig({ dashboardToken: 'soc-tok' }));
    await engine.handle(new Request(new URL(gatedHop, BASE)), { nowMs: T0 });
    const feed = await engine.handle(
      new Request(`${BASE}/_tarpit/siem/canaries`, { headers: { Authorization: 'Bearer soc-tok' } }),
      { nowMs: T0 },
    );
    assert.equal(feed.response!.status, 200);
    assert.doesNotMatch(await feed.response!.text(), /AKIA[A-Z2-7]{16}/);
  });

  it('hasAuthCredentials and isAuthGatedHop helpers behave at the boundary', () => {
    const u = new URL(`${BASE}/v1/vault/records/abc`);
    assert.equal(hasAuthCredentials(new Request(u), u), false);
    assert.equal(hasAuthCredentials(new Request(u, { headers: { Authorization: '   ' } }), u), false);
    assert.equal(hasAuthCredentials(new Request(u, { headers: { Cookie: 'sid=1' } }), u), false);
    assert.equal(hasAuthCredentials(new Request(u, { headers: { Cookie: 'sid=0123456789abcdef' } }), u), true);
    const emptyKey = new URL(`${BASE}/x?key=`);
    assert.equal(hasAuthCredentials(new Request(emptyKey), emptyKey), false);
    const shortTok = new URL(`${BASE}/x?token=z`);
    assert.equal(hasAuthCredentials(new Request(shortTok), shortTok), false);
    const tok = new URL(`${BASE}/x?token=tok_0123456789abcdef`);
    assert.equal(hasAuthCredentials(new Request(tok), tok), true);

    const c = makeConfig();
    assert.equal(isAuthGatedHop(c, new URL(`${BASE}/v2/secrets/records/abc`)), true);
    assert.equal(isAuthGatedHop(c, new URL(`${BASE}/api/v1/billing/credentials?cursor=a_b`)), true);
    assert.equal(isAuthGatedHop(c, new URL(`${BASE}/internal/secrets_prod/keys/abc`)), false);
    assert.equal(isAuthGatedHop(c, new URL(`${BASE}/v1/billing/records/abc`)), false);
    assert.equal(isAuthGatedHop(makeConfig({ authGateLabyrinth: true }), new URL(`${BASE}/v1/billing/records/abc`)), true);
  });
});

describe('Enhancement 2: Smooth hit-1 latency ramp (throttleAfterHits)', () => {
  const throttled = { baseTtfbMs: 20, dripDelayMs: 2, dripChunks: 3 };

  async function hitDecoy(engine: TarpitEngine, path: string, ip: string, headers: Record<string, string> = {}) {
    const result = await engine.handle(new Request(new URL(path, BASE), { headers }), {
      nowMs: Date.now(),
      remoteAddress: ip,
    });
    await result.response!.arrayBuffer();
    return result.event!;
  }

  it('defaults to 1 so every hit is throttled (backward compatible)', async () => {
    assert.equal(DEFAULT_CONFIG.throttleAfterHits, 1);
    const cfg = makeConfig(throttled);
    const engine = new TarpitEngine(cfg);
    const decoy = buildDecoyCatalog(cfg).decoys.find((d) => d.category === 'env_config')!;
    const ev = await hitDecoy(engine, decoy.path, '203.0.113.10');
    assert.ok(ev.estimatedDripMs > 0);
  });

  it('skips throttling while nextHitCount < throttleAfterHits, then ramps', async () => {
    const cfg = makeConfig({ ...throttled, throttleAfterHits: 3 });
    const engine = new TarpitEngine(cfg);
    const decoy = buildDecoyCatalog(cfg).decoys.find((d) => d.category === 'env_config')!;
    const ip = '203.0.113.11';
    const t = Date.now();
    const ev1 = await hitDecoy(engine, decoy.path, ip);
    const ev2 = await hitDecoy(engine, decoy.path, ip);
    const fastElapsed = Date.now() - t;
    const ev3 = await hitDecoy(engine, decoy.path, ip);
    assert.equal(ev1.estimatedDripMs, 0);
    assert.equal(ev2.estimatedDripMs, 0);
    assert.ok(ev3.estimatedDripMs > 0, 'hit #3 should be throttled');
    assert.ok(fastElapsed < 1000);
  });

  it('always throttles labyrinth hops even on hit #1', async () => {
    const cfg = makeConfig({ ...throttled, throttleAfterHits: 5 });
    const engine = new TarpitEngine(cfg);
    const hop = findHop(cfg, (p) => !isSensitive(p));
    const ev = await hitDecoy(engine, hop, '203.0.113.12');
    assert.equal(ev.category, 'labyrinth_hop');
    assert.ok(ev.estimatedDripMs > 0);
  });

  it('always throttles canary replays even on a fresh IP hit #1', async () => {
    const cfg = makeConfig({ ...throttled, throttleAfterHits: 5 });
    const engine = new TarpitEngine(cfg);
    const portal = buildDecoyCatalog(cfg).decoys.find((d) => d.category === 'admin_portal')!;
    const login = await engine.handle(
      new Request(new URL(portal.path, BASE), { method: 'POST', body: 'email=a@b.test&password=hunter2' }),
      { nowMs: Date.now(), remoteAddress: '203.0.113.13' },
    );
    const { access_token } = (await login.response!.json()) as { access_token: string };
    const envDecoy = buildDecoyCatalog(cfg).decoys.find((d) => d.category === 'env_config')!;
    const ev = await hitDecoy(engine, envDecoy.path, '198.51.100.200', { Authorization: `Bearer ${access_token}` });
    assert.ok(ev.canaryReplays.length > 0);
    assert.ok(ev.estimatedDripMs > 0);
  });

  it('parses THROTTLE_AFTER_HITS and AUTH_GATE_LABYRINTH from env with safe fallbacks', () => {
    const base = { TARPIT_SEED: 'env-parse-seed-enhancements' };
    assert.equal(configFromEnv(base).throttleAfterHits, 1);
    assert.equal(configFromEnv({ ...base, THROTTLE_AFTER_HITS: '3' }).throttleAfterHits, 3);
    assert.equal(configFromEnv({ ...base, THROTTLE_AFTER_HITS: '2.9' }).throttleAfterHits, 2);
    assert.equal(configFromEnv({ ...base, THROTTLE_AFTER_HITS: '0' }).throttleAfterHits, 1);
    assert.equal(configFromEnv({ ...base, THROTTLE_AFTER_HITS: 'abc' }).throttleAfterHits, 1);
    assert.equal(configFromEnv(base).authGateLabyrinth, false);
    assert.equal(configFromEnv({ ...base, AUTH_GATE_LABYRINTH: 'true' }).authGateLabyrinth, true);
  });
});

describe('Enhancement 3: Dynamic per-request _csrf tokens', () => {
  const cfg = makeConfig();
  const catalog = buildDecoyCatalog(cfg, T0);
  const portal = catalog.decoys.find((d) => d.category === 'admin_portal')!;
  const csrfOf = (html: string) => html.match(/name="_csrf" value="([^"]*)"/)?.[1];

  it('mintCsrfToken yields exactly 32 lowercase hex chars, is unique, and verifies', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 200; i++) {
      const t = mintCsrfToken(cfg.seed, 7);
      assert.match(t, /^[0-9a-f]{32}$/);
      assert.ok(verifyCsrfToken(cfg.seed, 7, t));
      seen.add(t);
    }
    assert.equal(seen.size, 200);
  });

  it('issues a fresh _csrf on every GET while the rest of the page stays identical', async () => {
    const engine = new TarpitEngine(cfg);
    const a = await (await engine.handle(new Request(new URL(portal.path, BASE)), { nowMs: T0 })).response!.text();
    const b = await (await engine.handle(new Request(new URL(portal.path, BASE)), { nowMs: T0 })).response!.text();
    const csrfA = csrfOf(a);
    const csrfB = csrfOf(b);
    assert.match(csrfA ?? '', /^[0-9a-f]{32}$/);
    assert.match(csrfB ?? '', /^[0-9a-f]{32}$/);
    assert.notEqual(csrfA, csrfB);
    assert.equal(a.replace(csrfA!, ''), b.replace(csrfB!, ''));
  });

  it('HEAD Content-Length equals the GET body byte length', async () => {
    const engine = new TarpitEngine(cfg);
    for (let i = 0; i < 10; i++) {
      const get = await engine.handle(new Request(new URL(portal.path, BASE)), { nowMs: T0 });
      const getLen = new Uint8Array(await get.response!.arrayBuffer()).length;
      const head = await engine.handle(new Request(new URL(portal.path, BASE), { method: 'HEAD' }), { nowMs: T0 });
      assert.equal(Number(head.response!.headers.get('content-length')), getLen);
      assert.equal(Number(get.response!.headers.get('content-length')), getLen);
    }
  });

  it('keeps static file decoys (.env, OpenAPI, backups, PEMs) byte-identical across fetches', async () => {
    const engine = new TarpitEngine(cfg);
    const staticCategories = new Set(['env_config', 'api_schema', 'backup_dump', 'crypto_infra']);
    const staticDecoys = catalog.decoys.filter((d) => staticCategories.has(d.category));
    assert.ok(staticDecoys.some((d) => d.category === 'crypto_infra'));
    for (const decoy of staticDecoys) {
      const r1 = await engine.handle(new Request(new URL(decoy.path, BASE)), { nowMs: T0 });
      const r2 = await engine.handle(new Request(new URL(decoy.path, BASE)), { nowMs: T0 + 1000 });
      const b1 = Buffer.from(await r1.response!.arrayBuffer());
      const b2 = Buffer.from(await r2.response!.arrayBuffer());
      assert.ok(b1.equals(b2), `${decoy.category} ${decoy.path} must be deterministic`);
    }
  });
});

describe('Enhancement 4: TARPIT_KV shared canary state', () => {
  async function issueJwt(engine: TarpitEngine, cfg: TarpitConfig, waited: Promise<unknown>[]) {
    const portal = buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'admin_portal')!;
    const res = await engine.handle(
      new Request(new URL(portal.path, BASE), { method: 'POST', body: 'email=ops@x.test&password=pw' }),
      { nowMs: T0, remoteAddress: '203.0.113.50', waitUntil: (p) => waited.push(p) },
    );
    const { access_token } = (await res.response!.json()) as { access_token: string };
    await Promise.all(waited);
    return { jwt: access_token, jti: jtiOf(access_token) };
  }

  it('persists newly emitted high-value canaries to KV with SHA-256 hashed keys and TTL 86400', async () => {
    const cfg = makeConfig();
    const kv = new FakeKv();
    const engine = new TarpitEngine(cfg, { canaryStore: kv });
    const waited: Promise<unknown>[] = [];
    const { jwt, jti } = await issueJwt(engine, cfg, waited);
    assert.ok(waited.length > 0, 'KV writes must be scheduled via waitUntil');
    const jtiPut = kv.puts.find((p) => JSON.parse(p.value).value === jti);
    assert.ok(jtiPut, 'JWT jti canary should be persisted');
    assert.equal(jtiPut.ttl, 86400);
    assert.ok(jtiPut.key.startsWith('canary:sha256:'), 'KV key must be SHA-256 hashed (no plaintext token in key)');
    assert.ok(!jtiPut.key.includes(jti), 'KV key must not contain plaintext jti');
    const stored = JSON.parse(jtiPut.value) as { type: string; issuedToIp: string };
    assert.equal(stored.type, 'jwt_jti');
    // Full JWT is now persisted regardless of length because SHA-256 keys are always 78 bytes
    assert.ok(kv.puts.some((p) => JSON.parse(p.value).value === jwt), 'Full JWT should be persisted via hashed KV key');
    assert.ok(kv.puts.every((p) => new TextEncoder().encode(p.key).length <= 512));
    assert.equal(stored.issuedToIp, '203.0.113.50');
    assert.ok(kv.puts.some((p) => JSON.parse(p.value).type === 'session_cookie'));
    assert.ok(kv.puts.every((p) => p.ttl === 86400 && p.key.startsWith('canary:sha256:')));
  });

  it('does not persist bulk AKIA keys or re-persist already-known canaries', async () => {
    const cfg = makeConfig();
    const kv = new FakeKv();
    const engine = new TarpitEngine(cfg, { canaryStore: kv });
    const hop = findHop(cfg, (p) => !isSensitive(p));
    const r1 = await engine.handle(new Request(new URL(hop, BASE)), { nowMs: T0 });
    assert.match(await r1.response!.text(), /AKIA/);
    assert.equal(kv.puts.filter((p) => p.key.startsWith('canary:AKIA')).length, 0);

    const envDecoy = buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'env_config')!;
    await (await engine.handle(new Request(new URL(envDecoy.path, BASE)), { nowMs: T0 })).response!.text();
    const afterFirst = kv.puts.length;
    await (await engine.handle(new Request(new URL(envDecoy.path, BASE)), { nowMs: T0 })).response!.text();
    assert.equal(kv.puts.length, afterFirst, 'deterministic re-fetch must not rewrite KV');
  });

  it('detects a canary replayed against a different isolate via KV (decoy and real routes)', async () => {
    const cfg = makeConfig();
    const kv = new FakeKv();
    const isolateA = new TarpitEngine(cfg, { canaryStore: kv });
    const { jwt, jti } = await issueJwt(isolateA, cfg, []);

    const events: TarpitEvent[] = [];
    const isolateB = new TarpitEngine(cfg, { canaryStore: kv, onEvent: (e) => events.push(e) });
    const realRoute = await isolateB.handle(
      new Request(`${BASE}/api/v1/me`, { headers: { Authorization: `Bearer ${jwt}` } }),
      { nowMs: T0 + 5000, remoteAddress: '198.51.100.77' },
    );
    assert.equal(realRoute.matched, false);
    assert.equal(events.length, 1);
    assert.ok(events[0]!.canaryReplays.some((c) => c.value === jti && c.originallyIssuedToIp === '203.0.113.50'));
    assert.ok(events[0]!.artexIndicators.includes('canary:replayed:jwt_jti'));

    // A second engine (isolate C) replaying to a decoy path
    const isolateC = new TarpitEngine(cfg, { canaryStore: kv });
    const envDecoy = buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'env_config')!;
    const decoyHit = await isolateC.handle(
      new Request(new URL(envDecoy.path, BASE), { headers: { Authorization: `Bearer ${jwt}` } }),
      { nowMs: T0 + 6000, remoteAddress: '198.51.100.78' },
    );
    assert.ok(decoyHit.event!.canaryReplays.some((c) => c.value === jti));
  });

  it('skips KV lookups without credentials, negative-caches misses, and tolerates KV failures', async () => {
    const cfg = makeConfig();
    const kv = new FakeKv();
    const engine = new TarpitEngine(cfg, { canaryStore: kv });
    await engine.handle(new Request(`${BASE}/about?q=0123456789abcdef0123`), { nowMs: T0 });
    assert.equal(kv.gets.length, 0, 'no credentials -> no KV reads');

    const legit = () =>
      new Request(`${BASE}/api/v1/me`, { headers: { Authorization: 'Bearer 0123456789abcdef0123456789abcdef' } });
    await engine.handle(legit(), { nowMs: T0 });
    const afterFirst = kv.gets.length;
    assert.ok(afterFirst > 0);
    await engine.handle(legit(), { nowMs: T0 + 1000 });
    assert.equal(kv.gets.length, afterFirst, 'miss is cached within 60s');
    await engine.handle(legit(), { nowMs: T0 + 61_000 });
    assert.ok(kv.gets.length > afterFirst, 'miss cache expires');

    const broken: KvNamespaceLike = {
      get: async () => {
        throw new Error('kv down');
      },
      put: () => {
        throw new Error('kv down');
      },
    };
    const resilient = new TarpitEngine(cfg, { canaryStore: broken });
    const waited: Promise<unknown>[] = [];
    await issueJwt(resilient, cfg, waited);
    const res = await resilient.handle(legit(), { nowMs: T0 });
    assert.equal(res.matched, false);

    // Corrupt / mismatched KV entries are ignored
    const corrupt = new FakeKv();
    corrupt.store.set('canary:0123456789abcdef0123456789abcdef', '{"value":"other","type":"jwt_token"}');
    const events: TarpitEvent[] = [];
    const e2 = new TarpitEngine(cfg, { canaryStore: corrupt, onEvent: (e) => events.push(e) });
    await e2.handle(legit(), { nowMs: T0 });
    assert.equal(events.length, 0);
  });

  it('extractReplayCandidates finds bearer, cookie, header, and decoded jti tokens', () => {
    const payload = btoa(JSON.stringify({ jti: 'deadbeefdeadbeef1234' })).replace(/=+$/, '');
    const u = new URL(`${BASE}/x?token=ghp_${'a'.repeat(30)}`);
    const req = new Request(u, {
      headers: {
        Authorization: `Bearer eyJhbGciOiJIUzI1NiJ9.${payload}.c2lnbmF0dXJlLXNpZ25hdHVyZQ`,
        Cookie: 'sid=0123456789abcdef0123',
        'x-api-key': 'AKIAABCDEFGHIJKLMNOP',
      },
    });
    const c = extractReplayCandidates(req, u, '');
    assert.ok(c.includes('deadbeefdeadbeef1234'));
    assert.ok(c.includes('0123456789abcdef0123'));
    assert.ok(c.includes('AKIAABCDEFGHIJKLMNOP'));
    assert.ok(c.includes(`ghp_${'a'.repeat(30)}`));
    assert.deepEqual(extractReplayCandidates(new Request(`${BASE}/`), new URL(`${BASE}/`), ''), []);
  });

  it('Cloudflare adapter wires TARPIT_KV: persists via ctx.waitUntil and detects cross-isolate replay', async () => {
    const kv = new FakeKv();
    const env = {
      TARPIT_SEED: 'cf-kv-enhancements-seed',
      BASE_TTFB_MS: '0',
      DRIP_DELAY_MS: '0',
      TARPIT_KV: kv,
    };
    const waited: Promise<unknown>[] = [];
    const ctx = { waitUntil: (p: Promise<unknown>) => void waited.push(p) };
    const cfg = configFromEnv({ TARPIT_SEED: env.TARPIT_SEED });
    const portal = buildDecoyCatalog(cfg).decoys.find((d) => d.category === 'admin_portal')!;

    const login = await cloudflareWorker.fetch(
      new Request(`${BASE}${portal.path}`, {
        method: 'POST',
        body: 'email=ops@x.test&password=pw',
        headers: { 'cf-connecting-ip': '203.0.113.90' },
      }),
      env,
      ctx,
    );
    assert.equal(login.status, 200);
    const { access_token } = (await login.json()) as { access_token: string };
    await Promise.all(waited);
    assert.ok(kv.puts.some((p) => p.key.startsWith('canary:sha256:') && JSON.parse(p.value).value === jtiOf(access_token) && p.ttl === 86400));

    // Simulate a fresh isolate: a distinct KV binding object backed by the same shared store
    const isolate2Kv: KvNamespaceLike = { get: (k) => kv.get(k), put: (k, v, o) => kv.put(k, v, o) };
    const logged: string[] = [];
    const origLog = console.log;
    console.log = (msg?: unknown) => void logged.push(String(msg));
    try {
      const replay = await cloudflareWorker.fetch(
        new Request(`${BASE}/api/v1/account`, {
          headers: { Authorization: `Bearer ${access_token}`, 'cf-connecting-ip': '198.51.100.91' },
        }),
        { ...env, TARPIT_KV: isolate2Kv },
        ctx,
      );
      assert.equal(replay.status, 404);
    } finally {
      console.log = origLog;
    }
    const hitLog = logged.map((l) => JSON.parse(l) as TarpitEvent).find((e) => e.canaryReplays?.length > 0);
    assert.ok(hitLog, 'replay event should be logged by the new isolate');
    assert.equal(hitLog.ip, '198.51.100.91');
    assert.equal(hitLog.canaryReplays[0]!.originallyIssuedToIp, '203.0.113.90');
  });
});

/* ------------------------------------------------------------------------ */
describe('Round 2 tell fixes', () => {
  const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
  const portalOf = (cfg: TarpitConfig) => buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'admin_portal')!;
  const post = (engine: TarpitEngine, path: string, body: string, headers: Record<string, string> = {}, ip = '203.0.113.70') =>
    engine.handle(new Request(new URL(path, BASE), { method: 'POST', body, headers }), { nowMs: T0, remoteAddress: ip });

  describe('Fix 1: per-login CSPRNG session_id registered as a canary', () => {
    it('randomSessionId is sess_ + 16 hex and unique', () => {
      const seen = new Set<string>();
      for (let i = 0; i < 200; i++) {
        const id = randomSessionId();
        assert.match(id, /^sess_[0-9a-f]{16}$/);
        seen.add(id);
      }
      assert.equal(seen.size, 200);
    });

    it('mints a fresh session_id and session cookie on every identical login POST', async () => {
      const cfg = makeConfig();
      const engine = new TarpitEngine(cfg);
      const portal = portalOf(cfg);
      const body = JSON.stringify({ email: 'ops@x.test', password: 'pw' });
      const r1 = await post(engine, portal.path, body, { 'content-type': 'application/json' });
      const r2 = await post(engine, portal.path, body, { 'content-type': 'application/json' });
      const j1 = (await r1.response!.json()) as { session_id: string };
      const j2 = (await r2.response!.json()) as { session_id: string };
      assert.match(j1.session_id, /^sess_[0-9a-f]{16}$/);
      assert.match(j2.session_id, /^sess_[0-9a-f]{16}$/);
      assert.notEqual(j1.session_id, j2.session_id);
      assert.notEqual(r1.response!.headers.get('set-cookie'), r2.response!.headers.get('set-cookie'));
    });

    it('detects a replayed session_id from a different IP as a critical canary replay', async () => {
      const cfg = makeConfig();
      const engine = new TarpitEngine(cfg);
      const login = await post(engine, portalOf(cfg).path, JSON.stringify({ username: 'ops', password: 'pw' }), {
        'content-type': 'application/json',
      });
      const { session_id } = (await login.response!.json()) as { session_id: string };
      const hop = findHop(cfg, (p) => !isSensitive(p));
      const replay = await engine.handle(new Request(new URL(hop, BASE), { headers: { Cookie: `session=${session_id}` } }), {
        nowMs: T0 + 1000,
        remoteAddress: '198.51.100.71',
      });
      const hit = replay.event!.canaryReplays.find((c) => c.type === 'session_id');
      assert.ok(hit, 'session_id replay must be detected');
      assert.equal(hit.value, session_id);
      assert.equal(hit.originallyIssuedToIp, '203.0.113.70');
      assert.equal(replay.event!.severity, 'critical');
    });

    it('persists the session_id canary to shared KV', async () => {
      const cfg = makeConfig();
      const kv = new FakeKv();
      const engine = new TarpitEngine(cfg, { canaryStore: kv });
      const waited: Promise<unknown>[] = [];
      const login = await engine.handle(
        new Request(new URL(portalOf(cfg).path, BASE), {
          method: 'POST',
          body: JSON.stringify({ email: 'a@b.test', password: 'pw' }),
          headers: { 'content-type': 'application/json' },
        }),
        { nowMs: T0, remoteAddress: '203.0.113.72', waitUntil: (p) => waited.push(p) },
      );
      const { session_id } = (await login.response!.json()) as { session_id: string };
      await Promise.all(waited);
      assert.ok(kv.puts.some((p) => JSON.parse(p.value).value === session_id && JSON.parse(p.value).type === 'session_id'));
    });
  });

  describe('Fix 2: _csrf enforced on form-encoded admin logins', () => {
    const cfg = makeConfig();
    const portal = portalOf(cfg);
    const csrf = mintCsrfToken(cfg.seed, getWindowId(cfg, T0));

    it('returns 403 invalid_csrf_token (no-store) when _csrf is missing or malformed', async () => {
      const engine = new TarpitEngine(cfg);
      for (const body of [
        'email=a%40b.test&password=pw',
        'email=a%40b.test&password=pw&_csrf=',
        'email=a%40b.test&password=pw&_csrf=zzzz',
        `email=a%40b.test&password=pw&_csrf=${'g'.repeat(32)}`,
        `email=a%40b.test&password=pw&_csrf=${'a'.repeat(31)}`,
      ]) {
        const r = await post(engine, portal.path, body, FORM);
        assert.equal(r.response!.status, 403, body);
        assert.equal(r.response!.headers.get('cache-control'), 'no-store');
        assert.deepEqual(await r.response!.json(), { error: 'invalid_csrf_token', message: 'Missing or invalid CSRF token.' });
      }
    });

    it('still flags a CSRF-rejected credential POST as a critical credential attempt', async () => {
      const engine = new TarpitEngine(cfg);
      const r = await post(engine, portal.path, 'email=a%40b.test&password=pw', FORM);
      assert.equal(r.event!.severity, 'critical');
      assert.equal(r.event!.triggerReason, 'credential_submission_in_tarpit');
    });

    it('authenticates a full browser-style flow using the _csrf and field name from the rendered form', async () => {
      const engine = new TarpitEngine(cfg);
      const html = await (await engine.handle(new Request(new URL(portal.path, BASE)), { nowMs: T0 })).response!.text();
      const token = html.match(/name="_csrf" value="([0-9a-f]{32})"/)![1]!;
      const userField = html.match(/<input name="([a-z_]+)" type="email"/)![1]!;
      const body = new URLSearchParams({ [userField]: 'ops@x.test', password: 'pw', _csrf: token }).toString();
      const r = await post(engine, portal.path, body, FORM);
      assert.equal(r.response!.status, 200);
      const json = (await r.response!.json()) as { authenticated: boolean; access_token: string };
      assert.equal(json.authenticated, true);
      assert.match(json.access_token, /^eyJ/);
    });

    it('returns 401 for a valid _csrf without both user and password fields', async () => {
      const engine = new TarpitEngine(cfg);
      for (const body of [`password=pw&_csrf=${csrf}`, `email=a%40b.test&_csrf=${csrf}`, `email=&password=pw&_csrf=${csrf}`]) {
        const r = await post(engine, portal.path, body, FORM);
        assert.equal(r.response!.status, 401, body);
      }
    });

    it('JSON API logins need no _csrf but require plausible creds; junk JSON is 400/401', async () => {
      const engine = new TarpitEngine(cfg);
      const JSON_CT = { 'content-type': 'application/json' };
      const ok = await post(engine, portal.path, JSON.stringify({ username: 'ops', password: 'pw' }), JSON_CT);
      assert.equal(ok.response!.status, 200);
      assert.ok(((await ok.response!.json()) as { access_token: string }).access_token);
      for (const [body, status] of [
        ['{}', 401],
        ['[]', 401],
        ['null', 401],
        [JSON.stringify({ email: 'a@b.test' }), 401],
        [JSON.stringify({ email: 'a@b.test', password: 123 }), 401],
        ['{not json', 400],
      ] as const) {
        const r = await post(engine, portal.path, body, JSON_CT);
        assert.equal(r.response!.status, status, body);
      }
    });

    it('H2: rejects forged, never-issued, wrong-seed, stale-window and uppercase 32-hex tokens with 403', async () => {
      const engine = new TarpitEngine(cfg);
      const w = getWindowId(cfg, T0);
      const genuine = mintCsrfToken(cfg.seed, w);
      const tampered = genuine.slice(0, 31) + (genuine[31] === '0' ? '1' : '0');
      for (const forged of [
        '00000000000000000000000000000000',
        'ffffffffffffffffffffffffffffffff',
        'a'.repeat(32),
        tampered,
        mintCsrfToken('some-other-seed', w),
        mintCsrfToken(cfg.seed, w - 2),
        genuine.toUpperCase(),
      ]) {
        const r = await post(engine, portal.path, `email=a%40b.test&password=pw&_csrf=${forged}`, FORM);
        assert.equal(r.response!.status, 403, forged);
        assert.equal(((await r.response!.json()) as { error: string }).error, 'invalid_csrf_token');
      }
    });

    it('H2: verifies tokens from the current and previous rotation window only', () => {
      const w = 500;
      assert.ok(verifyCsrfToken(cfg.seed, w, mintCsrfToken(cfg.seed, w)));
      assert.ok(verifyCsrfToken(cfg.seed, w, mintCsrfToken(cfg.seed, w - 1)), 'rollover grace');
      assert.equal(verifyCsrfToken(cfg.seed, w, mintCsrfToken(cfg.seed, w - 2)), false);
      assert.equal(verifyCsrfToken(cfg.seed, w, mintCsrfToken(cfg.seed, w + 1)), false);
      assert.equal(verifyCsrfToken(cfg.seed, 0, mintCsrfToken(cfg.seed, 0)), true);
      assert.equal(verifyCsrfToken(cfg.seed, w, ''), false);
    });

    it('H1: an exactly-4096-byte form body without _csrf is NOT treated as truncated (403)', async () => {
      const engine = new TarpitEngine(cfg);
      const prefix = 'email=a%40b.test&password=';
      const body = prefix + 'A'.repeat(4096 - prefix.length);
      assert.equal(new TextEncoder().encode(body).length, 4096);
      const r = await post(engine, portal.path, body, FORM);
      assert.equal(r.response!.status, 403);
    });

    it('H1: past the 4 KB cap a forged _csrf in the read prefix is still 403; no _csrf keeps the documented fallback', async () => {
      const engine = new TarpitEngine(cfg);
      const forged = await post(engine, portal.path, `_csrf=${'0'.repeat(32)}&email=a%40b.test&password=${'A'.repeat(6000)}`, FORM);
      assert.equal(forged.response!.status, 403);
      const valid = await post(engine, portal.path, `_csrf=${csrf}&email=a%40b.test&password=${'A'.repeat(6000)}`, FORM);
      assert.equal(valid.response!.status, 200);
      // Fallback kept for oversized chunked logins (see claude-independent-review 256 KB POST test)
      const big = await post(engine, portal.path, `email=a%40b.test&password=${'A'.repeat(6000)}`, FORM);
      assert.equal(big.response!.status, 200);
    });

    it('H1: multipart/form-data and unknown content types get 415 and never mint a session', async () => {
      const engine = new TarpitEngine(cfg);
      const fd = new FormData();
      fd.set('email', 'a@b.test');
      fd.set('password', 'pw');
      const multipart = await engine.handle(new Request(new URL(portal.path, BASE), { method: 'POST', body: fd }), {
        nowMs: T0,
        remoteAddress: '203.0.113.70',
      });
      assert.match(multipart.response!.headers.get('content-type') ?? '', /json/);
      assert.equal(multipart.response!.status, 415);
      assert.equal(((await multipart.response!.json()) as { error: string }).error, 'unsupported_media_type');
      for (const ct of ['multipart/form-data; boundary=x', 'application/xml', 'text/html', 'application/x-www-form-urlencodedX']) {
        const r = await post(engine, portal.path, 'email=a%40b.test&password=pw', { 'content-type': ct });
        assert.equal(r.response!.status, 415, ct);
        assert.ok(!(await r.response!.text()).includes('session_id'));
      }
    });

    it('H1: text/plain (fetch default for string bodies) requires real user + password fields, not keywords', async () => {
      const engine = new TarpitEngine(cfg);
      const plain = await post(engine, portal.path, 'email=a@b.test&password=pw');
      assert.equal(plain.response!.status, 200);
      for (const body of ['password', 'user=1', 'login please', 'A'.repeat(100_000)]) {
        const r = await post(engine, portal.path, body);
        assert.equal(r.response!.status, 401, body.slice(0, 20));
      }
    });
  });

  describe('M2/M3: per-login JWT freshness and AI synthesis bypass', () => {
    const cfg = makeConfig();
    const portal = portalOf(cfg);
    const JSON_CT = { 'content-type': 'application/json' };
    const decode = (seg: string) => JSON.parse(Buffer.from(seg, 'base64url').toString('utf8')) as Record<string, unknown>;

    it('M2: two logins never share a JWT jti or signature, while alg/kid/iss/aud/sub stay seed-stable', async () => {
      const engine = new TarpitEngine(cfg);
      const body = JSON.stringify({ email: 'ops@x.test', password: 'pw' });
      const t1 = ((await (await post(engine, portal.path, body, JSON_CT)).response!.json()) as { access_token: string }).access_token;
      const t2 = ((await (await post(engine, portal.path, body, JSON_CT, '198.51.100.80')).response!.json()) as { access_token: string })
        .access_token;
      const [h1, p1, s1] = t1.split('.');
      const [h2, p2, s2] = t2.split('.');
      assert.notEqual(s1, s2, 'signatures must differ');
      const c1 = decode(p1!);
      const c2 = decode(p2!);
      assert.notEqual(c1.jti, c2.jti, 'jti must differ');
      assert.match(String(c1.jti), /^[0-9a-f]{16}$/);
      assert.deepEqual(decode(h1!), decode(h2!));
      for (const k of ['iss', 'aud', 'sub']) assert.equal(c1[k], c2[k], k);
      const sigLen = { HS256: 32, ES256: 64, RS256: 256 }[decode(h1!).alg as 'HS256' | 'ES256' | 'RS256'];
      assert.equal(Buffer.from(s1!, 'base64url').length, sigLen);
      assert.equal(Buffer.from(s1!, 'base64url').toString('base64url'), s1, 'canonical base64url');
    });

    it('M3: AI synthesis is skipped on admin_portal POST so session_id/access_token stay fresh', async () => {
      let calls = 0;
      const fetchFn: typeof fetch = async () => {
        calls++;
        return Response.json({ choices: [{ message: { content: JSON.stringify({ authenticated: true, session_id: 'sess_0000000000000000' }) } }] });
      };
      const aiCfg = makeConfig({ aiProvider: 'openai', aiApiKey: 'k' });
      const engine = new TarpitEngine(aiCfg, { fetchFn });
      const p = portalOf(aiCfg);
      const body = JSON.stringify({ email: 'ops@x.test', password: 'pw' });
      const j1 = (await (await post(engine, p.path, body, JSON_CT)).response!.json()) as { session_id: string; access_token: string };
      const j2 = (await (await post(engine, p.path, body, JSON_CT)).response!.json()) as { session_id: string; access_token: string };
      assert.equal(calls, 0, 'AI synthesizer must not be called for admin_portal POST');
      assert.notEqual(j1.session_id, 'sess_0000000000000000');
      assert.notEqual(j1.session_id, j2.session_id);
      assert.notEqual(j1.access_token, j2.access_token);
    });

    it('detects a replayed session cookie from a different IP as a critical canary replay', async () => {
      const engine = new TarpitEngine(cfg);
      const login = await post(engine, portal.path, JSON.stringify({ email: 'ops@x.test', password: 'pw' }), JSON_CT, '203.0.113.81');
      const cookie = login.response!.headers.get('set-cookie')!.split(';')[0]!;
      const hop = findHop(cfg, (p) => !isSensitive(p));
      const replay = await engine.handle(new Request(new URL(hop, BASE), { headers: { Cookie: cookie } }), {
        nowMs: T0 + 1000,
        remoteAddress: '198.51.100.82',
      });
      const hit = replay.event!.canaryReplays.find((c) => c.type === 'session_cookie');
      assert.ok(hit, 'session cookie replay must be detected');
      assert.equal(hit.value, cookie.split('=')[1]);
      assert.equal(hit.originallyIssuedToIp, '203.0.113.81');
      assert.equal(replay.event!.severity, 'critical');
    });
  });

  describe('Fix 3 / H3: time-based labyrinth total_count, depth clamp, past-the-end pages', () => {
    const cfg = makeConfig();
    const hop = findHop(cfg, (p) => !isSensitive(p));
    type Page = { page: number; page_size: number; total_count: number; has_more: boolean; next_url: string | null; items: unknown[] };
    const page = async (engine: TarpitEngine, n: number | string, nowMs = T0, chain = 'drift-chain-1') => {
      const u = new URL(hop, BASE);
      u.searchParams.set('page', String(n));
      u.searchParams.set('chain', chain);
      const r = await engine.handle(new Request(u), { nowMs });
      return (await r.response!.json()) as Page;
    };

    it('every page agrees on total_count at the same instant (page 30 then page 5 never shrinks)', async () => {
      const engine = new TarpitEngine(cfg);
      const p30 = await page(engine, 30);
      const p5 = await page(engine, 5);
      const p1 = await page(engine, 1);
      assert.equal(p5.total_count, p30.total_count);
      assert.equal(p1.total_count, p30.total_count);
      assert.equal(p5.page_size, p30.page_size);
    });

    it('total_count grows with time, never backwards, and is stable within the same minute', async () => {
      const engine = new TarpitEngine(cfg);
      const counts: number[] = [];
      for (const dtMin of [0, 0.5, 1, 5, 30, 120]) counts.push((await page(engine, 3, T0 + dtMin * 60_000)).total_count);
      assert.equal(counts[0], counts[1], 'same minute');
      for (let i = 1; i < counts.length; i++) assert.ok(counts[i]! >= counts[i - 1]!, `shrank at step ${i}`);
      assert.ok(counts[5]! > counts[0]!, 'live table must visibly grow over minutes');
    });

    it('labyrinthTotalCount is linear in elapsed whole minutes and never below base', () => {
      assert.equal(labyrinthTotalCount(2000, 2, 1_000_000, 1_000_000), 2000);
      assert.equal(labyrinthTotalCount(2000, 2, 1_000_000 + 59_999, 1_000_000), 2000);
      assert.equal(labyrinthTotalCount(2000, 2, 1_000_000 + 60_000, 1_000_000), 2002);
      assert.equal(labyrinthTotalCount(2000, 3, 0, 1_000_000), 2000, 'clock before anchor never shrinks the table');
    });

    it('parsePageDepth clamps strictly to [1, 100000]', () => {
      assert.equal(MAX_LABYRINTH_DEPTH, 100_000);
      for (const [raw, want] of [
        [null, 1],
        ['', 1],
        ['0', 1],
        ['-5', 1],
        ['abc', 1],
        ['5abc', 1],
        ['1e21', 1],
        ['NaN', 1],
        ['Infinity', 1],
        ['7', 7],
        [' 42 ', 42],
        ['100000', 100_000],
        ['100001', 100_000],
        ['9007199254740993', 100_000],
        ['9'.repeat(400), 100_000],
      ] as const) {
        assert.equal(parsePageDepth(raw), want, String(raw).slice(0, 24));
      }
    });

    it('absurd ?page= values are clamped safely and return an empty, finite, terminal page', async () => {
      const engine = new TarpitEngine(cfg);
      const base = await page(engine, 1);
      for (const raw of ['9'.repeat(400), '9007199254740993', '1000000']) {
        const p = await page(engine, raw);
        assert.equal(p.page, 100_000, raw.slice(0, 20));
        assert.equal(p.total_count, base.total_count);
        assert.ok(Number.isSafeInteger(p.total_count));
        assert.deepEqual(p.items, []);
        assert.equal(p.has_more, false);
        assert.equal(p.next_url, null);
      }
      const weird = await page(engine, '1' + '0'.repeat(21));
      assert.equal(weird.page, 100_000);
      assert.equal((await page(engine, '1e21')).page, 1);
    });

    it('the last page is partial and the page after it is empty with has_more=false', async () => {
      const engine = new TarpitEngine(cfg);
      const { total_count, page_size } = await page(engine, 1);
      const lastPage = Math.ceil(total_count / page_size);
      const last = await page(engine, lastPage);
      assert.equal(last.items.length, total_count - (lastPage - 1) * page_size);
      assert.equal(last.has_more, false);
      assert.equal(last.next_url, null);
      const beyond = await page(engine, lastPage + 1);
      assert.deepEqual(beyond.items, []);
      assert.equal(beyond.has_more, false);
      assert.equal(beyond.next_url, null);
      const before = await page(engine, lastPage - 1);
      assert.equal(before.items.length, page_size);
      assert.equal(before.has_more, true);
      assert.ok(before.next_url);
    });

    it('is deterministic for a refetch of the same page, chain and instant', async () => {
      const engine = new TarpitEngine(cfg);
      assert.equal((await page(engine, 12)).total_count, (await page(engine, 12)).total_count);
    });
  });

  describe('Fix 4: one OpenAPI info.version per deployment', () => {
    it('every api_schema decoy (JSON and YAML) reports the same info.version', async () => {
      const cfg = makeConfig({ decoysPerCategory: 12 });
      const engine = new TarpitEngine(cfg);
      const schemas = buildDecoyCatalog(cfg, T0).decoys.filter((d) => d.category === 'api_schema');
      assert.ok(schemas.length >= 2, 'need multiple OpenAPI decoys to compare');
      const versions = new Set<string>();
      for (const d of schemas) {
        const text = await (await engine.handle(new Request(new URL(d.path, BASE)), { nowMs: T0 })).response!.text();
        const v = d.path.toLowerCase().endsWith('.yaml')
          ? text.match(/^ {2}version: "([^"]+)"$/m)![1]!
          : (JSON.parse(text) as { info: { version: string } }).info.version;
        assert.match(v, /^\d+\.\d+\.\d+$/);
        versions.add(v);
      }
      assert.equal(versions.size, 1, `OpenAPI versions drifted: ${[...versions].join(', ')}`);
    });

    it('deploymentApiVersion is stable per seed and differs across deployments', () => {
      assert.equal(deploymentApiVersion('s'), deploymentApiVersion('s'));
      const spread = new Set(Array.from({ length: 20 }, (_, i) => deploymentApiVersion(`seed-${i}`)));
      assert.ok(spread.size > 1, 'different deployments should not all share one version');
    });

    it('M1: old-epoch and new-epoch OpenAPI schemas report the same info.version after an epoch bump', async () => {
      const cfg = makeConfig({ seed: 'm1-epoch-seed', epochRefreshCooldownMin: 60 });
      const engine = new TarpitEngine(cfg);
      const versionOf = async (path: string, nowMs: number) => {
        const text = await (await engine.handle(new Request(new URL(path, BASE)), { nowMs })).response!.text();
        return path.toLowerCase().endsWith('.yaml')
          ? text.match(/^ {2}version: "([^"]+)"$/m)![1]!
          : (JSON.parse(text) as { info: { version: string } }).info.version;
      };
      const cat0 = engine.getCatalog(T0);
      const oldSchema = cat0.decoys.find((d) => d.category === 'api_schema')!;
      const before = await versionOf(oldSchema.path, T0);
      const admin0 = cat0.decoys.find((d) => d.category === 'admin_portal')!;
      const bump = await post(engine, admin0.path, JSON.stringify({ email: 'a@b.test', password: 'pw' }), { 'content-type': 'application/json' });
      assert.equal(bump.event!.severity, 'critical');
      assert.equal(engine.getEpoch(), 1);
      const newSchema = engine.getCatalog(T0 + 1000).decoys.find((d) => d.category === 'api_schema')!;
      assert.notEqual(newSchema.path, oldSchema.path);
      assert.equal(await versionOf(oldSchema.path, T0 + 2000), before, 'old-epoch path drifted');
      assert.equal(await versionOf(newSchema.path, T0 + 2000), before, 'new-epoch path disagrees');
    });
  });
});

/* ------------------------------------------------------------------------ */
describe('Stealth / KV-quota hardening', () => {
  const JSON_CT = { 'content-type': 'application/json' };
  const LOGIN_BODY = JSON.stringify({ email: 'ops@x.test', password: 'pw' });
  const portalOf = (cfg: TarpitConfig) => buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'admin_portal')!;
  const envDecoyOf = (cfg: TarpitConfig) => buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'env_config')!;

  /** POSTs a decoy login (each one mints fresh canaries) and waits for the scheduled KV writes. */
  async function login(engine: TarpitEngine, portalPath: string, ip: string, nowMs = T0) {
    const waited: Promise<unknown>[] = [];
    const res = await engine.handle(
      new Request(new URL(portalPath, BASE), { method: 'POST', body: LOGIN_BODY, headers: JSON_CT }),
      { nowMs, remoteAddress: ip, waitUntil: (p) => waited.push(p) },
    );
    assert.equal(res.response!.status, 200);
    const json = (await res.response!.json()) as { access_token: string; session_id: string };
    await Promise.all(waited);
    return json;
  }

  async function replaysSeenBy(engine: TarpitEngine, token: string, ip = '198.51.100.9', nowMs = T0 + 500) {
    const events: TarpitEvent[] = [];
    const res = await engine.handle(new Request(`${BASE}/api/v1/me`, { headers: { Authorization: `Bearer ${token}` } }), {
      nowMs,
      remoteAddress: ip,
    });
    assert.equal(res.matched, false);
    for (const e of await feedEvents(engine)) events.push(e);
    return events.filter((e) => e.ip === ip).flatMap((e) => e.canaryReplays);
  }

  /** Reads recorded events back through the public NDJSON SIEM pull feed. */
  async function feedEvents(engine: TarpitEngine): Promise<TarpitEvent[]> {
    const feed = await engine.handle(
      new Request(`${BASE}/_tarpit/siem/ndjson`, { headers: { Authorization: 'Bearer soc-tok' } }),
      { nowMs: T0 },
    );
    assert.equal(feed.response!.status, 200);
    return (await feed.response!.text())
      .split('\n')
      .filter(Boolean)
      .map((l) => JSON.parse(l) as TarpitEvent);
  }

  const kvCfg = (overrides: Partial<TarpitConfig> = {}) => makeConfig({ dashboardToken: 'soc-tok', ...overrides });

  describe('Feature 1: per-IP TARPIT_KV write budget', () => {
    it('defaults to 20 writes per IP per minute and stops writing once the budget is spent', async () => {
      assert.equal(DEFAULT_CONFIG.maxKvWritesPerIpPerMinute, 20);
      const cfg = kvCfg();
      const kv = new FakeKv();
      const engine = new TarpitEngine(cfg, { canaryStore: kv });
      const portal = portalOf(cfg);
      await login(engine, portal.path, '203.0.113.20');
      const perLogin = kv.puts.length;
      assert.ok(perLogin >= 2 && perLogin < 20, `unexpected canaries per login: ${perLogin}`);
      for (let i = 0; i < 30; i++) await login(engine, portal.path, '203.0.113.20');
      assert.equal(kv.puts.length, 20, 'a login-spamming IP is capped at exactly the budget');
    });

    it('grants a partial batch when fewer writes remain than canaries were emitted', async () => {
      const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 5 });
      const kv = new FakeKv();
      const engine = new TarpitEngine(cfg, { canaryStore: kv });
      const portal = portalOf(cfg);
      await login(engine, portal.path, '203.0.113.21');
      const perLogin = kv.puts.length;
      assert.ok(perLogin < 5);
      await login(engine, portal.path, '203.0.113.21');
      assert.equal(kv.puts.length, 5);
      await login(engine, portal.path, '203.0.113.21');
      assert.equal(kv.puts.length, 5);
    });

    it('still registers over-budget canaries locally (same-isolate replay works, other isolates miss)', async () => {
      const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 1 });
      const kv = new FakeKv();
      const engine = new TarpitEngine(cfg, { canaryStore: kv });
      const portal = portalOf(cfg);
      await login(engine, portal.path, '203.0.113.22');
      assert.equal(kv.puts.length, 1);
      const { access_token } = await login(engine, portal.path, '203.0.113.22');
      assert.equal(kv.puts.length, 1, 'second login is fully over budget');

      const local = await replaysSeenBy(engine, access_token);
      assert.ok(local.some((c) => c.value === jtiOf(access_token) && c.originallyIssuedToIp === '203.0.113.22'));

      const otherIsolate = new TarpitEngine(cfg, { canaryStore: kv });
      assert.deepEqual(await replaysSeenBy(otherIsolate, access_token), [], 'the skipped canary never reached KV');
    });

    it('0 disables KV writes entirely while KV reads and local registration keep working', async () => {
      const shared = new FakeKv();
      const writerCfg = kvCfg();
      const writer = new TarpitEngine(writerCfg, { canaryStore: shared });
      const seeded = await login(writer, portalOf(writerCfg).path, '203.0.113.23');
      const seededPuts = shared.puts.length;
      assert.ok(seededPuts > 0);

      const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 0 });
      const readOnly = new TarpitEngine(cfg, { canaryStore: shared });
      const own = await login(readOnly, portalOf(cfg).path, '203.0.113.24');
      assert.equal(shared.puts.length, seededPuts, 'cap 0 must never call kv.put');

      // KV reads still resolve canaries written by another isolate
      const getsBefore = shared.gets.length;
      const viaKv = await replaysSeenBy(readOnly, seeded.access_token);
      assert.ok(shared.gets.length > getsBefore);
      assert.ok(viaKv.some((c) => c.value === jtiOf(seeded.access_token)));
      // ...and its own canaries are still caught from the in-memory registry
      const viaLocal = await replaysSeenBy(readOnly, own.access_token, '198.51.100.10');
      assert.ok(viaLocal.some((c) => c.value === jtiOf(own.access_token)));
    });

    it('budgets are isolated per IP: one exhausted attacker does not block another client', async () => {
      const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 4 });
      const kv = new FakeKv();
      const engine = new TarpitEngine(cfg, { canaryStore: kv });
      const portal = portalOf(cfg);
      for (let i = 0; i < 5; i++) await login(engine, portal.path, '203.0.113.30');
      assert.equal(kv.puts.length, 4);
      const victim = await login(engine, portal.path, '203.0.113.31');
      assert.equal(kv.puts.length, 8, 'second IP gets its own full budget');
      assert.ok(kv.puts.some((p) => (JSON.parse(p.value) as { issuedToIp: string }).issuedToIp === '203.0.113.31'));
      const otherIsolate = new TarpitEngine(cfg, { canaryStore: kv });
      assert.ok((await replaysSeenBy(otherIsolate, victim.access_token)).length > 0);
    });

    it('shares one budget across an IPv6 /64 but not across different /64s', async () => {
      const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 3 });
      const kv = new FakeKv();
      const engine = new TarpitEngine(cfg, { canaryStore: kv });
      const portal = portalOf(cfg);
      await login(engine, portal.path, '2001:db8:1:2::1');
      await login(engine, portal.path, '2001:db8:1:2::beef');
      assert.equal(kv.puts.length, 3, 'rotating inside a /64 does not refill the budget');
      await login(engine, portal.path, '2001:db8:1:3::1');
      assert.equal(kv.puts.length, 6);
    });

    it('rolls the window over on the minute boundary, not before', async () => {
      const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 2 });
      const kv = new FakeKv();
      const engine = new TarpitEngine(cfg, { canaryStore: kv });
      const portal = portalOf(cfg);
      const ip = '203.0.113.40';
      assert.equal(T0 % 60_000, 0, 'T0 sits on a minute boundary');
      await login(engine, portal.path, ip, T0);
      await login(engine, portal.path, ip, T0 + 30_000);
      assert.equal(kv.puts.length, 2);
      await login(engine, portal.path, ip, T0 + 59_999);
      assert.equal(kv.puts.length, 2, 'still the same minute');
      await login(engine, portal.path, ip, T0 + 60_000);
      assert.equal(kv.puts.length, 4, 'fresh budget in the next minute');
      await login(engine, portal.path, ip, T0 + 60_001);
      assert.equal(kv.puts.length, 4);
      await login(engine, portal.path, ip, T0 + 10 * 60_000);
      assert.equal(kv.puts.length, 6, 'budget also resets after a long gap');
    });

    it('keeps the tracking map bounded at 2000 IPs, evicting the oldest entry', async () => {
      const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 1 });
      const kv = new FakeKv();
      const engine = new TarpitEngine(cfg, { canaryStore: kv });
      const portal = portalOf(cfg);
      const tracked = (engine as unknown as { kvWritesByIp: Map<string, unknown> }).kvWritesByIp;
      const ipOf = (i: number) => `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
      for (let i = 0; i < 2001; i++) await login(engine, portal.path, ipOf(i));
      assert.equal(tracked.size, 2000);
      assert.equal(kv.puts.length, 2001);
      assert.equal(tracked.has(ipOf(0)), false, 'oldest IP evicted');
      assert.equal(tracked.has(ipOf(2000)), true);
      await login(engine, portal.path, ipOf(2000));
      assert.equal(kv.puts.length, 2001, 'a still-tracked IP stays capped');
      assert.equal(tracked.size, 2000);
    });

    it('does not spend budget on requests that emit nothing new, or without a KV store', async () => {
      const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 1 });
      const kv = new FakeKv();
      const engine = new TarpitEngine(cfg, { canaryStore: kv });
      const tracked = (engine as unknown as { kvWritesByIp: Map<string, unknown> }).kvWritesByIp;
      const envDecoy = envDecoyOf(cfg);
      await engine.handle(new Request(new URL(envDecoy.path, BASE), { method: 'HEAD' }), { nowMs: T0, remoteAddress: '203.0.113.41' });
      assert.equal(tracked.size, 0, 'HEAD emits no canaries');
      assert.equal(kv.puts.length, 0);

      const noStore = new TarpitEngine(cfg);
      await login(noStore, portalOf(cfg).path, '203.0.113.42');
      assert.equal((noStore as unknown as { kvWritesByIp: Map<string, unknown> }).kvWritesByIp.size, 0);
    });

    it('tolerates a failing KV while still charging the budget for attempted writes', async () => {
      let attempts = 0;
      const broken: KvNamespaceLike = {
        get: async () => null,
        put: async () => {
          attempts++;
          throw new Error('kv quota exceeded');
        },
      };
      const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 3 });
      const engine = new TarpitEngine(cfg, { canaryStore: broken });
      const portal = portalOf(cfg);
      for (let i = 0; i < 4; i++) await login(engine, portal.path, '203.0.113.43');
      assert.equal(attempts, 3);
    });

    it('sanitises out-of-range programmatic budgets at the engine boundary', async () => {
      for (const [raw, expected] of [
        [Number.NaN, 20],
        [-5, 0],
        [2.9, 2],
        [1e9, 1000],
      ] as const) {
        const cfg = kvCfg({ maxKvWritesPerIpPerMinute: raw });
        const kv = new FakeKv();
        const engine = new TarpitEngine(cfg, { canaryStore: kv });
        const portal = portalOf(cfg);
        for (let i = 0; i < 8; i++) await login(engine, portal.path, '203.0.113.44');
        if (expected <= 20) assert.equal(kv.puts.length, expected, String(raw));
        else assert.ok(kv.puts.length > 20, 'large budgets are not capped at the default');
      }
    });

    describe('review regressions: persistence tracking, /64 bucketing, eviction, grants', () => {
      const persisted = (engine: TarpitEngine) => (engine as unknown as { kvPersistedKeys: Set<string> }).kvPersistedKeys;
      const budgetMap = (engine: TarpitEngine) =>
        (engine as unknown as { kvWritesByIp: Map<string, { windowMin: number; count: number }> }).kvWritesByIp;
      const ipOf = (i: number) => `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
      const valueOf = (p: { value: string }) => (JSON.parse(p.value) as { value: string; issuedToIp: string });

      /** GETs every static decoy in the catalog and waits for the scheduled KV writes. */
      async function crawlStatic(engine: TarpitEngine, cfg: TarpitConfig, ip: string, nowMs = T0) {
        const waited: Promise<unknown>[] = [];
        for (const decoy of buildDecoyCatalog(cfg, T0).decoys) {
          const res = await engine.handle(new Request(new URL(decoy.path, BASE)), {
            nowMs,
            remoteAddress: ip,
            waitUntil: (p) => waited.push(p),
          });
          await res.response?.arrayBuffer();
        }
        await Promise.all(waited);
      }

      it('M1: an IP that burnt its budget on login canaries cannot suppress KV persistence of static decoy canaries', async () => {
        const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 60, maxConcurrentPerIp: 1000 });
        const portal = portalOf(cfg);

        // Control: how many static canaries a clean crawl persists
        const controlKv = new FakeKv();
        await crawlStatic(new TarpitEngine(cfg, { canaryStore: controlKv }), cfg, '198.51.100.70');
        const staticValues = new Set(controlKv.puts.map((p) => valueOf(p).value));
        assert.ok(staticValues.size >= 3, `expected several static canaries, got ${staticValues.size}`);
        assert.ok(staticValues.size <= 60, 'control crawl must fit inside one budget');

        const kv = new FakeKv();
        const engine = new TarpitEngine(cfg, { canaryStore: kv });
        const attacker = '203.0.113.70';
        for (let i = 0; i < 40; i++) await login(engine, portal.path, attacker);
        assert.equal(kv.puts.length, 60, 'attacker spent the whole budget on junk login canaries');

        await crawlStatic(engine, cfg, attacker);
        assert.equal(kv.puts.length, 60, 'the exhausted attacker itself still cannot write');
        const stillLocal = [...staticValues].filter((v) => persisted(engine).has(v));
        assert.deepEqual(stillLocal, [], 'over-budget canaries must not be recorded as persisted');

        // A different client served the same decoys DOES persist them
        const victim = '198.51.100.71';
        await crawlStatic(engine, cfg, victim);
        const afterVictim = kv.puts.slice(60).map(valueOf);
        assert.deepEqual(new Set(afterVictim.map((v) => v.value)), staticValues, 'every static canary reached KV');
        assert.ok(afterVictim.every((v) => v.issuedToIp === victim));

        // ...so another isolate now detects a replay of a harvested static canary
        const harvested = afterVictim.find((v) => /^[A-Za-z0-9_\-.]{16,}$/.test(v.value))!.value;
        const otherIsolate = new TarpitEngine(cfg, { canaryStore: kv });
        const seen = await replaysSeenBy(otherIsolate, harvested);
        assert.ok(seen.some((c) => c.value === harvested), 'cross-isolate replay of a static canary is detected');

        // ...and once persisted they are never written twice, by anyone
        const settled = kv.puts.length;
        await crawlStatic(engine, cfg, victim);
        await crawlStatic(engine, cfg, '198.51.100.72');
        assert.equal(kv.puts.length, settled);
      });

      it('M1: the exhausted IP itself persists the skipped canaries once its window rolls over', async () => {
        const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 60, maxConcurrentPerIp: 1000 });
        const kv = new FakeKv();
        const engine = new TarpitEngine(cfg, { canaryStore: kv });
        const ip = '203.0.113.73';
        for (let i = 0; i < 40; i++) await login(engine, portalOf(cfg).path, ip);
        await crawlStatic(engine, cfg, ip);
        assert.equal(kv.puts.length, 60);
        await crawlStatic(engine, cfg, ip, T0 + 60_000);
        assert.ok(kv.puts.length > 60, 'retry on re-emission in the next minute');
      });

      it('M1: a canary is only recorded as persisted when kv.put succeeds, and is retried after a failure', async () => {
        let failing = true;
        const attempts: string[] = [];
        const flaky: KvNamespaceLike = {
          get: async () => null,
          put: async (key) => {
            attempts.push(key);
            if (failing) throw new Error('kv unavailable');
          },
        };
        const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 1000, maxConcurrentPerIp: 1000 });
        const engine = new TarpitEngine(cfg, { canaryStore: flaky });

        await crawlStatic(engine, cfg, '198.51.100.74');
        const firstRound = attempts.length;
        assert.ok(firstRound > 0);
        assert.equal(persisted(engine).size, 0, 'failed puts leave nothing marked as persisted');

        failing = false;
        await crawlStatic(engine, cfg, '198.51.100.75');
        assert.equal(attempts.length, firstRound * 2, 'every failed canary is offered to KV again');
        assert.deepEqual(new Set(attempts.slice(firstRound)), new Set(attempts.slice(0, firstRound)));
        assert.equal(persisted(engine).size, firstRound);

        await crawlStatic(engine, cfg, '198.51.100.76');
        assert.equal(attempts.length, firstRound * 2, 'successful puts are not repeated');
      });

      it('M1: concurrent requests for the same decoy queue each canary once', async () => {
        const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 1000, maxConcurrentPerIp: 1000 });
        const kv = new FakeKv();
        const engine = new TarpitEngine(cfg, { canaryStore: kv });
        const waited: Promise<unknown>[] = [];
        const path = envDecoyOf(cfg).path;
        const results = await Promise.all(
          Array.from({ length: 6 }, (_, i) =>
            engine.handle(new Request(new URL(path, BASE)), {
              nowMs: T0,
              remoteAddress: `198.51.100.${80 + i}`,
              waitUntil: (p) => waited.push(p),
            }),
          ),
        );
        for (const r of results) await r.response!.arrayBuffer();
        await Promise.all(waited);
        const keys = kv.puts.map((p) => p.key);
        assert.ok(keys.length > 0);
        assert.equal(new Set(keys).size, keys.length, 'no canary is written to KV twice');
      });

      it('M1: the persisted-value set is bounded at 5000 entries (oldest forgotten first)', async () => {
        const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 1000 });
        const kv = new FakeKv();
        const engine = new TarpitEngine(cfg, { canaryStore: kv });
        const portal = portalOf(cfg);
        for (let i = 0; kv.puts.length <= 5000; i++) await login(engine, portal.path, ipOf(50_000 + (i % 500)));
        const set = persisted(engine);
        assert.equal(set.size, 5000);
        assert.equal(set.has(valueOf(kv.puts[0]!).value), false, 'oldest persisted value was evicted');
        assert.equal(set.has(valueOf(kv.puts.at(-1)!).value), true);
        assert.equal(set.has(valueOf(kv.puts.at(-5000)!).value), true);
      });

      it('M1: a canary resolved from KV counts as persisted and is not written back', async () => {
        const cfg = kvCfg({ maxConcurrentPerIp: 1000 });
        const kv = new FakeKv();
        const writer = new TarpitEngine(cfg, { canaryStore: kv });
        const { access_token } = await login(writer, portalOf(cfg).path, '203.0.113.77');
        const reader = new TarpitEngine(cfg, { canaryStore: kv });
        assert.ok((await replaysSeenBy(reader, access_token)).length > 0);
        assert.equal(persisted(reader).has(jtiOf(access_token)) || persisted(reader).has(access_token), true);
      });

      it('M2: getRateLimitKey expands "::" so every spelling of one /64 yields the same canonical bucket', () => {
        const bucket = 'v6:2001:0db8:0000:0000::/64';
        for (const ip of [
          '2001:db8::1:2:3:4',
          '2001:db8::5:6:7:8',
          '2001:db8::9:a:b:c',
          '2001:db8:0:0:d:e:f:1',
          '2001:0db8:0000:0000:0000:0000:0000:0001',
          '2001:DB8::1',
          '2001:db8::',
          '2001:db8:0::1',
          '2001:db8:0:0::',
        ]) {
          assert.equal(getRateLimitKey(ip), bucket, ip);
        }
        assert.equal(getRateLimitKey('::1'), 'v6:0000:0000:0000:0000::/64');
        assert.equal(getRateLimitKey('::'), 'v6:0000:0000:0000:0000::/64');
        assert.equal(getRateLimitKey('1::'), 'v6:0001:0000:0000:0000::/64');
        assert.equal(getRateLimitKey('fe80::a:b'), 'v6:fe80:0000:0000:0000::/64');
        assert.equal(getRateLimitKey('1:2:3:4:5:6:7:8'), 'v6:0001:0002:0003:0004::/64');
        // Neighbouring /64s stay distinct, including ones that differ only inside a compressed run
        assert.notEqual(getRateLimitKey('2001:db8:0:1::1'), bucket);
        assert.notEqual(getRateLimitKey('2001:db8::1:0:0:0:1'), bucket);
        assert.equal(getRateLimitKey('2001:db8::1:0:0:0:1'), 'v6:2001:0db8:0000:0001::/64');
        assert.notEqual(getRateLimitKey('2001:db9::1'), bucket);
        // IPv4 and non-addresses pass through untouched
        assert.equal(getRateLimitKey('203.0.113.9'), '203.0.113.9');
        assert.equal(getRateLimitKey('unknown'), 'unknown');
        // Malformed colon forms (never produced by extractClientIp) still get a stable, lowercased bucket
        assert.equal(getRateLimitKey('A:B:C'), 'v6:a:b:c::/64');
        assert.equal(getRateLimitKey('1::2::3'), getRateLimitKey('1::2::3'));
        assert.equal(getRateLimitKey('1:2:3:4:5:6:7:8:9'), 'v6:1:2:3:4::/64');
        assert.equal(getRateLimitKey('1:2:3:4:5:6:7::8'), 'v6:1:2:3:4::/64');
        assert.equal(getRateLimitKey('12345::1'), 'v6:12345::1::/64');
      });

      it('M2: compressed and uncompressed addresses in one /64 share a single KV write budget', async () => {
        const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 3 });
        const kv = new FakeKv();
        const engine = new TarpitEngine(cfg, { canaryStore: kv });
        const portal = portalOf(cfg);
        for (const ip of ['2001:db8::1:2:3:4', '2001:db8::5:6:7:8', '2001:db8::9:a:b:c', '2001:db8:0:0:d:e:f:1']) {
          await login(engine, portal.path, ip);
        }
        assert.equal(kv.puts.length, 3, 'four spellings of one /64 get one budget (was 4 buckets / 12 writes)');
        assert.deepEqual([...budgetMap(engine).keys()], ['v6:2001:0db8:0000:0000::/64']);
        await login(engine, portal.path, '2001:db8:0:1::1');
        assert.equal(kv.puts.length, 6, 'a different /64 has its own budget');
      });

      it('M2: compressed and uncompressed addresses in one /64 share one concurrency limit', async () => {
        const cfg = makeConfig({ baseTtfbMs: 10, dripDelayMs: 2000, dripChunks: 5, maxConcurrentPerIp: 2 });
        const engine = new TarpitEngine(cfg);
        const path = envDecoyOf(cfg).path;
        const get = (ip: string) => engine.handle(new Request(new URL(path, BASE)), { nowMs: T0, remoteAddress: ip });
        const a = await get('2001:db8::1:2:3:4');
        const b = await get('2001:db8:0:0:d:e:f:1');
        assert.deepEqual([a.response!.status, b.response!.status], [200, 200]);
        const c = await get('2001:db8::5:6:7:8');
        assert.equal(c.response!.status, 429, 'third stream from the same /64 hits the per-prefix cap');
        const other = await get('2001:db8:0:1::1');
        assert.equal(other.response!.status, 200, 'a neighbouring /64 is unaffected');
        for (const r of [a, b, other]) await r.response!.body!.cancel();
        assert.equal((engine as unknown as { totalActiveStreams: number }).totalActiveStreams, 0);
        assert.equal((engine as unknown as { activeStreamsByIp: Map<string, number> }).activeStreamsByIp.size, 0);
      });

      it('L2: an exhausted IP that keeps asking is refreshed, so 2000 other IPs cannot evict it into a fresh budget', async () => {
        const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 1 });
        const kv = new FakeKv();
        const engine = new TarpitEngine(cfg, { canaryStore: kv });
        const portal = portalOf(cfg);
        const tracked = budgetMap(engine);
        const spammer = '203.0.113.99';
        await login(engine, portal.path, spammer);
        for (let i = 0; i < 1999; i++) await login(engine, portal.path, ipOf(i));
        assert.equal(tracked.size, 2000);
        assert.equal(kv.puts.length, 2000);
        assert.equal(tracked.keys().next().value, spammer, 'spammer is the oldest entry before it is used again');

        await login(engine, portal.path, spammer);
        assert.equal(kv.puts.length, 2000, 'still exhausted');
        assert.equal(tracked.keys().next().value, ipOf(0), 'use moved the spammer to the tail');

        await login(engine, portal.path, ipOf(5000));
        assert.equal(tracked.size, 2000);
        assert.equal(tracked.has(spammer), true, 'the recently used exhausted entry survives eviction');
        assert.equal(tracked.has(ipOf(0)), false, 'the least recently used entry went instead');
        assert.equal(kv.puts.length, 2001);

        await login(engine, portal.path, spammer);
        assert.equal(kv.puts.length, 2001, 'same minute, same IP: the spent budget was not refilled');
        assert.deepEqual(tracked.get(spammer), { windowMin: Math.floor(T0 / 60_000), count: 1 });
      });

      it('L2: at capacity, expired-window entries are evicted before any active entry', async () => {
        const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 1 });
        const kv = new FakeKv();
        const engine = new TarpitEngine(cfg, { canaryStore: kv });
        const portal = portalOf(cfg);
        const tracked = budgetMap(engine);
        const NEXT = T0 + 60_000;
        const active = '203.0.113.98';
        // The active (current-minute) entry is deliberately the OLDEST in insertion order
        await login(engine, portal.path, active, NEXT);
        for (let i = 0; i < 1999; i++) await login(engine, portal.path, ipOf(i), T0);
        assert.equal(tracked.size, 2000);
        assert.equal(tracked.keys().next().value, active);

        await login(engine, portal.path, ipOf(6000), NEXT);
        assert.equal(tracked.has(active), true, 'active exhausted entry kept even though it was first in line');
        assert.equal(tracked.has(ipOf(0)), false);
        assert.deepEqual([...tracked.keys()], [active, ipOf(6000)], 'all expired-window entries were purged');

        const before = kv.puts.length;
        await login(engine, portal.path, active, NEXT + 1);
        assert.equal(kv.puts.length, before, 'the active IP is still capped for this minute');
      });

      it('L3: lowering the cap at runtime below what was already spent grants nothing (never a negative slice)', async () => {
        const cfg = kvCfg({ maxKvWritesPerIpPerMinute: 20 });
        const kv = new FakeKv();
        const engine = new TarpitEngine(cfg, { canaryStore: kv });
        const portal = portalOf(cfg);
        const ip = '203.0.113.97';
        for (let i = 0; i < 12; i++) await login(engine, portal.path, ip);
        assert.equal(kv.puts.length, 20);
        for (const lowered of [19, 5, 1]) {
          cfg.maxKvWritesPerIpPerMinute = lowered;
          await login(engine, portal.path, ip);
          assert.equal(kv.puts.length, 20, `cap lowered to ${lowered} must not write extra canaries`);
          assert.equal(budgetMap(engine).get(ip)!.count, 20, 'spent count is never decremented');
        }
        const grant = (engine as unknown as { reserveKvWrites(ip: string, wanted: number, nowMs: number): number })
          .reserveKvWrites.bind(engine);
        assert.equal(grant(ip, 4, T0), 0);
        assert.equal(grant(ip, 0, T0), 0);
        assert.equal(grant(ip, -3, T0), 0);
        cfg.maxKvWritesPerIpPerMinute = 22;
        assert.equal(grant(ip, 4, T0), 2, 'raising the cap again grants exactly the difference');
      });
    });

    it('parses MAX_KV_WRITES_PER_IP_PER_MIN bounded to 0..1000 with safe fallbacks', () => {
      const base = { TARPIT_SEED: 'env-parse-seed-kv-budget' };
      const parse = (v?: string) => configFromEnv({ ...base, MAX_KV_WRITES_PER_IP_PER_MIN: v }).maxKvWritesPerIpPerMinute;
      assert.equal(parse(undefined), 20);
      assert.equal(parse(''), 20);
      assert.equal(parse('abc'), 20);
      assert.equal(parse('0'), 0);
      assert.equal(parse('1'), 1);
      assert.equal(parse('5.9'), 5);
      assert.equal(parse('-3'), 0);
      assert.equal(parse('1000'), 1000);
      assert.equal(parse('1001'), 1000);
      assert.equal(parse('Infinity'), 20);
      assert.equal(clampKvWriteBudget(undefined), 20);
      assert.equal(clampKvWriteBudget(Number.NEGATIVE_INFINITY), 20);
      assert.equal(clampKvWriteBudget(-0.5), 0);
    });
  });

  describe('Feature 2: TARPIT_MODE=stealth (Silent Canary Mode)', () => {
    const base = { TARPIT_SEED: 'env-parse-seed-stealth-mode' };

    it('defaults to tarpit mode with the standard latency profile', () => {
      assert.equal(DEFAULT_CONFIG.tarpitMode, 'tarpit');
      const cfg = configFromEnv(base);
      assert.equal(cfg.tarpitMode, 'tarpit');
      assert.deepEqual([cfg.baseTtfbMs, cfg.dripDelayMs, cfg.dripChunks], [350, 180, 5]);
    });

    it('stealth defaults TTFB and drip delay to 0 and chunks to 1', () => {
      for (const raw of ['stealth', 'STEALTH', '  Stealth  ']) {
        const cfg = configFromEnv({ ...base, TARPIT_MODE: raw });
        assert.equal(cfg.tarpitMode, 'stealth', raw);
        assert.deepEqual([cfg.baseTtfbMs, cfg.dripDelayMs, cfg.dripChunks], [0, 0, 1], raw);
      }
    });

    it('unknown or empty TARPIT_MODE falls back to tarpit', () => {
      for (const raw of ['', '   ', 'silent', 'stealthy', 'tarpit']) {
        const cfg = configFromEnv({ ...base, TARPIT_MODE: raw });
        assert.equal(cfg.tarpitMode, 'tarpit', raw);
        assert.equal(cfg.baseTtfbMs, 350, raw);
      }
      assert.equal(parseTarpitMode(undefined), 'tarpit');
      assert.equal(parseTarpitMode('nope', 'stealth'), 'stealth');
    });

    it('explicit BASE_TTFB_MS / DRIP_DELAY_MS / DRIP_CHUNKS override the stealth defaults individually', () => {
      const ttfb = configFromEnv({ ...base, TARPIT_MODE: 'stealth', BASE_TTFB_MS: '40' });
      assert.deepEqual([ttfb.baseTtfbMs, ttfb.dripDelayMs, ttfb.dripChunks], [40, 0, 1]);
      const drip = configFromEnv({ ...base, TARPIT_MODE: 'stealth', DRIP_DELAY_MS: '15', DRIP_CHUNKS: '3' });
      assert.deepEqual([drip.baseTtfbMs, drip.dripDelayMs, drip.dripChunks], [0, 15, 3]);
      const blank = configFromEnv({ ...base, TARPIT_MODE: 'stealth', BASE_TTFB_MS: '', DRIP_DELAY_MS: 'abc' });
      assert.deepEqual([blank.baseTtfbMs, blank.dripDelayMs], [0, 0], 'blank/invalid values are not explicit overrides');
    });

    it('mergeConfig applies the same preset to programmatic config and respects explicit overrides', () => {
      assert.deepEqual(mergeConfig(), DEFAULT_CONFIG);
      assert.deepEqual(mergeConfig({}), DEFAULT_CONFIG);
      const stealth = mergeConfig({ seed: 's', tarpitMode: 'stealth' });
      assert.deepEqual([stealth.baseTtfbMs, stealth.dripDelayMs, stealth.dripChunks], [0, 0, 1]);
      assert.equal(stealth.seed, 's');
      assert.equal(stealth.decoysPerCategory, DEFAULT_CONFIG.decoysPerCategory);
      const tuned = mergeConfig({ tarpitMode: 'stealth', baseTtfbMs: 25, dripChunks: 4 });
      assert.deepEqual([tuned.baseTtfbMs, tuned.dripDelayMs, tuned.dripChunks], [25, 0, 4]);
      const loud = mergeConfig({ tarpitMode: 'tarpit', dripDelayMs: 7 });
      assert.deepEqual([loud.baseTtfbMs, loud.dripDelayMs, loud.dripChunks], [350, 7, 5]);
      // undefined keys never clobber defaults (or the stealth preset)
      const sparse = mergeConfig({ tarpitMode: 'stealth', baseTtfbMs: undefined, rotationWindowHours: undefined });
      assert.equal(sparse.baseTtfbMs, 0);
      assert.equal(sparse.rotationWindowHours, 24);
      assert.equal(mergeConfig({ maxKvWritesPerIpPerMinute: 99_999 }).maxKvWritesPerIpPerMinute, 1000);
      assert.equal(mergeConfig({ maxKvWritesPerIpPerMinute: -1 }).maxKvWritesPerIpPerMinute, 0);
      assert.equal(DEFAULT_CONFIG.baseTtfbMs, 350, 'mergeConfig never mutates DEFAULT_CONFIG');
    });

    it('serves GET, HEAD, labyrinth hops and logins with zero injected latency in a single chunk', async () => {
      const cfg = mergeConfig({ seed: 'stealth-engine-seed', tarpitMode: 'stealth' });
      const engine = new TarpitEngine(cfg);
      const envDecoy = envDecoyOf(cfg);
      const hop = findHop(cfg, (p) => !isSensitive(p));
      const started = Date.now();

      const get = await engine.handle(new Request(new URL(envDecoy.path, BASE)), { nowMs: T0, remoteAddress: '203.0.113.60' });
      assert.equal(get.event!.estimatedDripMs, 0);
      const reader = get.response!.body!.getReader();
      let chunks = 0;
      let bodyBytes = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks++;
        bodyBytes += value.length;
      }
      assert.equal(chunks, 1, 'stealth bodies are not drip-fed');

      const head = await engine.handle(new Request(new URL(envDecoy.path, BASE), { method: 'HEAD' }), {
        nowMs: T0,
        remoteAddress: '203.0.113.60',
      });
      assert.equal(head.event!.estimatedDripMs, 0);
      assert.equal(head.response!.status, 200);
      assert.equal(Number(head.response!.headers.get('content-length')), bodyBytes);
      assert.equal(Number(get.response!.headers.get('content-length')), bodyBytes);
      assert.equal((await head.response!.arrayBuffer()).byteLength, 0);

      // Deep labyrinth pages carry a depth multiplier in tarpit mode; stealth keeps them at zero too
      const deep = await engine.handle(new Request(withQuery(hop, 'page', '9')), { nowMs: T0, remoteAddress: '203.0.113.60' });
      assert.equal(deep.event!.category, 'labyrinth_hop');
      assert.equal(deep.event!.estimatedDripMs, 0);
      await deep.response!.arrayBuffer();

      const signin = await engine.handle(
        new Request(new URL(portalOf(cfg).path, BASE), { method: 'POST', body: LOGIN_BODY, headers: JSON_CT }),
        { nowMs: T0, remoteAddress: '203.0.113.60' },
      );
      assert.equal(signin.event!.estimatedDripMs, 0);
      await signin.response!.arrayBuffer();

      const miss = await engine.handle(new Request(`${BASE}/definitely/not/a/decoy`), { nowMs: T0 });
      assert.equal(miss.matched, false);
      assert.ok(Date.now() - started < 1500, 'five stealth requests finish at wire speed');
    });

    it('never answers 429 under a concurrency burst (no throttling means no slot starvation tell)', async () => {
      const cfg = mergeConfig({ seed: 'stealth-burst-seed', tarpitMode: 'stealth', maxConcurrentPerIp: 1 });
      const engine = new TarpitEngine(cfg);
      const envDecoy = envDecoyOf(cfg);
      const results = await Promise.all(
        Array.from({ length: 12 }, () =>
          engine.handle(new Request(new URL(envDecoy.path, BASE)), { nowMs: T0, remoteAddress: '203.0.113.61' }),
        ),
      );
      assert.deepEqual([...new Set(results.map((r) => r.response!.status))], [200]);
    });

    it('keeps canary replay detection, KV persistence, auth gating and signed CSRF fully active', async () => {
      const cfg = mergeConfig({ seed: 'stealth-detect-seed', tarpitMode: 'stealth', dashboardToken: 'soc-tok' });
      const kv = new FakeKv();
      const engine = new TarpitEngine(cfg, { canaryStore: kv });
      const portal = portalOf(cfg);

      const { access_token, session_id } = await login(engine, portal.path, '203.0.113.62');
      assert.ok(kv.puts.some((p) => (JSON.parse(p.value) as { value: string }).value === session_id));

      const hop = findHop(cfg, (p) => !isSensitive(p));
      const replay = await engine.handle(
        new Request(new URL(hop, BASE), { headers: { Authorization: `Bearer ${access_token}` } }),
        { nowMs: T0 + 1000, remoteAddress: '198.51.100.62' },
      );
      assert.ok(replay.event!.canaryReplays.some((c) => c.originallyIssuedToIp === '203.0.113.62'));
      assert.equal(replay.event!.severity, 'critical');
      assert.equal(replay.event!.estimatedDripMs, 0, 'replays are flagged, not slowed, in stealth mode');
      const page = (await replay.response!.json()) as { items: unknown[]; next_url: string | null };
      assert.ok(page.items.length > 0 && page.next_url, 'labyrinth still paginates');

      const gated = await engine.handle(new Request(new URL(findHop(cfg, isSensitive), BASE)), { nowMs: T0 });
      assert.equal(gated.response!.status, 401);

      const noCsrf = await engine.handle(
        new Request(new URL(portal.path, BASE), {
          method: 'POST',
          body: 'email=a%40b.test&password=pw',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
        }),
        { nowMs: T0 },
      );
      assert.equal(noCsrf.response!.status, 403);

      // A second isolate sharing KV still recognises the canary, and the SIEM feed still records hits
      const otherIsolate = new TarpitEngine(cfg, { canaryStore: kv });
      assert.ok((await replaysSeenBy(otherIsolate, access_token)).length > 0);
      assert.ok((await feedEvents(engine)).some((e) => e.severity === 'critical'));
    });

    it('M4: explicit latency in stealth mode is honoured for GET, and HEAD_MATCH_TTFB follows baseTtfbMs, not the mode label', async () => {
      // Built both through mergeConfig and by plain spread (the path production embedders use)
      for (const cfg of [
        mergeConfig({ seed: 'stealth-explicit-seed', tarpitMode: 'stealth', baseTtfbMs: 30, headMatchTtfb: true }),
        { ...DEFAULT_CONFIG, seed: 'stealth-spread-seed', tarpitMode: 'stealth' as const, baseTtfbMs: 30, dripDelayMs: 0, headMatchTtfb: true },
      ]) {
        const engine = new TarpitEngine(cfg);
        const envDecoy = envDecoyOf(cfg);
        const get = await engine.handle(new Request(new URL(envDecoy.path, BASE)), { nowMs: T0 });
        await get.response!.arrayBuffer();
        assert.ok(get.event!.estimatedDripMs >= 21 && get.event!.estimatedDripMs <= 39);
        const head = await engine.handle(new Request(new URL(envDecoy.path, BASE), { method: 'HEAD' }), { nowMs: T0 });
        assert.equal(head.response!.status, 200);
        assert.ok(
          head.event!.estimatedDripMs >= 21 && head.event!.estimatedDripMs <= 39,
          `stealth HEAD must match the GET TTFB, got ${head.event!.estimatedDripMs}`,
        );
      }
    });

    it('M4: stealth without HEAD_MATCH_TTFB, or with zero TTFB, never delays HEAD', async () => {
      const optedOut = makeConfig({ tarpitMode: 'stealth', baseTtfbMs: 30, headMatchTtfb: false });
      const h1 = await new TarpitEngine(optedOut).handle(
        new Request(new URL(envDecoyOf(optedOut).path, BASE), { method: 'HEAD' }),
        { nowMs: T0 },
      );
      assert.equal(h1.event!.estimatedDripMs, 0);
      const preset = mergeConfig({ seed: 'stealth-preset-seed', tarpitMode: 'stealth', headMatchTtfb: true });
      const h2 = await new TarpitEngine(preset).handle(
        new Request(new URL(envDecoyOf(preset).path, BASE), { method: 'HEAD' }),
        { nowMs: T0 },
      );
      assert.equal(h2.event!.estimatedDripMs, 0);
      assert.equal(h2.response!.status, 200);
    });

    it('Cloudflare adapter honours TARPIT_MODE=stealth from env', async () => {
      const env = { TARPIT_SEED: 'cf-stealth-mode-seed', TARPIT_MODE: 'stealth' };
      const cfg = configFromEnv(env);
      const envDecoy = buildDecoyCatalog(cfg).decoys.find((d) => d.category === 'env_config')!;
      const logged: string[] = [];
      const origLog = console.log;
      console.log = (msg?: unknown) => void logged.push(String(msg));
      const started = Date.now();
      try {
        const res = await cloudflareWorker.fetch(new Request(`${BASE}${envDecoy.path}`), env, { waitUntil: () => {} });
        assert.equal(res.status, 200);
        assert.ok((await res.text()).length > 0);
      } finally {
        console.log = origLog;
      }
      // Tarpit mode would spend >= 245 ms TTFB plus >= 430 ms of drip on this request
      assert.ok(Date.now() - started < 500);
      const event = logged.map((l) => JSON.parse(l) as TarpitEvent).find((e) => e.path === envDecoy.path);
      assert.ok(event);
      assert.equal(event.estimatedDripMs, 0);
    });
  });

  describe('Feature 3: optional HEAD TTFB parity (HEAD_MATCH_TTFB)', () => {
    const TTFB = 200;
    const MIN_TTFB = Math.floor(TTFB * 0.7);
    const MAX_TTFB = Math.ceil(TTFB * 1.3);
    const slowCfg = (overrides: Partial<TarpitConfig> = {}) => makeConfig({ baseTtfbMs: TTFB, ...overrides });
    const activeSlots = (engine: TarpitEngine) =>
      (engine as unknown as { totalActiveStreams: number }).totalActiveStreams;

    async function timedHead(engine: TarpitEngine, path: string, ip = '203.0.113.90', init: RequestInit = {}) {
      const started = Date.now();
      const result = await engine.handle(new Request(new URL(path, BASE), { method: 'HEAD', ...init }), {
        nowMs: T0,
        remoteAddress: ip,
      });
      return { result, elapsed: Date.now() - started };
    }

    it('is off by default: HEAD answers immediately even when GET is throttled', async () => {
      assert.equal(DEFAULT_CONFIG.headMatchTtfb, false);
      const cfg = slowCfg();
      const engine = new TarpitEngine(cfg);
      const { result, elapsed } = await timedHead(engine, envDecoyOf(cfg).path);
      assert.equal(result.response!.status, 200);
      assert.equal(result.event!.estimatedDripMs, 0);
      assert.ok(elapsed < MIN_TTFB - 20, `HEAD took ${elapsed} ms`);
    });

    it('when enabled, HEAD waits the same jittered TTFB as GET with zero body bytes and exact Content-Length', async () => {
      const cfg = slowCfg({ headMatchTtfb: true });
      const engine = new TarpitEngine(cfg);
      const envDecoy = envDecoyOf(cfg);

      const get = await engine.handle(new Request(new URL(envDecoy.path, BASE)), { nowMs: T0, remoteAddress: '203.0.113.90' });
      const getBytes = new Uint8Array(await get.response!.arrayBuffer()).length;
      assert.ok(get.event!.estimatedDripMs >= MIN_TTFB && get.event!.estimatedDripMs <= MAX_TTFB);

      const { result, elapsed } = await timedHead(engine, envDecoy.path);
      assert.equal(result.response!.status, 200);
      assert.ok(elapsed >= MIN_TTFB - 5, `HEAD returned after only ${elapsed} ms`);
      assert.ok(result.event!.estimatedDripMs >= MIN_TTFB && result.event!.estimatedDripMs <= MAX_TTFB);
      assert.equal(result.response!.body, null);
      assert.equal((await result.response!.arrayBuffer()).byteLength, 0);
      assert.equal(Number(result.response!.headers.get('content-length')), getBytes);
      assert.equal(result.response!.headers.get('content-type'), get.response!.headers.get('content-type'));
      assert.equal(result.event!.estimatedBytesServed, 0);
      assert.equal(result.event!.estimatedTokensBurned, 0);
      assert.equal(activeSlots(engine), 0, 'HEAD releases its concurrency slot after the delay');
    });

    it('keeps Content-Length parity on gzip decoys and per-request CSRF pages when delayed', async () => {
      const cfg = makeConfig({ baseTtfbMs: 5, headMatchTtfb: true });
      const engine = new TarpitEngine(cfg);
      const catalog = buildDecoyCatalog(cfg, T0);
      const targets = [
        catalog.decoys.find((d) => d.category === 'admin_portal')!,
        ...catalog.decoys.filter((d) => d.path.toLowerCase().endsWith('.gz')).slice(0, 2),
      ];
      for (const decoy of targets) {
        const get = await engine.handle(new Request(new URL(decoy.path, BASE)), { nowMs: T0 });
        const getBytes = new Uint8Array(await get.response!.arrayBuffer()).length;
        const head = await engine.handle(new Request(new URL(decoy.path, BASE), { method: 'HEAD' }), { nowMs: T0 });
        assert.equal(Number(head.response!.headers.get('content-length')), getBytes, decoy.path);
        assert.equal((await head.response!.arrayBuffer()).byteLength, 0);
      }
    });

    it('does not delay HEAD before throttleAfterHits, then matches GET from that hit onwards', async () => {
      const cfg = slowCfg({ headMatchTtfb: true, throttleAfterHits: 3 });
      const engine = new TarpitEngine(cfg);
      const path = envDecoyOf(cfg).path;
      const ip = '203.0.113.91';
      const first = await timedHead(engine, path, ip);
      const second = await timedHead(engine, path, ip);
      assert.equal(first.result.event!.estimatedDripMs, 0);
      assert.equal(second.result.event!.estimatedDripMs, 0);
      assert.ok(first.elapsed + second.elapsed < MIN_TTFB, 'warm-up HEADs are fast');
      const third = await timedHead(engine, path, ip);
      assert.ok(third.result.event!.estimatedDripMs >= MIN_TTFB, 'hit #3 reaches throttleAfterHits');
      assert.ok(third.elapsed >= MIN_TTFB - 5);
    });

    it('never delays an auth-gated 401 HEAD, and keeps its Content-Length parity', async () => {
      const cfg = slowCfg({ headMatchTtfb: true, authGateLabyrinth: true });
      const engine = new TarpitEngine(cfg);
      const hop = findHop(cfg, isSensitive);
      const { result, elapsed } = await timedHead(engine, hop);
      assert.equal(result.response!.status, 401);
      assert.equal(result.event!.estimatedDripMs, 0);
      assert.ok(elapsed < MIN_TTFB - 20, `401 HEAD took ${elapsed} ms`);
      assert.equal(result.response!.headers.get('www-authenticate'), 'Bearer realm="api"');
      const body = JSON.stringify({ error: 'unauthorized', message: 'Valid bearer token or API key required.' });
      assert.equal(Number(result.response!.headers.get('content-length')), body.length);
      assert.equal((await result.response!.arrayBuffer()).byteLength, 0);
    });

    it('applies the labyrinth depth multiplier to an authenticated HEAD exactly like GET', async () => {
      const cfg = makeConfig({ baseTtfbMs: 40, headMatchTtfb: true });
      const engine = new TarpitEngine(cfg);
      const hop = withQuery(findHop(cfg, (p) => !isSensitive(p)), 'page', '9'); // multiplier 3x
      const head = await engine.handle(new Request(hop, { method: 'HEAD' }), { nowMs: T0 });
      assert.equal(head.response!.status, 200);
      assert.ok(head.event!.estimatedDripMs >= Math.floor(40 * 3 * 0.7));
      assert.ok(head.event!.estimatedDripMs <= Math.ceil(40 * 3 * 1.3));
    });

    it('is a no-op when baseTtfbMs is 0, and never adds drip delay to HEAD', async () => {
      const zero = makeConfig({ baseTtfbMs: 0, dripDelayMs: 50, dripChunks: 5, headMatchTtfb: true });
      const e1 = new TarpitEngine(zero);
      const r1 = await timedHead(e1, envDecoyOf(zero).path);
      assert.equal(r1.result.event!.estimatedDripMs, 0);
      assert.equal(r1.result.response!.status, 200);

      const both = makeConfig({ baseTtfbMs: 20, dripDelayMs: 400, dripChunks: 5, headMatchTtfb: true });
      const e2 = new TarpitEngine(both);
      const r2 = await timedHead(e2, envDecoyOf(both).path);
      assert.ok(r2.result.event!.estimatedDripMs <= 26, 'only TTFB counts for HEAD, never chunk drip');
      assert.ok(r2.elapsed < 400);
    });

    it('aborting mid-delay returns 499 promptly and frees the concurrency slot', async () => {
      const cfg = makeConfig({ baseTtfbMs: 5000, headMatchTtfb: true, maxConcurrentPerIp: 1 });
      const engine = new TarpitEngine(cfg);
      const path = envDecoyOf(cfg).path;
      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort(), 25);
      const { result, elapsed } = await timedHead(engine, path, '203.0.113.92', { signal: ac.signal });
      clearTimeout(timer);
      assert.equal(result.matched, true);
      assert.equal(result.response!.status, 499);
      assert.equal((await result.response!.arrayBuffer()).byteLength, 0);
      assert.ok(elapsed < 1500, `abort took ${elapsed} ms`);
      assert.ok(result.event!.estimatedDripMs >= 3500, 'event still records the intended delay');
      assert.equal(activeSlots(engine), 0);

      // An already-aborted signal short-circuits without sleeping
      const pre = new AbortController();
      pre.abort();
      const second = await timedHead(engine, path, '203.0.113.92', { signal: pre.signal });
      assert.equal(second.result.response!.status, 499);
      assert.ok(second.elapsed < 500);
      assert.equal(activeSlots(engine), 0);
    });

    it('caps the HEAD delay at 10 s even when baseTtfbMs is far larger', async () => {
      const cfg = makeConfig({ baseTtfbMs: 120_000, headMatchTtfb: true });
      const engine = new TarpitEngine(cfg);
      const path = envDecoyOf(cfg).path;
      const pre = new AbortController();
      pre.abort();
      const head = await timedHead(engine, path, '203.0.113.93', { signal: pre.signal });
      assert.equal(head.result.event!.estimatedDripMs, 10_000);
      const get = await engine.handle(new Request(new URL(path, BASE), { signal: pre.signal }), { nowMs: T0 });
      assert.ok(get.event!.estimatedDripMs >= 84_000, 'GET delay is not capped by the HEAD limit');
      assert.equal(get.response!.status, 499);
    });

    it('under a saturated per-IP concurrency cap, matched HEAD gets the same header-only 429 as GET', async () => {
      const hold = { baseTtfbMs: 10, dripDelayMs: 2000, dripChunks: 5, maxConcurrentPerIp: 1 };
      const ip = '203.0.113.94';
      const limitBody = JSON.stringify({ error: 'too_many_requests', retry_after: 5 });

      const matched = makeConfig({ ...hold, headMatchTtfb: true });
      const e1 = new TarpitEngine(matched);
      const path1 = envDecoyOf(matched).path;
      const held1 = await e1.handle(new Request(new URL(path1, BASE)), { nowMs: T0, remoteAddress: ip });
      assert.equal(held1.response!.status, 200);
      assert.equal(activeSlots(e1), 1, 'drip stream is holding the only slot');
      const head1 = await timedHead(e1, path1, ip);
      assert.equal(head1.result.response!.status, 429);
      assert.equal(head1.result.response!.headers.get('retry-after'), '5');
      assert.equal(Number(head1.result.response!.headers.get('content-length')), limitBody.length);
      assert.equal((await head1.result.response!.arrayBuffer()).byteLength, 0);
      const get429 = await e1.handle(new Request(new URL(path1, BASE)), { nowMs: T0, remoteAddress: ip });
      assert.equal(get429.response!.status, 429);
      assert.equal(await get429.response!.text(), limitBody);
      await held1.response!.body!.cancel();
      assert.equal(activeSlots(e1), 0);

      // Default (headMatchTtfb off) keeps the historical behaviour: HEAD is never rate-limited
      const plain = makeConfig(hold);
      const e2 = new TarpitEngine(plain);
      const path2 = envDecoyOf(plain).path;
      const held2 = await e2.handle(new Request(new URL(path2, BASE)), { nowMs: T0, remoteAddress: ip });
      const head2 = await timedHead(e2, path2, ip);
      assert.equal(head2.result.response!.status, 200);
      await held2.response!.body!.cancel();
    });

    it('L1: with baseTtfbMs=0 and drip only, a saturated IP gets 429 for HEAD exactly like GET', async () => {
      const limitBody = JSON.stringify({ error: 'too_many_requests', retry_after: 5 });
      const ip = '203.0.113.95';
      for (const tarpitMode of ['tarpit', 'stealth'] as const) {
        const cfg = makeConfig({ tarpitMode, baseTtfbMs: 0, dripDelayMs: 2000, dripChunks: 5, maxConcurrentPerIp: 1, headMatchTtfb: true });
        const engine = new TarpitEngine(cfg);
        const path = envDecoyOf(cfg).path;
        const held = await engine.handle(new Request(new URL(path, BASE)), { nowMs: T0, remoteAddress: ip });
        assert.equal(held.response!.status, 200);
        const get = await engine.handle(new Request(new URL(path, BASE)), { nowMs: T0, remoteAddress: ip });
        const head = await timedHead(engine, path, ip);
        assert.equal(get.response!.status, 429, tarpitMode);
        assert.equal(head.result.response!.status, 429, `${tarpitMode}: HEAD must not be an instant-200 probe`);
        assert.equal(head.result.response!.headers.get('retry-after'), '5');
        assert.equal(Number(head.result.response!.headers.get('content-length')), limitBody.length);
        assert.equal((await head.result.response!.arrayBuffer()).byteLength, 0);
        assert.equal(head.result.event!.estimatedDripMs, 0);
        await held.response!.body!.cancel();
        assert.equal(activeSlots(engine), 0);
        // Once the slot is free, HEAD is a plain undelayed 200 again
        const free = await timedHead(engine, path, ip);
        assert.equal(free.result.response!.status, 200);
        assert.equal(free.result.event!.estimatedDripMs, 0);
      }
    });

    it('L1: on an auth-gated hop at the cap, HEAD and GET both answer 429 (not 401 vs 429)', async () => {
      const hold = { baseTtfbMs: 10, dripDelayMs: 2000, dripChunks: 5, maxConcurrentPerIp: 1, authGateLabyrinth: true };
      const ip = '203.0.113.96';
      const cfg = makeConfig({ ...hold, headMatchTtfb: true });
      const engine = new TarpitEngine(cfg);
      const hop = findHop(cfg, isSensitive);

      // Below the cap the gated hop is a fast 401 for both methods
      const open401 = await timedHead(engine, hop, ip);
      assert.equal(open401.result.response!.status, 401);
      assert.equal(open401.result.event!.estimatedDripMs, 0);

      const held = await engine.handle(new Request(new URL(envDecoyOf(cfg).path, BASE)), { nowMs: T0, remoteAddress: ip });
      assert.equal(held.response!.status, 200);
      assert.equal(activeSlots(engine), 1);
      const get = await engine.handle(new Request(new URL(hop, BASE)), { nowMs: T0, remoteAddress: ip });
      const head = await timedHead(engine, hop, ip);
      assert.equal(get.response!.status, 429);
      assert.equal(head.result.response!.status, 429, 'HEAD status must match GET on a gated hop at the cap');
      assert.equal(head.result.response!.headers.get('www-authenticate'), null);
      assert.equal((await head.result.response!.arrayBuffer()).byteLength, 0);
      await held.response!.body!.cancel();
      assert.equal(activeSlots(engine), 0);

      // Without the opt-in, HEAD keeps its historical never-rate-limited behaviour
      const plain = makeConfig(hold);
      const e2 = new TarpitEngine(plain);
      const held2 = await e2.handle(new Request(new URL(envDecoyOf(plain).path, BASE)), { nowMs: T0, remoteAddress: ip });
      const head2 = await timedHead(e2, findHop(plain, isSensitive), ip);
      assert.equal(head2.result.response!.status, 401);
      await held2.response!.body!.cancel();
    });

    it('L1: no 429 for HEAD when nothing is throttled (baseTtfbMs=0 and dripDelayMs=0), even with the opt-in', async () => {
      const cfg = makeConfig({ baseTtfbMs: 0, dripDelayMs: 0, maxConcurrentPerIp: 1, headMatchTtfb: true });
      const engine = new TarpitEngine(cfg);
      const path = envDecoyOf(cfg).path;
      const results = await Promise.all(Array.from({ length: 8 }, () => timedHead(engine, path, '203.0.113.89')));
      assert.deepEqual([...new Set(results.map((r) => r.result.response!.status))], [200]);
      assert.equal(activeSlots(engine), 0);
    });

    it('concurrent HEADs respect the global cap: exactly cap succeed, the rest get 429, and every slot is returned', async () => {
      const cfg = makeConfig({ baseTtfbMs: 120, headMatchTtfb: true, maxGlobalConcurrentStreams: 3, maxConcurrentPerIp: 100 });
      const engine = new TarpitEngine(cfg);
      const path = envDecoyOf(cfg).path;
      const tick = () => new Promise((r) => setImmediate(r));
      let peak = 0;
      const pending = Array.from({ length: 8 }, (_, i) =>
        timedHead(engine, path, `198.51.100.${100 + i}`).then((r) => {
          peak = Math.max(peak, activeSlots(engine));
          return r;
        }),
      );
      const results = await Promise.all(pending);
      assert.ok(peak <= 3, `global cap exceeded: ${peak} slots in use`);
      const statuses = results.map((r) => r.result.response!.status);
      assert.equal(statuses.filter((s) => s === 200).length, 3);
      assert.equal(statuses.filter((s) => s === 429).length, 5);
      assert.deepEqual(statuses.slice(0, 3), [200, 200, 200], 'first arrivals hold the slots');
      for (const r of results) {
        const delayed = r.result.response!.status === 200;
        assert.equal(r.result.event!.estimatedDripMs >= 84, delayed, 'only slot holders sleep');
        assert.equal((await r.result.response!.arrayBuffer()).byteLength, 0);
      }
      assert.equal(activeSlots(engine), 0);
      assert.equal((engine as unknown as { activeStreamsByIp: Map<string, number> }).activeStreamsByIp.size, 0);

      // The cap is reusable: a second wave behaves identically, and aborted holders free their slots too
      const ac = new AbortController();
      const wave = Array.from({ length: 5 }, (_, i) =>
        timedHead(engine, path, `198.51.100.${120 + i}`, { signal: ac.signal }),
      );
      for (let i = 0; i < 1000 && activeSlots(engine) < 3; i++) await tick();
      assert.equal(activeSlots(engine), 3, 'three HEADs are parked in the TTFB sleep holding every global slot');
      ac.abort();
      const waveStatuses = (await Promise.all(wave)).map((r) => r.result.response!.status);
      assert.deepEqual(waveStatuses, [499, 499, 499, 429, 429]);
      assert.equal(activeSlots(engine), 0);
    });

    it('real sockets: HEADs destroyed mid-sleep through createTarpitServer release their slots', async () => {
      const MIN_SLEEP = 3500; // 5000 ms * 0.7 jitter floor
      // The server runs on the real clock, so take the decoy path from the live window and switch off
      // post-attack epoch rotation (it would retire the path mid-test once the burst turns critical)
      const cfg = makeConfig({ baseTtfbMs: 5000, headMatchTtfb: true, maxConcurrentPerIp: 2, epochRefreshCooldownMin: 0 });
      const path = buildDecoyCatalog(cfg, Date.now()).decoys.find((d) => d.category === 'env_config')!.path;
      const events: TarpitEvent[] = [];
      const server = createTarpitServer(cfg, { onEvent: (e) => events.push(e) });
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const { port } = server.address() as AddressInfo;
      const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
      const until = async (cond: () => boolean, label: string) => {
        for (let i = 0; i < 400; i++) {
          if (cond()) return;
          await sleep(10);
        }
        assert.fail(`timed out waiting for ${label}`);
      };
      /** Opens a raw TCP connection and sends one HEAD; collects whatever the server writes back. */
      const rawHead = () => {
        const sock = net.connect({ host: '127.0.0.1', port });
        const conn = { sock, data: '', closed: false };
        sock.setEncoding('latin1');
        sock.on('data', (d: string) => (conn.data += d));
        sock.on('close', () => (conn.closed = true));
        sock.on('error', () => {});
        sock.write(`HEAD ${path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`);
        return conn;
      };

      const started = Date.now();
      try {
        // Two HEADs take both per-IP slots and park in the TTFB sleep
        const a = rawHead();
        const b = rawHead();
        await until(() => events.length === 2, 'two sleeping HEADs');
        assert.ok(events.every((e) => e.method === 'HEAD' && e.estimatedDripMs >= MIN_SLEEP));
        assert.equal(a.data + b.data, '', 'nothing is written while HEAD is sleeping');

        // Saturated: a third HEAD is answered 429 over the wire, headers only
        const limited = rawHead();
        await until(() => limited.closed, 'the 429 response');
        assert.match(limited.data, /^HTTP\/1\.1 429 /);
        assert.match(limited.data, /\r\nretry-after: 5\r\n/i);
        assert.equal(limited.data.split('\r\n\r\n')[1], '', 'HEAD 429 carries no body');
        assert.equal(events.length, 3);
        assert.equal(events[2]!.estimatedDripMs, 0);

        // Kill both sleepers mid-sleep; the adapter's res "close" -> abort wiring must free both slots
        a.sock.destroy();
        b.sock.destroy();
        const granted: typeof a[] = [];
        for (let attempt = 0; attempt < 100 && granted.length < 2; attempt++) {
          const before = events.length;
          const probe = rawHead();
          await until(() => events.length > before, 'probe HEAD event');
          if (events.at(-1)!.estimatedDripMs >= MIN_SLEEP) {
            granted.push(probe); // got a slot and is now sleeping
          } else {
            await until(() => probe.closed, 'probe 429'); // still saturated: 429, retry shortly
            assert.match(probe.data, /^HTTP\/1\.1 429 /);
            await sleep(10);
          }
        }
        assert.equal(granted.length, 2, 'both slots came back after the sockets were destroyed');
        assert.ok(
          Date.now() - started < MIN_SLEEP - 500,
          'slots were freed by the abort, not by the sleep running out',
        );
        assert.equal(granted[0]!.data + granted[1]!.data, '');
        assert.equal(a.data + b.data, '', 'aborted HEADs never received a response');

        // And the cap is intact again: with both slots re-taken, the next HEAD is limited
        const again = rawHead();
        await until(() => again.closed, 'second 429');
        assert.match(again.data, /^HTTP\/1\.1 429 /);
        for (const g of granted) g.sock.destroy();
      } finally {
        server.closeAllConnections();
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    });

    it('real sockets: a matched HEAD that runs to completion returns GET-identical headers and no body', async () => {
      const cfg = makeConfig({ baseTtfbMs: 60, headMatchTtfb: true, epochRefreshCooldownMin: 0 });
      const path = buildDecoyCatalog(cfg, Date.now()).decoys.find((d) => d.category === 'env_config')!.path;
      const events: TarpitEvent[] = [];
      const server = createTarpitServer(cfg, { onEvent: (e) => events.push(e) });
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const { port } = server.address() as AddressInfo;
      try {
        const url = `http://127.0.0.1:${port}${path}`;
        const startedHead = Date.now();
        const head = await fetch(url, { method: 'HEAD' });
        const headMs = Date.now() - startedHead;
        const get = await fetch(url);
        const body = new Uint8Array(await get.arrayBuffer());
        assert.equal(head.status, 200);
        assert.equal(get.status, 200);
        assert.equal((await head.arrayBuffer()).byteLength, 0);
        assert.equal(Number(head.headers.get('content-length')), body.length);
        assert.equal(head.headers.get('content-type'), get.headers.get('content-type'));
        assert.ok(headMs >= 42 - 5, `HEAD answered after only ${headMs} ms`);
        assert.deepEqual(events.map((e) => e.method), ['HEAD', 'GET']);
        assert.ok(events.every((e) => e.estimatedDripMs >= 42 && e.estimatedDripMs <= 78));
      } finally {
        server.closeAllConnections();
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    });

    it('parses HEAD_MATCH_TTFB from env with a safe false fallback', () => {
      const base = { TARPIT_SEED: 'env-parse-seed-head-match' };
      const parse = (v?: string) => configFromEnv({ ...base, HEAD_MATCH_TTFB: v }).headMatchTtfb;
      assert.equal(parse(undefined), false);
      assert.equal(parse(''), false);
      assert.equal(parse('garbage'), false);
      assert.equal(parse('false'), false);
      for (const truthy of ['true', 'TRUE', '1', 'on', 'yes']) assert.equal(parse(truthy), true, truthy);
    });
  });

  describe('Config doctor: mode, HEAD parity and KV budget reporting', () => {
    const good = { TARPIT_SEED: 'doctor-seed-0123456789abcdef-xyz', DASHBOARD_TOKEN: 'doctor-dashboard-token-0123456789' };
    const check = (env: Record<string, string>, id: string) =>
      runConfigDoctor({ ...good, ...env }, '22.18.0').checks.find((c) => c.id === id);

    it('reports tarpit mode by default', () => {
      const c = check({}, 'tarpit_mode')!;
      assert.equal(c.status, 'pass');
      assert.match(c.message, /TARPIT_MODE="tarpit"/);
      assert.match(c.message, /HEAD answers immediately/);
      assert.equal(check({}, 'kv_write_budget'), undefined, 'no KV budget row unless it is set');
    });

    it('reports stealth mode (case-insensitive) as Silent Canary Mode', () => {
      for (const raw of ['stealth', ' STEALTH ']) {
        const c = check({ TARPIT_MODE: raw }, 'tarpit_mode')!;
        assert.equal(c.status, 'pass');
        assert.match(c.message, /TARPIT_MODE="stealth"/);
        assert.match(c.message, /Silent Canary Mode/);
      }
      const report = runConfigDoctor({ ...good, TARPIT_MODE: 'stealth' }, '22.18.0');
      assert.equal(report.ok, true);
      assert.equal(report.checks.some((c) => c.id === 'stealth_latency' || c.id === 'head_match_ttfb'), false);
    });

    it('reports HEAD parity in tarpit mode', () => {
      assert.match(check({ HEAD_MATCH_TTFB: 'true' }, 'tarpit_mode')!.message, /HEAD matches GET TTFB/);
      assert.match(check({ HEAD_MATCH_TTFB: 'false' }, 'tarpit_mode')!.message, /HEAD answers immediately/);
    });

    it('warns when stealth is defeated by explicit latency or paired with an inert HEAD_MATCH_TTFB', () => {
      const both = check({ TARPIT_MODE: 'stealth', BASE_TTFB_MS: '350', DRIP_DELAY_MS: '180' }, 'stealth_latency')!;
      assert.equal(both.status, 'warn');
      assert.match(both.message, /BASE_TTFB_MS and DRIP_DELAY_MS/);
      assert.ok(both.fix);
      assert.match(check({ TARPIT_MODE: 'stealth', DRIP_DELAY_MS: '5' }, 'stealth_latency')!.message, /but DRIP_DELAY_MS is set/);
      assert.equal(check({ TARPIT_MODE: 'stealth', BASE_TTFB_MS: '0', DRIP_DELAY_MS: '' }, 'stealth_latency'), undefined);
      assert.equal(check({ TARPIT_MODE: 'stealth', HEAD_MATCH_TTFB: 'on' }, 'head_match_ttfb')!.status, 'warn');
      assert.equal(runConfigDoctor({ ...good, TARPIT_MODE: 'stealth', BASE_TTFB_MS: '350' }, '22.18.0').ok, true, 'warnings do not fail');
    });

    it('L4: never claims wire speed when stealth has explicit latency', () => {
      const slow = { TARPIT_MODE: 'stealth', BASE_TTFB_MS: '350' };

      // HEAD_MATCH_TTFB + explicit TTFB: parity is really active (matches the engine), reported as a pass
      const matched = check({ ...slow, HEAD_MATCH_TTFB: 'true' }, 'head_match_ttfb')!;
      assert.equal(matched.status, 'pass');
      assert.doesNotMatch(matched.message, /wire speed|no effect/);
      assert.match(matched.message, /HEAD waits the same TTFB as GET/);
      const latencyMatched = check({ ...slow, HEAD_MATCH_TTFB: 'true' }, 'stealth_latency')!;
      assert.doesNotMatch(latencyMatched.message, /timing tell/);

      // Explicit TTFB without the opt-in: say plainly that HEAD is not delayed while GET is
      const tell = check(slow, 'stealth_latency')!;
      assert.equal(tell.status, 'warn');
      assert.match(tell.message, /HEAD is not delayed while GET is/);
      assert.equal(check(slow, 'head_match_ttfb'), undefined);

      // The mode row itself must not promise wire speed either
      const stealthSlowEnvs: Array<Record<string, string>> = [
        slow,
        { ...slow, HEAD_MATCH_TTFB: 'true' },
        { TARPIT_MODE: 'stealth', DRIP_DELAY_MS: '5' },
      ];
      for (const env of stealthSlowEnvs) {
        const mode = check(env, 'tarpit_mode')!;
        assert.equal(mode.status, 'pass');
        assert.match(mode.message, /Silent Canary Mode/);
        assert.doesNotMatch(mode.message, /wire speed/);
        assert.match(mode.message, /overridden by explicit/);
      }

      // Drip-only latency: no TTFB to match, and still no wire-speed claim
      const dripOnly = check({ TARPIT_MODE: 'stealth', DRIP_DELAY_MS: '5', HEAD_MATCH_TTFB: 'true' }, 'head_match_ttfb')!;
      assert.equal(dripOnly.status, 'warn');
      assert.doesNotMatch(dripOnly.message, /wire speed/);
      assert.match(dripOnly.message, /no TTFB to match/);
      assert.doesNotMatch(
        check({ TARPIT_MODE: 'stealth', DRIP_DELAY_MS: '5' }, 'stealth_latency')!.message,
        /HEAD is not delayed/,
        'HEAD is never dripped, so drip-only latency is not a HEAD tell',
      );

      // Pure stealth keeps the original (accurate) wording
      const pure = check({ TARPIT_MODE: 'stealth', HEAD_MATCH_TTFB: 'true' }, 'head_match_ttfb')!;
      assert.equal(pure.status, 'warn');
      assert.match(pure.message, /already answer at wire speed/);
      assert.match(check({ TARPIT_MODE: 'stealth', BASE_TTFB_MS: '0' }, 'tarpit_mode')!.message, /answer at wire speed/);
    });

    it('L4: the doctor verdict agrees with what the engine actually does for the same env', async () => {
      const env = { ...good, TARPIT_MODE: 'stealth', BASE_TTFB_MS: '30', HEAD_MATCH_TTFB: 'true' };
      assert.equal(check(env, 'head_match_ttfb')!.status, 'pass');
      const cfg = configFromEnv(env);
      const decoy = buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'env_config')!;
      const head = await new TarpitEngine(cfg).handle(new Request(new URL(decoy.path, BASE), { method: 'HEAD' }), { nowMs: T0 });
      assert.ok(head.event!.estimatedDripMs >= 21, 'engine delays HEAD exactly as the doctor reports');
    });

    it('fails on an unknown TARPIT_MODE', () => {
      const report = runConfigDoctor({ ...good, TARPIT_MODE: 'ninja' }, '22.18.0');
      const c = report.checks.find((x) => x.id === 'tarpit_mode')!;
      assert.equal(c.status, 'fail');
      assert.match(c.message, /Invalid TARPIT_MODE="ninja"/);
      assert.match(c.fix ?? '', /"tarpit" or "stealth"/);
      assert.equal(report.ok, false);
    });

    it('reports the KV write budget and warns on 0 or out-of-range values', () => {
      const ok = check({ MAX_KV_WRITES_PER_IP_PER_MIN: '20' }, 'kv_write_budget')!;
      assert.equal(ok.status, 'pass');
      assert.match(ok.message, /20 writes per IP per minute/);
      assert.equal(check({ MAX_KV_WRITES_PER_IP_PER_MIN: '1000' }, 'kv_write_budget')!.status, 'pass');
      const off = check({ MAX_KV_WRITES_PER_IP_PER_MIN: '0' }, 'kv_write_budget')!;
      assert.equal(off.status, 'warn');
      assert.match(off.message, /never written to TARPIT_KV/);
      for (const bad of ['1001', '-1', '2.5', 'abc']) {
        const c = check({ MAX_KV_WRITES_PER_IP_PER_MIN: bad }, 'kv_write_budget')!;
        assert.equal(c.status, 'warn', bad);
        assert.match(c.message, /0\.\.1000/, bad);
      }
    });

    it('validates ENABLE_AI_LURES and ROOT_LURES (failing typos, padded/case variants, and warning on ROOT_LURES=on + UPSTREAM_ORIGIN)', () => {
      assert.equal(check({}, 'ai_lures')!.status, 'pass');
      for (const off of ['false', '0', 'off', 'no']) {
        assert.match(check({ ENABLE_AI_LURES: off }, 'ai_lures')!.message, /disabled/, off);
      }
      assert.match(check({ ROOT_LURES: 'off' }, 'ai_lures')!.message, /ROOT_LURES="off"/);
      assert.match(check({ ROOT_LURES: ' ON ' }, 'ai_lures')!.message, /ROOT_LURES="on"/);
      const typoFlag = check({ ENABLE_AI_LURES: 'flase' }, 'ai_lures_flag')!;
      assert.equal(typoFlag.status, 'warn');
      assert.match(typoFlag.message, /falls back to true/);
      const badRoot = runConfigDoctor({ ...good, ROOT_LURES: 'always' }, '22.18.0');
      assert.equal(badRoot.ok, false);
      const badRootCheck = badRoot.checks.find((x) => x.id === 'ai_lures')!;
      assert.equal(badRootCheck.status, 'fail');
      assert.match(badRootCheck.message, /falls back to "auto"/);
      // Invalid ROOT_LURES still fails even when ENABLE_AI_LURES=false
      const badRootDisabled = runConfigDoctor({ ...good, ENABLE_AI_LURES: 'false', ROOT_LURES: 'always' }, '22.18.0');
      assert.equal(badRootDisabled.ok, false);
      const conflict = check({ ROOT_LURES: 'on', UPSTREAM_ORIGIN: 'https://app.example.com' }, 'root_lures_upstream')!;
      assert.equal(conflict.status, 'warn');
      assert.match(conflict.message, /Cloudflare Worker/);
      assert.equal(check({ ROOT_LURES: 'auto', UPSTREAM_ORIGIN: 'https://app.example.com' }, 'root_lures_upstream'), undefined);
    });

    it('validates numeric bounds in doctor and clamps extreme values in configFromEnv', () => {
      const clamped = configFromEnv({
        ...good,
        BASE_TTFB_MS: '9999999999',
        DECOYS_PER_CATEGORY: '50000',
        DRIP_DELAY_MS: '999999',
        DRIP_CHUNKS: '999',
        TRUSTED_PROXY_HOPS: '0',
      });
      assert.equal(clamped.baseTtfbMs, 60_000, 'prevents 32-bit setTimeout overflow');
      assert.equal(clamped.decoysPerCategory, 50, 'prevents CPU DoS from huge catalog');
      assert.equal(clamped.dripDelayMs, 10_000);
      assert.equal(clamped.dripChunks, 100);
      assert.equal(clamped.trustedProxyHops, 1);

      const warnTtfb = check({ BASE_TTFB_MS: '9999999999' }, 'num_base_ttfb_ms')!;
      assert.equal(warnTtfb.status, 'warn');
      const warnHops = check({ TRUSTED_PROXY: 'xff', TRUSTED_PROXY_HOPS: '0' }, 'num_trusted_proxy_hops')!;
      assert.equal(warnHops.status, 'warn');
      const warnJunk = check({ DECOYS_PER_CATEGORY: 'abc' }, 'num_decoys_per_category')!;
      assert.equal(warnJunk.status, 'warn');
    });

    it('parses quoted .env values with trailing inline comments cleanly', () => {
      const parsed = parseEnvFile(
        [
          'TARPIT_SEED="my-real-seed-1234567890" # production seed',
          "DASHBOARD_TOKEN='dash-tok-9876543210' # dashboard auth",
          'PLAIN=value # plain comment',
        ].join('\n'),
      );
      assert.equal(parsed.TARPIT_SEED, 'my-real-seed-1234567890');
      assert.equal(parsed.DASHBOARD_TOKEN, 'dash-tok-9876543210');
      assert.equal(parsed.PLAIN, 'value');
    });
  });

  describe('Adversarial review hardening (P0/P1/P2 regressions)', () => {
    it('P0: malformed tm_auth cookie never throws and preserves stealth 404 on dashboard paths', async () => {
      const engine = new TarpitEngine(makeConfig({ dashboardToken: 'secret-dash-token-1234' }));
      const r = await engine.handle(
        new Request(new URL('/_tarpit/dashboard', BASE), { headers: { Cookie: 'tm_auth=%E0%A4%A; other=1' } }),
        { nowMs: T0 },
      );
      assert.equal(r.matched, false, 'stealth 404 without throwing URIError');
    });

    it('P0/P1: Node middleware handles TRACE without crashing, detects real-route canary replays without consuming POST body, and mirrors headers on 404', async () => {
      const { createTarpitMiddleware } = await import('../src/adapters/node.ts');
      const { gatewayKey } = await import('../src/core/ai-canaries.ts');
      const http = await import('node:http');

      const cfg = makeConfig({
        mirrorHeaders: { Server: 'nginx/1.24.0', 'X-Frame-Options': 'DENY' },
      });
      const events: unknown[] = [];
      const mw = createTarpitMiddleware(cfg, { onEvent: (e) => events.push(e) });

      let realBodyReceived = '';
      const server = http.createServer((req, res) => {
        void mw(req, res, () => {
          const chunks: Buffer[] = [];
          req.on('data', (c: Buffer) => chunks.push(c));
          req.on('end', () => {
            realBodyReceived = Buffer.concat(chunks).toString('utf8');
            res.statusCode = 200;
            res.end('real-route-ok');
          });
        });
      });

      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const port = (server.address() as { port: number }).port;
      try {
        // 1. TRACE on a decoy path must return 405 cleanly (no unhandled rejection)
        const traceRes = await new Promise<{ status: number; serverHdr: string }>((resolve, reject) => {
          const r = http.request({ host: '127.0.0.1', port, path: '/robots.txt', method: 'TRACE' }, (res) => {
            res.resume();
            res.on('end', () => resolve({ status: res.statusCode ?? 0, serverHdr: String(res.headers.server ?? '') }));
          });
          r.on('error', reject);
          r.end();
        });
        assert.equal(traceRes.status, 405);
        assert.equal(traceRes.serverHdr, 'nginx/1.24.0');

        // 2. Replaying a stateless canary on a real POST route fires a replay event AND leaves POST body intact
        const key = gatewayKey(cfg.seed, getWindowId(cfg, Date.now()));
        const realRes = await fetch(`http://127.0.0.1:${port}/api/real-endpoint`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
          body: '{"hello":"world"}',
        });
        assert.equal(realRes.status, 200);
        assert.equal(await realRes.text(), 'real-route-ok');
        assert.equal(realBodyReceived, '{"hello":"world"}');
        assert.ok(events.length >= 1, 'real-route canary replay must fire an event in Node middleware');
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }

      // 3. Standalone 404 applies mirrorHeaders
      const standaloneMw = createTarpitMiddleware(cfg, { standalone: true });
      const standaloneServer = http.createServer((req, res) => void standaloneMw(req, res));
      await new Promise<void>((resolve) => standaloneServer.listen(0, '127.0.0.1', resolve));
      const sPort = (standaloneServer.address() as { port: number }).port;
      try {
        const res404 = await fetch(`http://127.0.0.1:${sPort}/definitely-not-a-decoy`);
        assert.equal(res404.status, 404);
        assert.equal(res404.headers.get('server'), 'nginx/1.24.0');
        assert.equal(res404.headers.get('x-frame-options'), 'DENY');
      } finally {
        await new Promise<void>((resolve) => standaloneServer.close(() => resolve()));
      }
    });

    it('P1: MCP tools/call enforces required arguments and varies output by arguments without reflecting them', async () => {
      const { mcpAccessToken, tenantAiStack } = await import('../src/core/ai-canaries.ts');
      const { mcpTools } = await import('../src/core/mcp-lure.ts');
      const { lureIndex } = await import('../src/core/lure-paths.ts');

      // Find a seed whose tool catalog includes at least one tool with a required parameter
      let cfg = makeConfig({ seed: 'mcp-args-seed-1' });
      let w = getWindowId(cfg, T0);
      let tools = mcpTools(cfg.seed, w, tenantAiStack(cfg));
      let reqTool = tools.find((t) => t.inputSchema.required.length > 0);
      for (let i = 2; !reqTool && i < 30; i++) {
        cfg = makeConfig({ seed: `mcp-args-seed-${i}` });
        w = getWindowId(cfg, T0);
        tools = mcpTools(cfg.seed, w, tenantAiStack(cfg));
        reqTool = tools.find((t) => t.inputSchema.required.length > 0);
      }
      assert.ok(reqTool, 'expected at least one tool with required args');
      const reqKey = reqTool.inputSchema.required[0]!;
      const idx = lureIndex(buildDecoyCatalog(cfg, T0))!;
      const token = mcpAccessToken(cfg.seed, w);
      const engine = new TarpitEngine(cfg);

      const call = async (args: Record<string, unknown>) => {
        const r = await engine.handle(
          new Request(new URL(idx.mcpPath, BASE), {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${token}`,
              'Content-Type': 'application/json',
              Accept: 'application/json',
            },
            body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: reqTool!.name, arguments: args } }),
          }),
          { nowMs: T0 },
        );
        return (await r.response!.json()) as { error?: { code: number; message: string }; result?: { content: Array<{ text: string }> } };
      };

      const missing = await call({});
      assert.equal(missing.error?.code, -32602);
      assert.match(missing.error?.message ?? '', new RegExp(`missing required argument "${reqKey}"`));

      const resA = await call({ [reqKey]: 'UNIQUE_ALPHA_991' });
      const resB = await call({ [reqKey]: 'UNIQUE_BETA_992' });
      const textA = resA.result!.content[0]!.text;
      const textB = resB.result!.content[0]!.text;
      assert.notEqual(textA, textB, 'different arguments should yield distinct synthetic outputs');
      assert.equal(textA.includes('UNIQUE_ALPHA_991'), false, 'never reflects attacker argument');
      assert.equal(textB.includes('UNIQUE_BETA_992'), false, 'never reflects attacker argument');
    });

    it('P1/P2: LLM model timestamps are deployment-unique, OIDC Basic auth flags credential attempt, and JSON secrets are redacted in capturedSnippet', async () => {
      const { gatewayKey } = await import('../src/core/ai-canaries.ts');
      const { lureIndex } = await import('../src/core/lure-paths.ts');

      const cfgA = makeConfig({ seed: 'llm-ts-seed-alpha-1' });
      const cfgB = makeConfig({ seed: 'llm-ts-seed-beta-2' });
      const idxA = lureIndex(buildDecoyCatalog(cfgA, T0))!;
      const idxB = lureIndex(buildDecoyCatalog(cfgB, T0))!;
      const modelsA = (await (
        await new TarpitEngine(cfgA).handle(
          new Request(new URL(`${idxA.llmBase}/v1/models`, BASE), {
            headers: { Authorization: `Bearer ${gatewayKey(cfgA.seed, getWindowId(cfgA, T0))}` },
          }),
          { nowMs: T0 },
        )
      ).response!.json()) as { data: Array<{ id: string; created: number }> };
      const modelsB = (await (
        await new TarpitEngine(cfgB).handle(
          new Request(new URL(`${idxB.llmBase}/v1/models`, BASE), {
            headers: { Authorization: `Bearer ${gatewayKey(cfgB.seed, getWindowId(cfgB, T0))}` },
          }),
          { nowMs: T0 },
        )
      ).response!.json()) as { data: Array<{ id: string; created: number }> };
      const sharedA = modelsA.data.find((m) => m.id === 'platform-chat-prod')!;
      const sharedB = modelsB.data.find((m) => m.id === 'platform-chat-prod')!;
      assert.notEqual(sharedA.created, sharedB.created, 'model created timestamps should differ across deployments');

      // OIDC Basic auth on /oauth/token counts as a credential attempt
      const oidcEngine = new TarpitEngine(cfgA);
      const oidcRes = await oidcEngine.handle(
        new Request(new URL(idxA.tokenPath, BASE), {
          method: 'POST',
          headers: {
            Authorization: `Basic ${Buffer.from('client-id:super-secret').toString('base64')}`,
            'Content-Type': 'application/x-www-form-urlencoded',
          },
          body: 'grant_type=client_credentials',
        }),
        { nowMs: T0 },
      );
      assert.equal(oidcRes.response!.status, 401);
      assert.equal(oidcRes.event!.severity, 'critical');

      // JSON body secrets sent to AI protocol lures are redacted in capturedSnippet
      const chatRes = await oidcEngine.handle(
        new Request(new URL(`${idxA.llmBase}/v1/chat/completions`, BASE), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ model: 'gpt-4o', password: 'REAL_PASSWORD_123', api_key: 'sk-thirdparty-secret' }),
        }),
        { nowMs: T0 },
      );
      assert.equal(chatRes.event!.capturedSnippet?.includes('REAL_PASSWORD_123'), false);
      assert.equal(chatRes.event!.capturedSnippet?.includes('sk-thirdparty-secret'), false);
      assert.equal(chatRes.event!.capturedSnippet?.includes('[redacted]'), true);
    });

    it('Round 6: auth-gated labyrinth hops reject alg:none and tampered ES256 JWTs with 401', async () => {
      const cfg = makeConfig({ authGateLabyrinth: true });
      const engine = new TarpitEngine(cfg);
      const portal = buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'admin_portal')!;
      const login = await engine.handle(
        new Request(new URL(portal.path, BASE), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'ops@example.com', password: 'pw' }),
        }),
        { nowMs: T0 },
      );
      const { access_token } = (await login.response!.json()) as { access_token: string };
      const hop = findHop(cfg, () => true);

      // 1. Genuine ES256 JWT succeeds
      const ok = await engine.handle(
        new Request(new URL(hop, BASE), { headers: { Authorization: `Bearer ${access_token}` } }),
        { nowMs: T0 },
      );
      assert.equal(ok.response!.status, 200);

      // 2. Tampered ES256 signature is rejected with 401
      const [h, p, s] = access_token.split('.');
      const tamperedSig = `${h}.${p}.${'A'.repeat(s!.length)}`;
      const badSig = await engine.handle(
        new Request(new URL(hop, BASE), { headers: { Authorization: `Bearer ${tamperedSig}` } }),
        { nowMs: T0 },
      );
      assert.equal(badSig.response!.status, 401);

      // 3. alg:none JWT is rejected with 401
      const algNone = `${Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url')}.${p}.`;
      const badAlg = await engine.handle(
        new Request(new URL(hop, BASE), { headers: { Authorization: `Bearer ${algNone}` } }),
        { nowMs: T0 },
      );
      assert.equal(badAlg.response!.status, 401);
    });
  });
});
