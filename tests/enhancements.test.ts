import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { KvNamespaceLike, TarpitConfig, TarpitEvent } from '../src/core/types.ts';
import { configFromEnv } from '../src/core/config.ts';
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
import { TarpitEngine, hasAuthCredentials, isAuthGatedHop } from '../src/core/tarpit-engine.ts';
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
