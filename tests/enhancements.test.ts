import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { KvNamespaceLike, TarpitConfig, TarpitEvent } from '../src/core/types.ts';
import { configFromEnv } from '../src/core/config.ts';
import { buildDecoyCatalog, makeLabyrinthHopUrl } from '../src/core/path-generator.ts';
import { randomCsrfToken } from '../src/core/decoy-responses.ts';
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

  it('randomCsrfToken yields exactly 32 lowercase hex chars and is unique', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 200; i++) {
      const t = randomCsrfToken();
      assert.match(t, /^[0-9a-f]{32}$/);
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
