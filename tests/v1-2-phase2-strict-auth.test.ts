import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { KvNamespaceLike, TarpitConfig, TarpitEvent } from '../src/core/types.ts';
import { configFromEnv, mergeConfig, parseAuthGateGraphql, parseAuthGateMode } from '../src/core/config.ts';
import { runConfigDoctor } from '../src/core/doctor.ts';
import { buildDecoyCatalog, getWindowId, makeLabyrinthHopUrl } from '../src/core/path-generator.ts';
import { gatewayKey, mcpAccessToken } from '../src/core/ai-canaries.ts';
import { getWindowAkiaPool } from '../src/core/hmac-canaries.ts';
import { TarpitEngine, isGraphqlAuthGated } from '../src/core/tarpit-engine.ts';

const BASE = 'https://app.example.com';
const T0 = Date.UTC(2026, 11, 24, 9, 0, 0);
const SEED = 'v1-2-phase2-strict-auth-seed';

function makeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  return { ...DEFAULT_CONFIG, seed: SEED, baseTtfbMs: 0, dripDelayMs: 0, dripChunks: 1, epochRefreshCooldownMin: 0, ...overrides };
}

/** Map-backed KV double (shared between "isolates" to model Cloudflare TARPIT_KV). */
class MapKv implements KvNamespaceLike {
  readonly store = new Map<string, string>();
  gets = 0;
  async get(key: string): Promise<string | null> {
    this.gets++;
    return this.store.get(key) ?? null;
  }
  async put(key: string, value: string): Promise<void> {
    this.store.set(key, value);
  }
}

interface Hit {
  status: number;
  text: string;
  headers: Headers;
  bytes: number;
  matched: boolean;
  event?: { canaryReplays: Array<{ type: string }>; artexIndicators: string[] };
}

async function hit(engine: TarpitEngine, path: string, init: RequestInit = {}, opts: { nowMs?: number; ip?: string } = {}): Promise<Hit> {
  const pending: Array<Promise<unknown>> = [];
  const res = await engine.handle(new Request(new URL(path, BASE), init), {
    nowMs: opts.nowMs ?? T0,
    remoteAddress: opts.ip ?? '203.0.113.10',
    waitUntil: (p) => pending.push(p),
  });
  const buf = res.response ? new Uint8Array(await res.response.arrayBuffer()) : new Uint8Array();
  await Promise.all(pending);
  return {
    status: res.response?.status ?? 0,
    text: new TextDecoder().decode(buf),
    headers: res.response?.headers ?? new Headers(),
    bytes: buf.length,
    matched: res.matched,
    event: res.event as Hit['event'],
  };
}

/** A naturally auth-gated hop (/secrets/ or /credentials/ segment) for this config. */
function gatedHop(cfg: TarpitConfig): string {
  for (let i = 0; i < 5000; i++) {
    const hop = makeLabyrinthHopUrl(cfg, `strict-probe:${i}`, 2);
    const p = `${new URL(hop, BASE).pathname.toLowerCase()}/`;
    if (p.includes('/secrets/') || p.includes('/credentials/')) return hop;
  }
  throw new Error('no gated hop found');
}

/** Logs in to the admin portal and returns the ES256-signed access token and the session cookie pair. */
async function login(engine: TarpitEngine, cfg: TarpitConfig, ip = '198.51.100.20') {
  const portal = buildDecoyCatalog(cfg, T0, 0).decoys.find((d) => d.category === 'admin_portal')!;
  const res = await hit(
    engine,
    portal.path,
    { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'ops@example.com', password: 'hunter2' }) },
    { ip },
  );
  assert.equal(res.status, 200, res.text);
  const token = (JSON.parse(res.text) as { access_token: string }).access_token;
  const setCookie = res.headers.get('set-cookie') ?? '';
  const cookie = setCookie.split(';')[0]!;
  assert.match(cookie, /^[\w-]+=[0-9a-f]{16,}$/, `session cookie issued (${setCookie})`);
  return { token, cookie };
}

const b64url = (obj: unknown) => Buffer.from(JSON.stringify(obj)).toString('base64url');

/** Forged JWTs: HS256 with a junk MAC, alg:none, and an ES256 token with our kid shape but a bad signature. */
function forgedJwts(genuine: string): Record<string, string> {
  const [h, p] = genuine.split('.') as [string, string];
  const claims = JSON.parse(Buffer.from(p, 'base64url').toString('utf8')) as Record<string, unknown>;
  const kid = (JSON.parse(Buffer.from(h, 'base64url').toString('utf8')) as { kid: string }).kid;
  const junkSig = Buffer.alloc(64, 7).toString('base64url');
  return {
    hs256: `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url(claims)}.${Buffer.alloc(32, 9).toString('base64url')}`,
    algNone: `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url(claims)}.`,
    algNoneSig: `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url(claims)}.${junkSig}`,
    es256BadSig: `${b64url({ alg: 'ES256', typ: 'JWT', kid })}.${b64url(claims)}.${junkSig}`,
    es256Tampered: `${h}.${b64url({ ...claims, role: 'super_admin', sub: 'attacker' })}.${genuine.split('.')[2]}`,
  };
}

const basic = (user: string, pass: string) => `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}`;

describe('v1.2 Phase 2: config parsing', () => {
  it('parses AUTH_GATE_MODE and AUTH_GATE_GRAPHQL with safe fallbacks', () => {
    assert.equal(parseAuthGateMode('strict'), 'strict');
    assert.equal(parseAuthGateMode(' STRICT '), 'strict');
    assert.equal(parseAuthGateMode('permissive'), 'permissive');
    assert.equal(parseAuthGateMode('strcit'), 'permissive');
    assert.equal(parseAuthGateMode(undefined), 'permissive');
    for (const v of ['true', '1', 'on', 'YES']) assert.equal(parseAuthGateGraphql(v), 'true');
    for (const v of ['false', '0', 'off', 'no']) assert.equal(parseAuthGateGraphql(v), 'false');
    assert.equal(parseAuthGateGraphql(' Auto '), 'auto');
    assert.equal(parseAuthGateGraphql('maybe'), 'false');
    assert.equal(parseAuthGateGraphql(undefined), 'false');
  });

  it('configFromEnv and mergeConfig default to permissive / false (backward compatible)', () => {
    const env = { TARPIT_SEED: 'phase2-env-seed-0123456789abcdef' };
    const cfg = configFromEnv(env);
    assert.equal(cfg.authGateMode, 'permissive');
    assert.equal(cfg.authGateGraphql, 'false');
    assert.equal(configFromEnv({ ...env, TARPIT_MODE: 'stealth' }).authGateMode, 'permissive', 'stealth does not silently change auth');
    const strict = configFromEnv({ ...env, AUTH_GATE_MODE: 'strict', AUTH_GATE_GRAPHQL: 'auto' });
    assert.equal(strict.authGateMode, 'strict');
    assert.equal(strict.authGateGraphql, 'auto');
    assert.equal(mergeConfig({}).authGateMode, 'permissive');
    assert.equal(mergeConfig({}).authGateGraphql, 'false');
  });

  it('isGraphqlAuthGated resolves true / false / auto', () => {
    const c = (o: Partial<TarpitConfig>) => isGraphqlAuthGated(makeConfig(o));
    assert.equal(c({}), false);
    assert.equal(c({ authGateGraphql: undefined }), false);
    assert.equal(c({ authGateGraphql: 'true' }), true);
    assert.equal(c({ authGateGraphql: 'false', authGateMode: 'strict', tarpitMode: 'stealth' }), false);
    assert.equal(c({ authGateGraphql: 'auto' }), false);
    assert.equal(c({ authGateGraphql: 'auto', authGateMode: 'strict' }), true);
    assert.equal(c({ authGateGraphql: 'auto', tarpitMode: 'stealth' }), true);
  });
});

describe('v1.2 Phase 2: AUTH_GATE_MODE=strict on auth-gated labyrinth hops', () => {
  const cfg = makeConfig({ authGateMode: 'strict' });
  const hop = gatedHop(cfg);
  const W = getWindowId(cfg, T0);

  it('rejects arbitrary Basic, random Bearer and API keys on fresh isolates', async () => {
    const junk: Array<Record<string, string>> = [
      { authorization: basic('foo', 'bar') },
      { authorization: basic('admin', 'P@ssw0rd-very-long-guess') },
      { authorization: 'Bearer abcdefghijkl' },
      { authorization: 'Bearer Zx9Qw2Lm7Np4' },
      { authorization: `Bearer ${'a1b2c3d4'.repeat(8)}` },
      { 'x-api-key': 'k3y-0123456789abcdef' },
      { cookie: 'session=0123456789abcdef0123456789abcdef' },
      { authorization: 'Bearer AKIAABCDEFGHIJKLMNOP' },
      { authorization: 'Bearer sk-' + 'A'.repeat(48) },
    ];
    for (const headers of junk) {
      const res = await hit(new TarpitEngine(cfg), hop, { headers });
      assert.equal(res.status, 401, `strict rejects ${JSON.stringify(headers)}`);
      assert.match(res.headers.get('www-authenticate') ?? '', /^Bearer/);
    }
    const noCreds = await hit(new TarpitEngine(cfg), hop);
    assert.equal(noCreds.status, 401);
    const query = await hit(new TarpitEngine(cfg), `${hop}${hop.includes('?') ? '&' : '?'}token=randomtoken123456`);
    assert.equal(query.status, 401, 'arbitrary ?token= is rejected too');
  });

  it('rejects forged HS256, alg:none, bad-signature and tampered ES256 JWTs on fresh isolates', async () => {
    const issuer = new TarpitEngine(cfg);
    const { token } = await login(issuer, cfg);
    for (const [name, forged] of Object.entries(forgedJwts(token))) {
      const res = await hit(new TarpitEngine(cfg), hop, { headers: { authorization: `Bearer ${forged}` } });
      assert.equal(res.status, 401, `fresh isolate rejects forged ${name}`);
    }
    // Even on the issuing isolate, a forged token that carries the real jti unlocks nothing
    for (const [name, forged] of Object.entries(forgedJwts(token))) {
      const res = await hit(issuer, hop, { headers: { authorization: `Bearer ${forged}` } }, { ip: '203.0.113.77' });
      assert.equal(res.status, 401, `issuing isolate rejects forged ${name} despite the known jti`);
    }
  });

  it('accepts a genuine ES256 login JWT on a fresh isolate (stateless signature check)', async () => {
    const { token } = await login(new TarpitEngine(cfg), cfg);
    assert.match(JSON.parse(Buffer.from(token.split('.')[0]!, 'base64url').toString('utf8')).alg, /^ES256$/);
    const res = await hit(new TarpitEngine(cfg), hop, { headers: { authorization: `Bearer ${token}` } });
    assert.equal(res.status, 200, res.text);
    assert.ok(Array.isArray((JSON.parse(res.text) as { items: unknown[] }).items));
  });

  it('accepts the gateway key and MCP token (stateless AI canaries) on fresh isolates', async () => {
    for (const key of [gatewayKey(SEED, W), mcpAccessToken(SEED, W)]) {
      assert.equal((await hit(new TarpitEngine(cfg), hop, { headers: { authorization: `Bearer ${key}` } })).status, 200);
      assert.equal((await hit(new TarpitEngine(cfg), hop, { headers: { 'x-api-key': key } })).status, 200);
    }
    // Previous window's gateway key still works across a rollover
    const rotating = makeConfig({ authGateMode: 'strict', rotationWindowHours: 24 });
    const Wr = getWindowId(rotating, T0);
    const res = await hit(new TarpitEngine(rotating), gatedHop(rotating), { headers: { authorization: `Bearer ${gatewayKey(SEED, Wr - 1)}` } });
    assert.equal(res.status, 200);
  });

  it('accepts an HMAC AKIA pool id (x-api-key, Bearer or ?key=) on a fresh isolate', async () => {
    const akia = (await getWindowAkiaPool(SEED, W))[5]!.accessKeyId;
    assert.equal((await hit(new TarpitEngine(cfg), hop, { headers: { 'x-api-key': akia } })).status, 200);
    assert.equal((await hit(new TarpitEngine(cfg), hop, { headers: { authorization: `Bearer ${akia}` } })).status, 200);
    assert.equal((await hit(new TarpitEngine(cfg), `${hop}${hop.includes('?') ? '&' : '?'}key=${akia}`)).status, 200);
    // A different deployment's pool id is not ours
    const foreign = (await getWindowAkiaPool('another-deployment', W))[5]!.accessKeyId;
    assert.equal((await hit(new TarpitEngine(cfg), hop, { headers: { 'x-api-key': foreign } })).status, 401);
  });

  it('accepts a registered session cookie locally, and via KV on another isolate', async () => {
    const kv = new MapKv();
    const issuer = new TarpitEngine(cfg, { canaryStore: kv });
    const { cookie } = await login(issuer, cfg);
    assert.equal((await hit(issuer, hop, { headers: { cookie } })).status, 200, 'issuing isolate: registry');
    assert.equal((await hit(new TarpitEngine(cfg, { canaryStore: kv }), hop, { headers: { cookie } })).status, 200, 'fresh isolate: KV');
    assert.equal((await hit(new TarpitEngine(cfg), hop, { headers: { cookie } })).status, 401, 'fresh isolate without KV cannot verify it');
    // The same value hidden inside a longer cookie value is not a presented credential
    const [name, value] = cookie.split('=') as [string, string];
    assert.equal((await hit(issuer, hop, { headers: { cookie: `${name}=x${value}` } })).status, 401);
  });

  it('a 401 is fast, uncached and registers no canaries', async () => {
    const engine = new TarpitEngine(makeConfig({ authGateMode: 'strict', baseTtfbMs: 5000, dripDelayMs: 1000 }));
    const started = Date.now();
    const res = await hit(engine, hop, { headers: { authorization: basic('foo', 'bar') } });
    assert.equal(res.status, 401);
    assert.ok(Date.now() - started < 2000, 'not throttled');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const list = (engine as unknown as { canaryRegistry: { list(): unknown[] } }).canaryRegistry.list();
    assert.equal(list.length, 0);
  });

  it('applies to every hop when authGateLabyrinth is on, and HEAD mirrors GET', async () => {
    const all = makeConfig({ authGateMode: 'strict', authGateLabyrinth: true });
    const anyHop = makeLabyrinthHopUrl(all, 'any-hop', 2);
    const get = await hit(new TarpitEngine(all), anyHop, { headers: { authorization: 'Bearer abcdefghijkl' } });
    const head = await hit(new TarpitEngine(all), anyHop, { method: 'HEAD', headers: { authorization: 'Bearer abcdefghijkl' } });
    assert.equal(get.status, 401);
    assert.equal(head.status, 401);
    assert.equal(head.bytes, 0);
    const key = gatewayKey(SEED, getWindowId(all, T0));
    const okGet = await hit(new TarpitEngine(all), anyHop, { headers: { authorization: `Bearer ${key}` } });
    const okHead = await hit(new TarpitEngine(all), anyHop, { method: 'HEAD', headers: { authorization: `Bearer ${key}` } });
    assert.equal(okGet.status, 200);
    assert.equal(okHead.status, 200);
    assert.equal(Number(okHead.headers.get('content-length')), okGet.bytes);
  });

  it('ungated hops stay open in strict mode', async () => {
    let open: string | null = null;
    for (let i = 0; i < 5000 && !open; i++) {
      const h = makeLabyrinthHopUrl(cfg, `open-probe:${i}`, 2);
      const p = `${new URL(h, BASE).pathname.toLowerCase()}/`;
      if (!p.includes('/secrets/') && !p.includes('/credentials/')) open = h;
    }
    assert.ok(open);
    assert.equal((await hit(new TarpitEngine(cfg), open)).status, 200);
  });
});

describe('v1.2 Phase 2: AUTH_GATE_MODE=permissive keeps v1.1 behaviour', () => {
  for (const [label, cfg] of [
    ['explicit permissive', makeConfig({ authGateMode: 'permissive' })],
    ['unset (default)', makeConfig({ authGateMode: undefined })],
  ] as const) {
    it(`${label}: any plausible credential opens gated hops; forged ES256 and junk do not`, async () => {
      const hop = gatedHop(cfg);
      const plausible: Array<Record<string, string>> = [
        { authorization: basic('foo', 'bar') },
        { authorization: 'Bearer abcdefghijkl' },
        { 'x-api-key': 'k3y-0123456789abcdef' },
      ];
      for (const headers of plausible) {
        assert.equal((await hit(new TarpitEngine(cfg), hop, { headers })).status, 200, JSON.stringify(headers));
      }
      const { token } = await login(new TarpitEngine(cfg), cfg);
      const forged = forgedJwts(token);
      assert.equal((await hit(new TarpitEngine(cfg), hop, { headers: { authorization: `Bearer ${forged.hs256}` } })).status, 200, 'HS256 is merely plausible');
      assert.equal((await hit(new TarpitEngine(cfg), hop, { headers: { authorization: `Bearer ${forged.es256BadSig}` } })).status, 401, 'our-shaped ES256 with a bad signature');
      assert.equal((await hit(new TarpitEngine(cfg), hop, { headers: { authorization: `Bearer ${forged.algNone}` } })).status, 401, 'alg:none is not plausible');
      assert.equal((await hit(new TarpitEngine(cfg), hop, { headers: { authorization: `Bearer ${token}` } })).status, 200);
      assert.equal((await hit(new TarpitEngine(cfg), hop)).status, 401);
      assert.equal((await hit(new TarpitEngine(cfg), hop, { headers: { cookie: 'a=b' } })).status, 401);
    });
  }
});

describe('v1.2 Phase 2: AUTH_GATE_GRAPHQL', () => {
  const gqlPath = (cfg: TarpitConfig) => {
    const decoys = buildDecoyCatalog(cfg, T0, 0).decoys.filter((d) => d.category === 'graphql_internal');
    return (decoys.find((d) => !d.path.includes('playground')) ?? decoys[0])!.path;
  };
  const query = (q = '{ __schema { queryType { name } } }') => ({
    method: 'POST',
    headers: { 'content-type': 'application/json' } as Record<string, string>,
    body: JSON.stringify({ query: q }),
  });
  const withAuth = (init: ReturnType<typeof query>, headers: Record<string, string>) => ({ ...init, headers: { ...init.headers, ...headers } });

  async function assertUnauthenticated(res: Hit, why: string) {
    assert.equal(res.status, 401, why);
    const body = JSON.parse(res.text) as { errors: Array<{ message: string; extensions: { code: string } }>; data?: unknown };
    assert.deepEqual(body, { errors: [{ message: 'Authentication required', extensions: { code: 'UNAUTHENTICATED' } }] });
    assert.match(res.headers.get('www-authenticate') ?? '', /^Bearer\b/);
    assert.match(res.headers.get('content-type') ?? '', /^application\/json/);
  }

  it('false (default): GraphQL executes without a credential, even in strict mode', async () => {
    for (const cfg of [makeConfig(), makeConfig({ authGateGraphql: 'false', authGateMode: 'strict', tarpitMode: 'stealth' })]) {
      const res = await hit(new TarpitEngine(cfg), gqlPath(cfg), query());
      assert.equal(res.status, 200, res.text);
      assert.ok((JSON.parse(res.text) as { data?: unknown }).data);
    }
  });

  it('true + permissive: 401 UNAUTHENTICATED without a credential, 200 with any plausible one', async () => {
    const cfg = makeConfig({ authGateGraphql: 'true' });
    const path = gqlPath(cfg);
    await assertUnauthenticated(await hit(new TarpitEngine(cfg), path, query()), 'no credential');
    await assertUnauthenticated(await hit(new TarpitEngine(cfg), path, withAuth(query(), { cookie: 'a=b' })), 'junk cookie');
    for (const q of ['{ __schema { types { name } } }', 'mutation { createApiKey(name: "x") { id } }', '{ accounts(first: 1) { totalCount } }']) {
      await assertUnauthenticated(await hit(new TarpitEngine(cfg), path, query(q)), `gates ${q}`);
    }
    const ok = await hit(new TarpitEngine(cfg), path, withAuth(query(), { authorization: 'Bearer abcdefghijkl' }));
    assert.equal(ok.status, 200, ok.text);
    assert.ok((JSON.parse(ok.text) as { data?: unknown }).data);
  });

  it('true + strict: only a verifiable credential executes GraphQL', async () => {
    const cfg = makeConfig({ authGateGraphql: 'true', authGateMode: 'strict' });
    const path = gqlPath(cfg);
    const W = getWindowId(cfg, T0);
    const unverifiable: Array<Record<string, string>> = [
      { authorization: 'Bearer abcdefghijkl' },
      { authorization: basic('foo', 'bar') },
      { 'x-api-key': 'AKIAABCDEFGHIJKLMNOP' },
    ];
    for (const headers of unverifiable) {
      await assertUnauthenticated(await hit(new TarpitEngine(cfg), path, withAuth(query(), headers)), JSON.stringify(headers));
    }
    const { token } = await login(new TarpitEngine(cfg), cfg);
    for (const [name, forged] of Object.entries(forgedJwts(token))) {
      await assertUnauthenticated(await hit(new TarpitEngine(cfg), path, withAuth(query(), { authorization: `Bearer ${forged}` })), `forged ${name}`);
    }
    const akia = (await getWindowAkiaPool(SEED, W))[0]!.accessKeyId;
    const verifiable: Array<Record<string, string>> = [
      { authorization: `Bearer ${gatewayKey(SEED, W)}` },
      { authorization: `Bearer ${mcpAccessToken(SEED, W)}` },
      { 'x-api-key': akia },
      { authorization: `Bearer ${token}` },
    ];
    for (const headers of verifiable) {
      const res = await hit(new TarpitEngine(cfg), path, withAuth(query(), headers));
      assert.equal(res.status, 200, `${JSON.stringify(headers).slice(0, 60)}: ${res.text.slice(0, 120)}`);
      assert.ok((JSON.parse(res.text) as { data?: unknown }).data);
    }
  });

  it('auto: gated in strict mode or stealth mode, open otherwise', async () => {
    const open = makeConfig({ authGateGraphql: 'auto' });
    assert.equal((await hit(new TarpitEngine(open), gqlPath(open), query())).status, 200);

    const strict = makeConfig({ authGateGraphql: 'auto', authGateMode: 'strict' });
    await assertUnauthenticated(await hit(new TarpitEngine(strict), gqlPath(strict), query()), 'auto + strict');
    const strictOk = await hit(new TarpitEngine(strict), gqlPath(strict), withAuth(query(), { authorization: `Bearer ${gatewayKey(SEED, getWindowId(strict, T0))}` }));
    assert.equal(strictOk.status, 200);

    const stealth = mergeConfig({ seed: SEED, tarpitMode: 'stealth', authGateGraphql: 'auto' });
    await assertUnauthenticated(await hit(new TarpitEngine(stealth), gqlPath(stealth), query()), 'auto + stealth');
    const stealthOk = await hit(new TarpitEngine(stealth), gqlPath(stealth), withAuth(query(), { authorization: 'Bearer abcdefghijkl' }));
    assert.equal(stealthOk.status, 200, 'stealth + permissive: a plausible credential suffices');
  });

  it('HEAD and GET stay in parity (neither executes a query) and the 401 is never throttled', async () => {
    const cfg = makeConfig({ authGateGraphql: 'true', authGateMode: 'strict' });
    const decoys = buildDecoyCatalog(cfg, T0, 0).decoys.filter((d) => d.category === 'graphql_internal');
    assert.ok(decoys.length > 0);
    for (const d of decoys) {
      const get = await hit(new TarpitEngine(cfg), d.path);
      const head = await hit(new TarpitEngine(cfg), d.path, { method: 'HEAD' });
      assert.equal(head.status, get.status, d.path);
      assert.equal(head.bytes, 0);
      const strip = (h: Headers) => [...h].filter(([k]) => k !== 'content-length');
      assert.deepEqual(strip(head.headers), strip(get.headers), `${d.path}: identical headers`);
      assert.equal(Number(head.headers.get('content-length')), get.bytes);
    }
    const slow = makeConfig({ authGateGraphql: 'true', baseTtfbMs: 5000, dripDelayMs: 1000 });
    const started = Date.now();
    await assertUnauthenticated(await hit(new TarpitEngine(slow), gqlPath(slow), query()), 'throttled config');
    assert.ok(Date.now() - started < 2000, 'the 401 answers immediately');
  });

  it('records the probe as a graphql_internal event and registers no canaries', async () => {
    const cfg = makeConfig({ authGateGraphql: 'true' });
    const engine = new TarpitEngine(cfg);
    const res = await hit(engine, gqlPath(cfg), query());
    assert.equal(res.status, 401);
    assert.ok(res.event, 'still logged');
    const list = (engine as unknown as { canaryRegistry: { list(): unknown[] } }).canaryRegistry.list();
    assert.equal(list.length, 0);
  });
});

describe('v1.2 Phase 2: labyrinth AKIA density', () => {
  it('only 1-2 service/admin rows per page carry an api_key_id, deterministically', async () => {
    const cfg = makeConfig();
    const hop = makeLabyrinthHopUrl(cfg, 'density-root', 1);
    for (let page = 1; page <= 6; page++) {
      const u = new URL(hop, BASE);
      u.searchParams.set('page', String(page));
      u.searchParams.set('chain', 'density-chain');
      const res = await hit(new TarpitEngine(cfg), u.pathname + u.search);
      assert.equal(res.status, 200);
      const items = (JSON.parse(res.text) as { items: Array<Record<string, unknown>> }).items;
      assert.ok(items.length >= 12);
      const keyed = items.filter((r) => 'api_key_id' in r);
      assert.ok(keyed.length >= 1 && keyed.length <= 2, `page ${page}: ${keyed.length} keyed rows`);
      for (const r of keyed) {
        assert.match(String(r.api_key_id), /^AKIA[A-Z2-7]{16}$/);
        assert.match(String(r.role), /admin|svc|service|operator|bot/);
      }
      assert.ok(items.every((r) => !('key_id' in r)), 'no per-row key_id any more');
      assert.equal((res.text.match(/AKIA[A-Z2-7]{16}/g) ?? []).length, keyed.length);
      const again = await hit(new TarpitEngine(cfg), u.pathname + u.search);
      assert.equal(again.text, res.text, 'deterministic');
    }
  });

  it('a keyed labyrinth row is still a detectable canary on the issuing isolate', async () => {
    const cfg = makeConfig();
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
    const res = await hit(engine, makeLabyrinthHopUrl(cfg, 'density-detect', 2));
    const akia = res.text.match(/AKIA[A-Z2-7]{16}/)![0];
    const before = events.length;
    const replay = await hit(engine, '/api/real-route', { headers: { 'x-api-key': akia } }, { ip: '203.0.113.99' });
    assert.equal(replay.matched, false);
    // The replay itself must fire a real-route event naming the AKIA and its original issuer
    const fired = events.slice(before);
    assert.equal(fired.length, 1, 'exactly one replay event');
    const ev = fired[0]!;
    assert.equal(ev.ip, '203.0.113.99');
    assert.equal(ev.path, '/api/real-route');
    assert.equal(ev.severity, 'critical');
    assert.ok(ev.artexIndicators.includes('canary:replayed:aws_access_key'));
    const replayed = ev.canaryReplays.find((c) => c.value === akia);
    assert.ok(replayed, 'the replayed AKIA is in the event');
    assert.equal(replayed.type, 'aws_access_key');
    assert.equal(replayed.originallyIssuedToIp, '203.0.113.10', 'attributed to the issuing client');
    // A fresh isolate has no record of this PRNG AKIA, so nothing fires there
    const freshEvents: TarpitEvent[] = [];
    await hit(new TarpitEngine(cfg, { onEvent: (e) => freshEvents.push(e) }), '/api/real-route', { headers: { 'x-api-key': akia } });
    assert.equal(freshEvents.length, 0);
  });
});

describe('v1.2 Phase 2: doctor', () => {
  const good = { TARPIT_SEED: 'doctor-seed-0123456789abcdef-xyz', DASHBOARD_TOKEN: 'doctor-dashboard-token-0123456789' };
  const check = (env: Record<string, string>, id: string) => runConfigDoctor({ ...good, ...env }, '22.18.0').checks.find((c) => c.id === id);

  it('AUTH_GATE_MODE: passes valid values, fails typos, recommends strict in stealth', () => {
    assert.equal(check({}, 'auth_gate_mode')!.status, 'pass');
    assert.match(check({}, 'auth_gate_mode')!.message, /permissive/);
    assert.equal(check({ AUTH_GATE_MODE: 'permissive' }, 'auth_gate_mode')!.status, 'pass');
    assert.equal(check({ AUTH_GATE_MODE: ' Strict ' }, 'auth_gate_mode')!.status, 'pass');
    for (const typo of ['strcit', 'on', 'true', 'paranoid']) {
      const c = check({ AUTH_GATE_MODE: typo }, 'auth_gate_mode')!;
      assert.equal(c.status, 'fail', typo);
      assert.match(c.message, new RegExp(`Invalid AUTH_GATE_MODE="${typo}"`));
      assert.ok(c.fix);
      assert.equal(runConfigDoctor({ ...good, AUTH_GATE_MODE: typo }, '22.18.0').ok, false);
    }
    const stealthEnvs: Array<Record<string, string>> = [{ TARPIT_MODE: 'stealth' }, { TARPIT_MODE: 'stealth', AUTH_GATE_MODE: 'permissive' }];
    for (const env of stealthEnvs) {
      const c = check(env, 'auth_gate_mode')!;
      assert.equal(c.status, 'warn');
      assert.match(c.fix ?? '', /AUTH_GATE_MODE=strict/);
      assert.equal(runConfigDoctor({ ...good, ...env }, '22.18.0').ok, true, 'a recommendation, not a failure');
    }
    assert.equal(check({ TARPIT_MODE: 'stealth', AUTH_GATE_MODE: 'strict' }, 'auth_gate_mode')!.status, 'pass');
  });

  it('AUTH_GATE_GRAPHQL: reports the effective state and warns on typos', () => {
    assert.match(check({}, 'auth_gate_graphql')!.message, /answers without a credential/);
    assert.match(check({ AUTH_GATE_GRAPHQL: 'true' }, 'auth_gate_graphql')!.message, /require a plausibly shaped credential/);
    assert.match(check({ AUTH_GATE_GRAPHQL: 'on', AUTH_GATE_MODE: 'strict' }, 'auth_gate_graphql')!.message, /require a verified credential/);
    assert.match(check({ AUTH_GATE_GRAPHQL: 'auto' }, 'auth_gate_graphql')!.message, /answers without a credential/);
    assert.match(check({ AUTH_GATE_GRAPHQL: 'auto', AUTH_GATE_MODE: 'strict' }, 'auth_gate_graphql')!.message, /require a verified/);
    assert.match(check({ AUTH_GATE_GRAPHQL: 'auto', TARPIT_MODE: 'stealth' }, 'auth_gate_graphql')!.message, /401 UNAUTHENTICATED/);
    for (const typo of ['ture', 'maybe', 'graphql']) {
      const c = check({ AUTH_GATE_GRAPHQL: typo }, 'auth_gate_graphql')!;
      assert.equal(c.status, 'warn', typo);
      assert.match(c.message, /falls back to "false"/);
      assert.ok(c.fix);
    }
  });
});

describe('v1.2 Phase 2 review fixes: strict mode agrees across isolates (P1.1-P1.4)', () => {
  const cfg = makeConfig({ authGateMode: 'strict' });
  const hop = gatedHop(cfg);
  const withQuery = (p: string, q: string) => `${p}${p.includes('?') ? '&' : '?'}${q}`;
  const junkLive = (i: number) => `sk_live_${'Junk'.repeat(5)}${String(i).padStart(4, '0')}`;
  const events = () => {
    const list: TarpitEvent[] = [];
    return { list, onEvent: (e: TarpitEvent) => list.push(e) };
  };

  it('P1.1: a registry-only PRNG AKIA (labyrinth) gets 401 everywhere, but is still reported as a replay', async () => {
    const kv = new MapKv();
    const sink = events();
    const issuer = new TarpitEngine(cfg, { canaryStore: kv, onEvent: sink.onEvent });
    const page = await hit(issuer, makeLabyrinthHopUrl(cfg, 'p11-prng', 2));
    const akia = page.text.match(/AKIA[A-Z2-7]{16}/)![0];
    const W = getWindowId(cfg, T0);
    const pool = new Set((await getWindowAkiaPool(SEED, W)).map((e) => e.accessKeyId));
    assert.ok(!pool.has(akia), 'labyrinth AKIA is a PRNG id, not a pool id');
    const placements: Array<Record<string, string>> = [{ 'x-api-key': akia }, { authorization: `Bearer ${akia}` }];
    for (const headers of placements) {
      const onIssuer = await hit(issuer, hop, { headers }, { ip: '203.0.113.50' });
      assert.equal(onIssuer.status, 401, 'issuing isolate no longer accepts it');
      assert.ok(onIssuer.event!.artexIndicators.includes('canary:replayed:aws_access_key'), 'but the replay is still flagged');
      assert.equal((await hit(new TarpitEngine(cfg, { canaryStore: kv }), hop, { headers })).status, 401, 'fresh isolate + KV');
      assert.equal((await hit(new TarpitEngine(cfg), hop, { headers })).status, 401, 'fresh isolate, no KV');
    }
  });

  it('P1.1: an HMAC pool AKIA served by env_config gets 200 on the issuing isolate and on fresh ones', async () => {
    const issuer = new TarpitEngine(cfg);
    const env = buildDecoyCatalog(cfg, T0, 0).decoys.find((d) => d.category === 'env_config')!;
    const served = await hit(issuer, env.path);
    const akia = served.text.match(/AKIA[A-Z2-7]{16}/)![0];
    const pool = new Set((await getWindowAkiaPool(SEED, getWindowId(cfg, T0))).map((e) => e.accessKeyId));
    assert.ok(pool.has(akia));
    assert.equal((await hit(issuer, hop, { headers: { 'x-api-key': akia } }, { ip: '203.0.113.51' })).status, 200, 'issuer (registry hit)');
    assert.equal((await hit(new TarpitEngine(cfg), hop, { headers: { 'x-api-key': akia } })).status, 200, 'fresh isolate');
  });

  it('P1.2: a genuine ES256 login token verifies statelessly in Cookie, x-auth-token, x-api-token and ?token=', async () => {
    const { token } = await login(new TarpitEngine(cfg), cfg);
    const forged = forgedJwts(token).es256BadSig;
    const placements: Array<(t: string) => [string, RequestInit]> = [
      (t) => [hop, { headers: { cookie: `theme=dark; access_token=${t}` } }],
      (t) => [hop, { headers: { 'x-auth-token': t } }],
      (t) => [hop, { headers: { 'x-api-token': t } }],
      (t) => [withQuery(hop, `token=${t}`), {}],
    ];
    for (const place of placements) {
      const [path, init] = place(token);
      const ok = await hit(new TarpitEngine(cfg), path, init);
      assert.equal(ok.status, 200, `genuine token accepted via ${JSON.stringify(init.headers ?? path.slice(-12))}`);
      assert.ok(ok.event!.canaryReplays.some((c) => c.type === 'jwt_token'), 'and reported as a jwt_token replay');
      const [badPath, badInit] = place(forged);
      assert.equal((await hit(new TarpitEngine(cfg), badPath, badInit)).status, 401, 'forged signature rejected in the same slot');
    }
  });

  it('P1.3: junk sk_live_ cookies cannot evict a stolen session cookie from the KV lookup', async () => {
    const kv = new MapKv();
    const issuer = new TarpitEngine(cfg, { canaryStore: kv });
    const { cookie } = await login(issuer, cfg);
    const value = cookie.split('=')[1]!;
    const padded = [...Array.from({ length: 8 }, (_, i) => `j${i}=${junkLive(i)}`), `sid=${value}`].join('; ');

    const sink = events();
    const fresh = new TarpitEngine(cfg, { canaryStore: kv, onEvent: sink.onEvent });
    await hit(fresh, '/api/real-route', { headers: { cookie: padded } }, { ip: '198.51.100.99' });
    assert.equal(sink.list.length, 1, 'replay event fired on a fresh KV isolate');
    assert.ok(sink.list[0]!.canaryReplays.some((c) => c.value === value && c.type === 'session_cookie'));
    assert.equal(sink.list[0]!.canaryReplays[0]!.originallyIssuedToIp, '198.51.100.20', 'issuer attribution from KV');

    // Strict gate: issuing isolate and fresh KV isolate agree (200)
    assert.equal((await hit(issuer, hop, { headers: { cookie: padded } }, { ip: '198.51.100.98' })).status, 200);
    assert.equal((await hit(new TarpitEngine(cfg, { canaryStore: kv }), hop, { headers: { cookie: padded } })).status, 200);

    // Query-string padding never consumes the presented-credential budget either
    const junkQuery = Array.from({ length: 20 }, (_, i) => `q${i}=${junkLive(100 + i)}`).join('&');
    const viaHeader = await hit(new TarpitEngine(cfg, { canaryStore: kv }), withQuery(hop, junkQuery), { headers: { 'x-auth-token': value } });
    assert.equal(viaHeader.status, 200, 'presented header value looked up ahead of 20 junk query candidates');
  });

  it('P1.3: padding past the presented-credential budget yields the same 401 on every isolate', async () => {
    const kv = new MapKv();
    const issuer = new TarpitEngine(cfg, { canaryStore: kv });
    const { cookie } = await login(issuer, cfg);
    const value = cookie.split('=')[1]!;
    const deep = [...Array.from({ length: 16 }, (_, i) => `j${i}=${junkLive(200 + i)}`), `sid=${value}`].join('; ');
    const onIssuer = await hit(issuer, hop, { headers: { cookie: deep } }, { ip: '198.51.100.97' });
    assert.equal(onIssuer.status, 401, 'issuer judges only the first 16 presented values, like KV');
    const replays = (onIssuer.event as unknown as TarpitEvent).canaryReplays;
    assert.ok(replays.some((c) => c.value === value), 'the replay is still reported locally');
    assert.equal((await hit(new TarpitEngine(cfg, { canaryStore: kv }), hop, { headers: { cookie: deep } })).status, 401);
  });

  it('P1.4: an attacker-owned local canary does not hide a KV-only stolen one', async () => {
    const kv = new MapKv();
    const a = new TarpitEngine(cfg, { canaryStore: kv });
    const b = new TarpitEngine(cfg, { canaryStore: kv });
    const own = (await login(a, cfg, '203.0.113.200')).cookie.split('=')[1]!;
    const stolen = (await login(b, cfg, '192.0.2.44')).cookie.split('=')[1]!;
    const sink = events();
    const aWithEvents = new TarpitEngine(cfg, { canaryStore: kv, onEvent: sink.onEvent });
    // Make the attacker's cookie local on this isolate first (registry hit, attributed, not stateless)
    await hit(aWithEvents, '/api/real-route', { headers: { cookie: `sid=${own}` } }, { ip: '203.0.113.200' });
    const getsBefore = kv.gets;
    sink.list.length = 0;
    await hit(aWithEvents, '/api/real-route', { headers: { cookie: `sid=${own}; sid2=${stolen}` } }, { ip: '203.0.113.200' });
    assert.ok(kv.gets > getsBefore, 'KV consulted for the unmatched presented cookie');
    const replays = sink.list[0]!.canaryReplays;
    assert.ok(replays.some((c) => c.value === own), 'own canary reported');
    const victim = replays.find((c) => c.value === stolen);
    assert.ok(victim, 'stolen KV-only canary reported too');
    assert.equal(victim.originallyIssuedToIp, '192.0.2.44', 'with its original issuer IP');
  });

  it('P1.4: once every presented value matched locally, hex scan padding costs no KV read', async () => {
    const kv = new MapKv();
    const issuer = new TarpitEngine(cfg, { canaryStore: kv });
    const own = (await login(issuer, cfg)).cookie.split('=')[1]!;
    const getsBefore = kv.gets;
    const hexJunk = Array.from({ length: 6 }, (_, i) => `h${i}=${'ab'.repeat(8)}${i}${i}${i}${i}`).join('&');
    await hit(issuer, `/api/real-route?${hexJunk}`, { headers: { cookie: `sid=${own}` } }, { ip: '203.0.113.201' });
    assert.equal(kv.gets, getsBefore, 'settled locally: generic hex candidates are not looked up');
  });

  it('doctor warns when AUTH_GATE_MODE=strict runs with ENABLE_AI_LURES=false', () => {
    const good = { TARPIT_SEED: 'doctor-seed-0123456789abcdef-xyz', DASHBOARD_TOKEN: 'doctor-dashboard-token-0123456789' };
    const strictOff = runConfigDoctor({ ...good, AUTH_GATE_MODE: 'strict', ENABLE_AI_LURES: 'false' }, '22.18.0');
    const c = strictOff.checks.find((x) => x.id === 'strict_ai_lures')!;
    assert.equal(c.status, 'warn');
    assert.match(c.message, /401 on any other isolate/);
    assert.match(c.fix ?? '', /ENABLE_AI_LURES=true/);
    assert.equal(strictOff.ok, true, 'a warning, not a failure');
    for (const env of [{ AUTH_GATE_MODE: 'strict' }, { ENABLE_AI_LURES: 'false' }, { AUTH_GATE_MODE: 'permissive', ENABLE_AI_LURES: 'off' }]) {
      assert.equal(runConfigDoctor({ ...good, ...env }, '22.18.0').checks.find((x) => x.id === 'strict_ai_lures'), undefined);
    }
  });
});
