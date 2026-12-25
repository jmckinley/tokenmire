import { after, before, describe, it, mock } from 'node:test';
import assert from 'node:assert/strict';
import cloudflareWorker, { createCloudflareWorker, TokenMireStateDO } from '../src/adapters/cloudflare.ts';
import type { CloudflareEnv } from '../src/adapters/cloudflare.ts';
import { configFromEnv } from '../src/core/config.ts';
import { handleAdminAndSiemRequest } from '../src/core/dashboard.ts';
import { maskHoneyValue } from '../src/core/honey-credentials.ts';
import {
  DurableStateClient,
  MAX_INGEST_NUMBER,
  PUSH_BREAKER_COOLDOWN_MS,
  PUSH_BREAKER_THRESHOLD,
  INTERNAL_INGEST_URL,
  INTERNAL_SNAPSHOT_URL,
  MAX_INGEST_BYTES,
  normalizeEvent,
  snapshotTelemetryView,
  TokenMireStateAggregator,
} from '../src/core/state-sync.ts';
import type {
  AggregatedStateSnapshot,
  DurableObjectIdLike,
  DurableObjectNamespaceLike,
  DurableObjectStubLike,
} from '../src/core/state-sync.ts';
import { MAX_PERSISTED_BYTES, persistableSnapshot, STATE_STORAGE_KEY } from '../src/core/state-persist.ts';
import type { DurableObjectStorageLike } from '../src/core/state-persist.ts';
import { formatIocBlocklist } from '../src/core/siem.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';
import type { GeneratedDecoy, TarpitEvent } from '../src/core/types.ts';

const BASE = 'https://edge.example.com';
const TOKEN = 'v13-dashboard-token-0123456789abcdef';
const AUTH = { authorization: `Bearer ${TOKEN}` };
const IP_A = '203.0.113.10';
const IP_B = '203.0.113.20';
const IP_C = '203.0.113.30';

const HONEY = {
  HONEY_AWS_ACCESS_KEY_ID: ['AKIA', 'HONEYV13TESTKEY7'].join(''),
  HONEY_AWS_SECRET_ACCESS_KEY: ['hOnEy/V13SeCrEt+KeY', '0123456789abcdefghijKLMN'].join(''),
  HONEY_GITHUB_TOKEN: ['ghp_', 'HoneyV13GithubToken0123456789abcdefABC'].join(''),
  HONEY_OPENAI_API_KEY: ['sk-proj-', 'HoneyV13OpenAiKey0123456789abcdefghijklmnopqrstuvwxyzABCDEF'].join(''),
} as const;
const HONEY_VALUES: readonly string[] = Object.values(HONEY);

const BASE_ENV: Record<string, string> = {
  TARPIT_SEED: 'v1-3-durable-state-seed',
  DASHBOARD_TOKEN: TOKEN,
  BASE_TTFB_MS: '0',
  DRIP_DELAY_MS: '0',
  DRIP_CHUNKS: '1',
  ...HONEY,
};

/** Durable Object namespace double backed by a real TokenMireStateDO; counts every touch of the binding. */
class CountingDoNamespace implements DurableObjectNamespaceLike {
  idCalls = 0;
  getCalls = 0;
  fetchCalls = 0;
  readonly ingestBodies: string[] = [];
  target: TokenMireStateDO;

  constructor(target: TokenMireStateDO = new TokenMireStateDO()) {
    this.target = target;
  }

  get touches(): number {
    return this.idCalls + this.getCalls + this.fetchCalls;
  }

  idFromName(name: string): DurableObjectIdLike {
    this.idCalls++;
    return { toString: () => `do:${name}` };
  }

  get(_id: DurableObjectIdLike): DurableObjectStubLike {
    this.getCalls++;
    return {
      fetch: async (input: Request | string, init?: RequestInit) => {
        this.fetchCalls++;
        const req = typeof input === 'string' ? new Request(input, init) : input;
        if (req.method === 'POST') this.ingestBodies.push(await req.clone().text());
        return this.target.fetch(req);
      },
    };
  }
}

function stubNamespace(fetchImpl: () => Promise<Response>, onCall?: () => void): DurableObjectNamespaceLike {
  return {
    idFromName: (name) => {
      onCall?.();
      return { toString: () => name };
    },
    get: () => ({ fetch: fetchImpl }),
  };
}

function makeCtx(): { ctx: { waitUntil(p: Promise<unknown>): void }; flush(): Promise<void> } {
  const pending: Promise<unknown>[] = [];
  return {
    ctx: { waitUntil: (p) => void pending.push(p) },
    async flush() {
      while (pending.length > 0) await Promise.allSettled(pending.splice(0));
    },
  };
}

type Worker = ReturnType<typeof createCloudflareWorker>;

async function send(
  worker: Worker,
  env: CloudflareEnv,
  path: string,
  init: { ip?: string; headers?: Record<string, string>; method?: string; body?: string } = {},
  fetchFn?: typeof fetch,
): Promise<{ status: number; text: string; headers: Headers }> {
  const { ctx, flush } = makeCtx();
  const headers = new Headers(init.headers);
  headers.set('cf-connecting-ip', init.ip ?? IP_A);
  const res = await worker.fetch(
    new Request(`${BASE}${path}`, { method: init.method ?? 'GET', headers, body: init.body }),
    env,
    ctx,
    fetchFn,
  );
  const text = await res.text();
  await flush();
  return { status: res.status, text, headers: res.headers };
}

function decoys(category: string, env: Record<string, string> = BASE_ENV): GeneratedDecoy[] {
  const config = configFromEnv({ ...env, TRUSTED_PROXY: 'cloudflare', EPOCH_REFRESH_COOLDOWN_MIN: '0' });
  return new TarpitEngine(config).getCatalog().decoys.filter((d) => d.category === category);
}

async function stats(worker: Worker, env: CloudflareEnv): Promise<AggregatedStateSnapshot> {
  const res = await send(worker, env, '/_tarpit/api/stats?limit=1000', { headers: AUTH });
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as AggregatedStateSnapshot;
}

function decodeAll(text: string): string {
  return text
    .replace(/%([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(Number.parseInt(h, 16)))
    .replace(/\\u00([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(Number.parseInt(h, 16)))
    .replace(/\\\//g, '/');
}

function assertNoHoneyLeak(text: string, where: string): void {
  const views = [text, decodeAll(text)];
  for (const v of HONEY_VALUES) {
    for (let i = 0; i + 12 <= v.length; i++) {
      const window = v.slice(i, i + 12);
      for (const view of views) assert.ok(!view.includes(window), `${where} leaks a fragment of ${maskHoneyValue(v)}`);
    }
  }
}

function makeEvent(ip: string, overrides: Partial<TarpitEvent> = {}): TarpitEvent {
  const timestamp = overrides.timestamp ?? '2026-12-25T10:00:00.000Z';
  return {
    timestamp,
    ip,
    method: 'GET',
    path: '/.env.backup',
    query: '',
    category: 'env_config',
    statusCode: 200,
    userAgent: 'python-httpx/0.27',
    artexIndicators: ['ua:python-httpx'],
    aiAgentScore: 40,
    interRequestMs: null,
    burstCount2s: 1,
    canaryReplays: [],
    estimatedBytesServed: 512,
    estimatedTokensBurned: 128,
    estimatedDripMs: 50,
    windowId: 1,
    epoch: 0,
    severity: 'high',
    triggerReason: 'decoy_hit',
    session: {
      ip,
      clusterKey: `cluster:${ip}`,
      firstSeen: timestamp,
      lastSeen: timestamp,
      hitCount: 1,
      labyrinthHits: 0,
      credentialAttempts: 0,
      canaryReplays: 0,
      maxAiAgentScore: 40,
      categoriesVisited: ['env_config'],
      totalBytesServed: 512,
      totalTokensBurned: 128,
      totalTimeTrappedMs: 50,
      indicators: ['ua:python-httpx'],
    },
    ...overrides,
  };
}

function ingestRequest(body: string | ReadableStream<Uint8Array>, headers: Record<string, string> = {}): Request {
  return new Request(INTERNAL_INGEST_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body,
    duplex: 'half',
  } as RequestInit & { duplex: 'half' });
}

before(() => {
  // onEvent logs every hit as JSON (Workers Logs); keep test output readable
  mock.method(console, 'log', () => {});
});
after(() => mock.restoreAll());

describe('v1.3 TARPIT_DO: multi-isolate aggregation', () => {
  it('3 independent isolates writing decoy + canary events serve unified stats, ECS, STIX and critical IOC feeds', async () => {
    const ns = new CountingDoNamespace();
    const env: CloudflareEnv = { ...BASE_ENV, TARPIT_DO: ns };
    const [iso1, iso2, iso3] = [createCloudflareWorker(), createCloudflareWorker(), createCloudflareWorker()];
    const env1 = decoys('env_config');
    const backups = decoys('backup_dump');

    // Isolate 1: IP_A x2 ; isolate 2: IP_A x1 + IP_B x1 ; isolate 3: IP_C replays a BYO honey key (CRITICAL)
    assert.equal((await send(iso1, env, env1[0]!.path, { ip: IP_A })).status, 200);
    assert.equal((await send(iso1, env, env1[1]!.path, { ip: IP_A })).status, 200);
    assert.equal((await send(iso2, env, backups[0]!.path, { ip: IP_A })).status, 200);
    assert.equal((await send(iso2, env, env1[2]!.path, { ip: IP_B })).status, 200);
    const replay = await send(iso3, env, '/api/orders', { ip: IP_C, headers: { 'x-api-key': HONEY.HONEY_GITHUB_TOKEN } });
    assert.equal(replay.status, 404, 'real route stays a plain 404 (no upstream), but the replay is recorded');
    assert.equal(ns.ingestBodies.length, 5, 'every recorded event was forwarded via waitUntil');

    // Any isolate (even one that never saw IP_A / IP_B) now reports the same global picture
    for (const iso of [iso1, iso2, iso3]) {
      const s = await stats(iso, env);
      assert.equal(s.totals.totalHits, 5);
      assert.equal(s.totals.totalCritical >= 1, true);
      assert.equal(s.totals.bufferedEvents, 5);
      assert.equal(s.recentEvents.length, 5);
      assert.deepEqual(s.sessions.map((x) => x.ip).sort(), [IP_A, IP_B, IP_C]);
      const a = s.sessions.find((x) => x.ip === IP_A)!;
      assert.equal(a.hitCount, 3, 'IP_A merged across isolates 1 and 2 without double counting');
      assert.ok(a.categoriesVisited.includes('env_config') && a.categoriesVisited.includes('backup_dump'));
      const c = s.sessions.find((x) => x.ip === IP_C)!;
      assert.equal(c.canaryReplays, 1);
      assert.ok(c.indicators.includes('canary:replayed:byo_honey_key'));
      assert.ok(s.totals.totalTokensBurned >= a.totalTokensBurned);
    }

    const ecs = await send(iso3, env, '/_tarpit/siem/ecs', { headers: AUTH });
    assert.equal(ecs.status, 200);
    const docs = ecs.text.trim().split('\n').map((l) => JSON.parse(l) as { source?: { ip?: string } });
    assert.equal(docs.length, 5);
    assert.deepEqual([...new Set(docs.map((d) => d.source?.ip))].sort(), [IP_A, IP_B, IP_C]);

    for (const feed of ['ndjson', 'cef', 'ocsf']) {
      const r = await send(iso2, env, `/_tarpit/siem/${feed}`, { headers: AUTH });
      assert.equal(r.status, 200, feed);
      assert.equal(r.text.trim().split('\n').length, 5, `${feed} is global`);
    }

    const stix = await send(iso1, env, '/_tarpit/siem/stix', { headers: AUTH });
    assert.equal(stix.status, 200);
    const bundle = JSON.parse(stix.text) as { type: string; objects: Array<Record<string, unknown>> };
    assert.equal(bundle.type, 'bundle');
    const indicators = bundle.objects.filter((o) => o.type === 'indicator');
    for (const ip of [IP_A, IP_B, IP_C]) {
      assert.ok(indicators.some((o) => o.pattern === `[ipv4-addr:value = '${ip}']`), `STIX indicator for ${ip}`);
    }
    const cIndicator = indicators.find((o) => String(o.pattern).includes(IP_C))!;
    const patterns = new Map(
      bundle.objects
        .filter((o) => o.type === 'attack-pattern')
        .map((o) => [o.id, (o.external_references as Array<{ external_id?: string }>)[0]!.external_id]),
    );
    const cTechniques = bundle.objects
      .filter((o) => o.type === 'relationship' && o.source_ref === cIndicator.id)
      .map((o) => patterns.get(o.target_ref));
    assert.ok(cTechniques.length > 0 && cTechniques.every((t) => /^T\d{4}/.test(String(t))), 'MITRE ATT&CK links for IP_C');

    const ioc = await send(iso1, env, '/_tarpit/siem/ioc?min_severity=critical', { headers: AUTH });
    assert.equal(ioc.status, 200);
    const iocIps = ioc.text.trim().split('\n');
    assert.ok(iocIps.includes(IP_C), 'the CRITICAL honey replay from isolate 3 is blocklisted via isolate 1');
    for (const ip of iocIps) assert.ok([IP_A, IP_B, IP_C].includes(ip));

    // Invalid IOC filters still fail closed through the global path
    assert.equal((await send(iso1, env, '/_tarpit/siem/ioc?min_severity=bogus', { headers: AUTH })).status, 400);
  });

  it('serves the dashboard and canary feeds locally (no DO read) and accepts cookie / query-token auth', async () => {
    const ns = new CountingDoNamespace();
    const env: CloudflareEnv = { ...BASE_ENV, TARPIT_DO: ns };
    const iso = createCloudflareWorker();
    const dash = await send(iso, env, '/_tarpit/dashboard', { headers: AUTH });
    assert.equal(dash.status, 200);
    assert.match(dash.text, /TokenMire/);
    assert.equal((await send(iso, env, '/_tarpit/siem/canaries', { headers: AUTH })).status, 200);
    assert.equal(ns.touches, 0, 'only stats / SIEM / IOC feeds read the global snapshot');

    assert.equal((await send(iso, env, `/_tarpit/api/stats?token=${TOKEN}`)).status, 200);
    assert.equal((await send(iso, env, '/_tarpit/api/stats/', { headers: { cookie: `tm_auth=${TOKEN}` } })).status, 200);
    assert.equal(ns.fetchCalls, 2);
  });
});

describe('v1.3 TARPIT_DO: stealth and auth isolation', () => {
  it('unauthenticated admin probes and /_internal/* on the public Worker are plain 404s with ZERO DO calls', async () => {
    const ns = new CountingDoNamespace();
    const env: CloudflareEnv = { ...BASE_ENV, TARPIT_DO: ns };
    const iso = createCloudflareWorker();
    const probes: Array<[string, Record<string, string>, string?]> = [
      ['/_tarpit/api/stats', {}],
      ['/_tarpit/api/stats', { authorization: 'Bearer wrong-token-0123456789abcdef' }],
      ['/_tarpit/api/stats', { cookie: 'tm_auth=%E0%A4%A' }],
      ['/_tarpit/siem/ioc?min_severity=critical', {}],
      ['/_tarpit/siem/stix?token=nope', {}],
      ['/_internal/snapshot', {}],
      ['/_internal/snapshot', AUTH],
      ['/_internal/ingest', {}, 'POST'],
    ];
    for (const [path, headers, method] of probes) {
      const res = await send(iso, env, path, {
        headers,
        method,
        body: method === 'POST' ? JSON.stringify(makeEvent(IP_B)) : undefined,
      });
      assert.equal(res.status, 404, `${method ?? 'GET'} ${path}`);
      assert.equal(res.text, 'Not Found');
    }
    // Authenticated non-GET is not a global-feed request either
    assert.equal((await send(iso, env, '/_tarpit/api/stats', { headers: AUTH, method: 'POST', body: '{}' })).status, 404);
    assert.equal(ns.touches, 0, 'TARPIT_DO was never touched');
    assert.equal(ns.target instanceof TokenMireStateDO, true);
  });

  it('never reads TARPIT_DO when DASHBOARD_TOKEN is unset, even with a bearer token', async () => {
    const ns = new CountingDoNamespace();
    const { DASHBOARD_TOKEN: _omit, ...noToken } = BASE_ENV;
    const env: CloudflareEnv = { ...noToken, TARPIT_DO: ns };
    const res = await send(createCloudflareWorker(), env, '/_tarpit/api/stats', { headers: AUTH });
    assert.equal(res.status, 404);
    assert.equal(ns.touches, 0);
  });

  it('forwards /_internal/* to UPSTREAM_ORIGIN like any other non-decoy path', async () => {
    const ns = new CountingDoNamespace();
    const env: CloudflareEnv = { ...BASE_ENV, UPSTREAM_ORIGIN: 'https://origin.example.com', TARPIT_DO: ns };
    const seen: string[] = [];
    const upstream: typeof fetch = async (input) => {
      seen.push((input as Request).url);
      return new Response('origin', { status: 200 });
    };
    const res = await send(createCloudflareWorker(), env, '/_internal/snapshot', {}, upstream);
    assert.equal(res.text, 'origin');
    assert.deepEqual(seen, ['https://origin.example.com/_internal/snapshot']);
    assert.equal(ns.touches, 0);
  });
});

describe('v1.3 TARPIT_DO: fail-open resilience', () => {
  const broken: Array<[string, DurableObjectNamespaceLike]> = [
    [
      'idFromName throws',
      {
        idFromName: () => {
          throw new Error('binding gone');
        },
        get: () => {
          throw new Error('unreachable');
        },
      },
    ],
    ['stub.fetch rejects', stubNamespace(async () => Promise.reject(new Error('DO overloaded')))],
    ['500 response', stubNamespace(async () => new Response('boom', { status: 500 }))],
    ['malformed snapshot JSON', stubNamespace(async () => new Response('{"totals":"nope"', { status: 200 }))],
    ['wrong snapshot shape', stubNamespace(async () => Response.json({ epoch: 1, totals: {}, sessions: [], recentEvents: [] }))],
  ];

  for (const [label, ns] of broken) {
    it(`${label}: decoys still return 200 and /api/stats falls back to isolate-local state`, async () => {
      const env: CloudflareEnv = { ...BASE_ENV, TARPIT_DO: ns };
      const iso = createCloudflareWorker();
      const [d1, d2] = decoys('env_config');
      const hit1 = await send(iso, env, d1!.path, { ip: IP_A });
      const hit2 = await send(iso, env, d2!.path, { ip: IP_B });
      assert.equal(hit1.status, 200);
      assert.equal(hit2.status, 200);
      assert.ok(hit1.text.length > 0);

      const s = await stats(iso, env);
      assert.equal(s.totals.totalHits, 2, 'local isolate totals');
      assert.deepEqual(s.sessions.map((x) => x.ip).sort(), [IP_A, IP_B]);
      assert.equal((await send(iso, env, '/_tarpit/siem/ndjson', { headers: AUTH })).text.trim().split('\n').length, 2);
    });
  }

  it('DurableStateClient times out hung DOs, never rejects, and validates snapshots', async () => {
    const hung = new DurableStateClient(stubNamespace(() => new Promise<Response>(() => {})), { timeoutMs: 20 });
    await hung.pushEvent(makeEvent(IP_A));
    assert.equal(await hung.fetchSnapshot(), null);

    const ok = new DurableStateClient(stubNamespace(async () => new Response(null, { status: 204 })));
    await ok.pushEvent(makeEvent(IP_A));
    const notFound = new DurableStateClient(stubNamespace(async () => new Response('x', { status: 404 })));
    assert.equal(await notFound.fetchSnapshot(), null);

    const agg = new TokenMireStateAggregator();
    agg.ingest(makeEvent(IP_A));
    const valid = new DurableStateClient(stubNamespace(async () => Response.json(agg.snapshot())));
    const snap = await valid.fetchSnapshot();
    assert.equal(snap?.totals.totalHits, 1);
    assert.equal(snap?.maxSeverityByIp?.[IP_A], 'high');
  });

  it('the default export Worker is a ready-made isolate and still serves decoys with a broken DO', async () => {
    const env: CloudflareEnv = { ...BASE_ENV, TARPIT_DO: stubNamespace(async () => Promise.reject(new Error('x'))) };
    const res = await send(cloudflareWorker, env, decoys('env_config')[0]!.path);
    assert.equal(res.status, 200);
  });
});

describe('v1.3 TARPIT_DO: bounded memory and input validation', () => {
  it('caps >2,100 distinct IPs at 2,000 LRU sessions and 1,000 buffered events with exact totals', () => {
    const agg = new TokenMireStateAggregator();
    const N = 2150;
    const ipOf = (i: number) => `198.51.${Math.floor(i / 250)}.${i % 250}`;
    for (let i = 0; i < N; i++) {
      agg.ingest(makeEvent(ipOf(i), { epoch: i % 7, severity: i % 10 === 0 ? 'critical' : 'medium' }));
      if (i === N - 1000) agg.ingest(makeEvent(ipOf(0))); // touch: IP #0 becomes recent and survives eviction
    }
    const snap = agg.snapshot();
    assert.equal(snap.sessions.length, 2000);
    assert.equal(snap.recentEvents.length, 1000);
    assert.equal(snap.totals.bufferedEvents, 1000);
    assert.equal(snap.totals.totalHits, N + 1);
    assert.equal(snap.totals.totalTokensBurned, (N + 1) * 128);
    assert.equal(snap.totals.totalCritical, Math.ceil(N / 10));
    assert.equal(snap.epoch, 6);
    const ips = new Set(snap.sessions.map((s) => s.ip));
    assert.ok(ips.has(ipOf(0)), 'recently touched session kept');
    assert.ok(!ips.has(ipOf(1)), 'least recently used session evicted');
    assert.ok(ips.has(ipOf(N - 1)));
    assert.equal(snap.sessions.find((s) => s.ip === ipOf(0))!.hitCount, 2);
    assert.ok(Object.keys(snap.maxSeverityByIp ?? {}).length <= 2000);
  });

  it('POST /_internal/ingest: 204 valid, 413 oversize (declared or streamed), 400 malformed / missing fields', async () => {
    const agg = new TokenMireStateAggregator();
    const good = await agg.handleInternalRequest(ingestRequest(JSON.stringify(makeEvent(IP_A))));
    assert.equal(good.status, 204);

    const big = JSON.stringify(makeEvent(IP_B, { userAgent: 'x'.repeat(MAX_INGEST_BYTES) }));
    assert.equal((await agg.handleInternalRequest(ingestRequest(big))).status, 413);
    assert.equal((await agg.handleInternalRequest(ingestRequest('{}', { 'content-length': String(MAX_INGEST_BYTES + 1) }))).status, 413);
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        for (let i = 0; i < 5; i++) c.enqueue(new Uint8Array(10_000).fill(0x20));
        c.close();
      },
    });
    assert.equal((await agg.handleInternalRequest(ingestRequest(stream))).status, 413);
    const exact = ' '.repeat(MAX_INGEST_BYTES - 2) + '{}';
    assert.equal((await agg.handleInternalRequest(ingestRequest(exact))).status, 400, 'exactly 32 KB is read, then validated');

    const bad: string[] = [
      'not json',
      '[1,2,3]',
      'null',
      '"str"',
      JSON.stringify({ ...makeEvent(IP_A), ip: undefined }),
      JSON.stringify({ ...makeEvent(IP_A), path: '' }),
      JSON.stringify({ ...makeEvent(IP_A), timestamp: 'yesterday' }),
      JSON.stringify({ ...makeEvent(IP_A), ip: 42 }),
    ];
    for (const body of bad) {
      assert.equal((await agg.handleInternalRequest(ingestRequest(body))).status, 400, body.slice(0, 40));
    }
    const invalidUtf8 = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new Uint8Array([0x7b, 0xff, 0xfe, 0x7d]));
        c.close();
      },
    });
    assert.equal((await agg.handleInternalRequest(ingestRequest(invalidUtf8))).status, 400);
    assert.equal((await agg.handleInternalRequest(new Request(INTERNAL_INGEST_URL, { method: 'POST' }))).status, 400);
    assert.equal(agg.snapshot().totals.totalHits, 1, 'only the valid event was ingested');
  });

  it('routes: 405 for wrong methods, 404 for unknown paths, 200 JSON snapshot', async () => {
    const agg = new TokenMireStateAggregator();
    assert.equal((await agg.handleInternalRequest(new Request(INTERNAL_INGEST_URL))).status, 405);
    assert.equal((await agg.handleInternalRequest(new Request(INTERNAL_SNAPSHOT_URL, { method: 'POST', body: '{}' }))).status, 405);
    assert.equal((await agg.handleInternalRequest(new Request('https://do.internal/_internal/other'))).status, 404);
    assert.equal((await agg.handleInternalRequest(new Request('https://do.internal/'))).status, 404);
    const res = await new TokenMireStateDO().fetch(new Request(INTERNAL_SNAPSHOT_URL, { method: 'HEAD' }));
    assert.equal(res.status, 405);
    const snap = await agg.handleInternalRequest(new Request(INTERNAL_SNAPSHOT_URL));
    assert.equal(snap.status, 200);
    assert.match(snap.headers.get('content-type') ?? '', /application\/json/);
    assert.deepEqual((await snap.json()) as AggregatedStateSnapshot, agg.snapshot());
  });

  it('normalizeEvent coerces hostile scalars, caps lists and rebuilds a missing session', () => {
    const ev = normalizeEvent({
      ip: IP_A,
      path: '/x',
      timestamp: '2026-12-25T00:00:00Z',
      estimatedTokensBurned: -5,
      estimatedDripMs: Number.NaN,
      aiAgentScore: 1e9,
      severity: 'apocalyptic',
      artexIndicators: Array.from({ length: 500 }, (_, i) => `i${i}`).concat([7 as unknown as string]),
      canaryReplays: [{ type: 'aws_access_key', value: 'AKIA…', originallyIssuedToIp: IP_B }, 'junk'],
      interRequestMs: 'soon',
      capturedSnippet: 'y'.repeat(5000),
      agentProtocol: { kind: 'mcp', method: 'tools/list' },
      mitreAttack: [{ id: 'T1595' }, { id: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance' }, null],
      mitreEngage: [],
      fingerprint: { ja4: 't13d' },
    })!;
    assert.equal(ev.estimatedTokensBurned, 0);
    assert.equal(ev.estimatedDripMs, 0);
    assert.equal(ev.aiAgentScore, 100);
    assert.equal(ev.severity, 'medium');
    assert.equal(ev.artexIndicators.length, 64);
    assert.equal(ev.canaryReplays.length, 1);
    assert.equal(ev.interRequestMs, null);
    assert.equal(ev.capturedSnippet?.length, 512);
    assert.equal(ev.mitreAttack?.length, 1);
    assert.deepEqual(ev.mitreAttack?.[0], { id: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance' }, 'partial entry dropped');
    assert.equal(ev.session.ip, IP_A);
    assert.equal(ev.session.clusterKey, IP_A);
    assert.deepEqual(ev.session.fingerprint, { ja4: 't13d' });
    assert.equal(normalizeEvent('x'), null);

    // Direct ingest of an invalid event is ignored, not thrown
    const agg = new TokenMireStateAggregator({ maxSessions: 1 });
    agg.ingest({ ...makeEvent(IP_A), ip: '' });
    agg.ingest(makeEvent(IP_A, { category: 'labyrinth_hop', canaryReplays: [{ type: 'aws_access_key', value: 'm', originallyIssuedToIp: IP_B }] }));
    agg.ingest(makeEvent(IP_A, { timestamp: '2026-12-24T09:00:00.000Z', session: { ...makeEvent(IP_A).session, credentialAttempts: 4, hitCount: 9 } }));
    const [s] = agg.snapshot().sessions;
    assert.equal(s!.hitCount, 9, "producer isolate's cumulative counter wins when higher");
    assert.equal(s!.labyrinthHits, 1);
    assert.equal(s!.canaryReplays, 1);
    assert.equal(s!.credentialAttempts, 4);
    assert.equal(s!.firstSeen, '2026-12-24T09:00:00.000Z');
    assert.equal(s!.lastSeen, '2026-12-25T10:00:00.000Z');
    agg.ingest(makeEvent(IP_B));
    assert.deepEqual(agg.snapshot().sessions.map((x) => x.ip), [IP_B], 'maxSessions bound applies');
  });

  it('snapshotTelemetryView applies since / limit and ranks IPs from events and the severity map', () => {
    const agg = new TokenMireStateAggregator();
    agg.ingest(makeEvent(IP_A, { timestamp: '2026-12-25T10:00:00.000Z', severity: 'medium' }));
    agg.ingest(makeEvent(IP_A, { timestamp: '2026-12-25T10:00:05.000Z', severity: 'critical' }));
    agg.ingest(makeEvent(IP_B, { timestamp: '2026-12-25T10:00:09.000Z' }));
    const snap = agg.snapshot();
    const view = snapshotTelemetryView(snap);
    assert.equal(view.getEvents('2026-12-25T10:00:01.000Z').length, 2);
    assert.equal(view.getEvents('garbage').length, 3);
    assert.equal(view.getEvents(undefined, 1)[0]!.ip, IP_B);
    assert.equal(view.getMaxSeverityMap().get(IP_A), 'critical');
    assert.deepEqual(view.getTotals(), snap.totals);

    const legacy = snapshotTelemetryView({ ...snap, maxSeverityByIp: undefined });
    assert.equal(legacy.getMaxSeverityMap().get(IP_A), 'critical', 'derived from events when the map is absent');
  });
});

describe('v1.3 TARPIT_DO: honey scrubbing', () => {
  it('BYO honey keys are scrubbed before reaching TARPIT_DO: zero raw secrets in ingest bodies or DO state', async () => {
    const ns = new CountingDoNamespace();
    const env: CloudflareEnv = { ...BASE_ENV, TARPIT_DO: ns };
    const iso = createCloudflareWorker();
    const [d] = decoys('env_config');

    // Real-route replays (every honey value, via header + UA), and a decoy hit carrying honey in query / UA / body
    for (const v of HONEY_VALUES) {
      await send(iso, env, `/api/orders?k=${encodeURIComponent(v)}`, { ip: IP_C, headers: { 'x-api-key': v, 'user-agent': `curl/8 ${v}` } });
    }
    const decoyHit = await send(iso, env, `${d!.path}?token=${encodeURIComponent(HONEY.HONEY_AWS_SECRET_ACCESS_KEY)}`, {
      ip: IP_A,
      method: 'POST',
      headers: { 'user-agent': HONEY.HONEY_GITHUB_TOKEN, authorization: `Bearer ${HONEY.HONEY_OPENAI_API_KEY}` },
      body: `password=${HONEY.HONEY_AWS_ACCESS_KEY_ID}&secret=${HONEY.HONEY_AWS_SECRET_ACCESS_KEY}`,
    });
    assert.ok(decoyHit.status < 500);
    assert.ok(ns.ingestBodies.length >= HONEY_VALUES.length + 1, 'events reached the DO');

    for (const body of ns.ingestBodies) assertNoHoneyLeak(body, 'ingest body');
    const doState = await (await ns.target.fetch(new Request(INTERNAL_SNAPSHOT_URL))).text();
    assertNoHoneyLeak(doState, 'TARPIT_DO snapshot');
    assert.match(doState, /byo_honey_key/);
    assert.ok(doState.includes(maskHoneyValue(HONEY.HONEY_GITHUB_TOKEN)), 'only masked values are stored');

    const s = await stats(iso, env);
    assertNoHoneyLeak(JSON.stringify(s), 'global /api/stats');
    assert.ok(s.totals.totalCritical >= HONEY_VALUES.length);
  });
});

describe('v1.3 TARPIT_DO: Phase 2 review regressions (P1.1-P1.4)', () => {
  const SCOPE = 'x-tokenmire-state';

  it('P1.1/P1.3: a DO reset mid-run never overrides populated local state; scope header says global vs local', async () => {
    const ns = new CountingDoNamespace();
    const env: CloudflareEnv = { ...BASE_ENV, TARPIT_DO: ns };
    const iso = createCloudflareWorker();
    const [d1, d2, d3] = decoys('env_config');
    for (const [d, ip] of [[d1, IP_A], [d2, IP_B], [d3, IP_C]] as const) assert.equal((await send(iso, env, d!.path, { ip })).status, 200);

    const before = await send(iso, env, '/_tarpit/api/stats', { headers: AUTH });
    assert.equal(before.headers.get(SCOPE), 'global');
    assert.equal((JSON.parse(before.text) as AggregatedStateSnapshot).totals.totalHits, 3);

    // DO evicted / redeployed: same binding object, brand new (empty) Durable Object instance behind it
    ns.target = new TokenMireStateDO();
    const after = await send(iso, env, '/_tarpit/api/stats?limit=1000', { headers: AUTH });
    assert.equal(after.status, 200);
    assert.equal(after.headers.get(SCOPE), 'local', 'fell back to the isolate');
    const s = JSON.parse(after.text) as AggregatedStateSnapshot;
    assert.equal(s.totals.totalHits, 3, 'empty DO did not zero the stats');
    assert.deepEqual(s.sessions.map((x) => x.ip).sort(), [IP_A, IP_B, IP_C]);

    const ioc = await send(iso, env, '/_tarpit/siem/ioc', { headers: AUTH });
    assert.equal(ioc.headers.get(SCOPE), 'local');
    assert.deepEqual(ioc.text.trim().split('\n').sort(), [IP_A, IP_B, IP_C], 'blocklist did not shrink to nothing');

    // Once the new DO has caught up (>= local totals) the global view is served again
    const iso2 = createCloudflareWorker();
    for (const ip of [IP_A, IP_B, IP_C]) await send(iso2, env, d1!.path, { ip });
    const caught = await send(iso, env, '/_tarpit/siem/ndjson', { headers: AUTH });
    assert.equal(caught.headers.get(SCOPE), 'global');
    assert.equal(caught.text.trim().split('\n').length, 3);

    // Broken DO: local + marker; non-feed admin pages and decoys carry no marker
    const dead: CloudflareEnv = { ...BASE_ENV, TARPIT_DO: stubNamespace(async () => Promise.reject(new Error('down'))) };
    const iso3 = createCloudflareWorker();
    assert.equal((await send(iso3, dead, '/_tarpit/siem/ecs', { headers: AUTH })).headers.get(SCOPE), 'local');
    assert.equal((await send(iso3, dead, '/_tarpit/dashboard', { headers: AUTH })).headers.get(SCOPE), null);
    assert.equal((await send(iso3, dead, d1!.path)).headers.get(SCOPE), null);
    // Without TARPIT_DO bound there is no marker at all
    assert.equal((await send(createCloudflareWorker(), BASE_ENV, '/_tarpit/api/stats', { headers: AUTH })).headers.get(SCOPE), null);
  });

  it('P1.2: malformed nested fields and 1e308 numerics are normalized and never break /siem/ecs or /siem/ocsf', async () => {
    const hostile = {
      ...makeEvent(IP_B, { severity: 'critical' }),
      estimatedBytesServed: 1e308,
      estimatedTokensBurned: 1e308,
      estimatedDripMs: 1e308,
      aiAgentScore: 1e308,
      burstCount2s: 1e308,
      interRequestMs: -1e308,
      mitreAttack: [{ id: 42 }, { id: 'T1', name: 'x'.repeat(129), tactic: 'y' }, ...Array.from({ length: 20 }, (_, i) => ({ id: `T${i}`, name: 'n', tactic: 't' }))],
      mitreEngage: ['Expose', 'Destroy', 7, 'Expose', 'Affect'],
      fingerprint: { ja4: 't13d', ja3: 'z'.repeat(200), asn: 13335, asnOrg: 'Cloudflare', country: 'US', blob: 'q'.repeat(30_000).slice(0, 100), nested: { a: 1 } },
      canaryReplays: [{ type: 'aws_access_key', value: 7, originallyIssuedToIp: IP_A }, ...Array.from({ length: 30 }, () => ({ type: 'jwt_token', value: 'v', originallyIssuedToIp: IP_A }))],
      agentProtocol: { kind: 'mcp', method: { toString: 1 }, operation: 'drop-tables' },
      session: { ...makeEvent(IP_B).session, totalTokensBurned: 1e308, hitCount: Number.POSITIVE_INFINITY },
    };
    const ev = normalizeEvent(hostile)!;
    assert.equal(ev.estimatedBytesServed, MAX_INGEST_NUMBER);
    assert.equal(ev.estimatedTokensBurned, MAX_INGEST_NUMBER);
    assert.equal(ev.aiAgentScore, 100);
    assert.equal(ev.burstCount2s, MAX_INGEST_NUMBER);
    assert.equal(ev.interRequestMs, -MAX_INGEST_NUMBER);
    assert.equal(ev.session.totalTokensBurned, MAX_INGEST_NUMBER);
    assert.equal(ev.session.hitCount, 0);
    assert.equal(ev.mitreAttack!.length, 12, 'id:42 and the over-long name dropped, then capped at 12');
    assert.ok(ev.mitreAttack!.every((t) => typeof t.id === 'string' && typeof t.name === 'string' && typeof t.tactic === 'string'));
    assert.deepEqual(ev.mitreEngage, ['Expose', 'Affect']);
    assert.deepEqual(ev.fingerprint, { ja4: 't13d', asn: 13335, asOrg: 'Cloudflare', country: 'US' });
    assert.equal(ev.canaryReplays.length, 16);
    assert.deepEqual(ev.agentProtocol, { kind: 'mcp' });
    assert.equal(normalizeEvent({ ...hostile, agentProtocol: { kind: 'ftp' }, fingerprint: { junk: 1 } })!.agentProtocol, undefined);
    assert.equal(normalizeEvent({ ...hostile, fingerprint: { asn: '64512' } })!.fingerprint?.asn, 64512);
    assert.equal(normalizeEvent({ ...hostile, fingerprint: { junk: 1 } })!.fingerprint, undefined);

    // Through the real DO ingest endpoint, then rendered by every global feed
    const ns = new CountingDoNamespace();
    const env: CloudflareEnv = { ...BASE_ENV, TARPIT_DO: ns };
    for (let i = 0; i < 3; i++) assert.equal((await ns.target.fetch(ingestRequest(JSON.stringify(hostile)))).status, 204);
    const iso = createCloudflareWorker();
    for (const feed of ['/_tarpit/siem/ecs', '/_tarpit/siem/ocsf', '/_tarpit/siem/stix', '/_tarpit/siem/cef', '/_tarpit/siem/ioc', '/_tarpit/api/stats']) {
      const r = await send(iso, env, feed, { headers: AUTH });
      assert.equal(r.status, 200, feed);
      assert.equal(r.headers.get(SCOPE), 'global', feed);
    }
    const s = await stats(iso, env);
    assert.ok(Number.isFinite(s.totals.totalTokensBurned) && Number.isFinite(s.totals.totalTimeTrappedMs));
    assert.equal(s.totals.totalTokensBurned, 3 * MAX_INGEST_NUMBER, 'totals stay exact and finite');

    // A valid-SHAPE snapshot with poisoned contents from an older / buggy DO: the render throws, local wins
    const poisoned = { epoch: 0, totals: { totalHits: 1, totalTokensBurned: 0, totalTimeTrappedMs: 0, totalCritical: 1, bufferedEvents: 1 }, sessions: [], recentEvents: [{ ...makeEvent(IP_C, { severity: 'critical' }), mitreAttack: [{ id: 42 }], mitreEngage: ['Expose'] }] };
    const ecsUrl = new URL(`${BASE}/_tarpit/siem/ecs`);
    assert.throws(
      () =>
        handleAdminAndSiemRequest(
          new Request(ecsUrl, { headers: AUTH }),
          ecsUrl,
          configFromEnv(BASE_ENV),
          snapshotTelemetryView(poisoned as unknown as AggregatedStateSnapshot),
          [],
        ),
      TypeError,
      'precondition: the raw renderer really throws on this snapshot',
    );
    const bad: CloudflareEnv = { ...BASE_ENV, TARPIT_DO: stubNamespace(async () => Response.json(poisoned)) };
    const iso2 = createCloudflareWorker();
    for (const feed of ['ecs', 'ocsf']) {
      const r = await send(iso2, bad, `/_tarpit/siem/${feed}`, { headers: AUTH });
      assert.equal(r.status, 200, feed);
      assert.equal(r.headers.get(SCOPE), 'local', `${feed} fell back instead of throwing`);
    }
    // Non-finite totals are rejected as a snapshot outright
    const inf = new DurableStateClient(stubNamespace(async () => new Response('{"epoch":0,"totals":{"totalHits":1e999,"totalTokensBurned":0,"totalTimeTrappedMs":0,"totalCritical":0,"bufferedEvents":0},"sessions":[],"recentEvents":[]}')));
    assert.equal(await inf.fetchSnapshot(), null);
  });

  it('P1.4: timeouts abort the underlying stub.fetch via AbortSignal', async () => {
    const signals: AbortSignal[] = [];
    const ns = stubNamespace(async () => new Promise<Response>(() => {}));
    ns.get = () => ({
      fetch: (_input: Request | string, init?: RequestInit) => {
        signals.push(init!.signal!);
        return new Promise<Response>(() => {});
      },
    });
    const client = new DurableStateClient(ns, { timeoutMs: 15 });
    await client.pushEvent(makeEvent(IP_A));
    assert.equal(await client.fetchSnapshot(), null);
    assert.equal(signals.length, 2);
    assert.ok(signals.every((s) => s.aborted), 'both hung requests were aborted, not left pending');
  });

  it('P1.4: circuit breaker opens after 5 consecutive failures, skips pushes for 15 s, then recovers', async () => {
    let now = 1_000_000;
    let calls = 0;
    let healthy = false;
    const ns = stubNamespace(async () => {
      calls++;
      if (!healthy) throw new Error('DO overloaded');
      return new Response(null, { status: 204 });
    });
    const client = new DurableStateClient(ns, { now: () => now });
    assert.equal(PUSH_BREAKER_THRESHOLD, 5);
    assert.equal(PUSH_BREAKER_COOLDOWN_MS, 15_000);

    for (let i = 0; i < 4; i++) await client.pushEvent(makeEvent(IP_A));
    assert.equal(client.getBreakerState().open, false, '4 failures: still closed');
    await client.pushEvent(makeEvent(IP_A));
    assert.equal(calls, 5);
    assert.deepEqual(client.getBreakerState(), { open: true, consecutiveFailures: 5, skippedPushes: 0 });

    for (let i = 0; i < 50; i++) await client.pushEvent(makeEvent(IP_A));
    assert.equal(calls, 5, 'open circuit: zero DO requests during a flood');
    assert.equal(client.getBreakerState().skippedPushes, 50);

    now += PUSH_BREAKER_COOLDOWN_MS - 1;
    await client.pushEvent(makeEvent(IP_A));
    assert.equal(calls, 5, 'still cooling down');

    now += 1; // cooldown elapsed: one probe, which fails and re-opens immediately
    await client.pushEvent(makeEvent(IP_A));
    assert.equal(calls, 6);
    assert.equal(client.getBreakerState().open, true);
    await client.pushEvent(makeEvent(IP_A));
    assert.equal(calls, 6);

    now += PUSH_BREAKER_COOLDOWN_MS;
    healthy = true; // DO recovered: the probe succeeds and closes the circuit
    await client.pushEvent(makeEvent(IP_A));
    assert.equal(calls, 7);
    assert.deepEqual(client.getBreakerState(), { open: false, consecutiveFailures: 0, skippedPushes: 52 });
    await client.pushEvent(makeEvent(IP_A));
    assert.equal(calls, 8, 'closed again: every push goes through');

    // 5xx counts as a failure; 4xx (a rejected event) does not trip the breaker
    const statusOf = { code: 503 };
    const flaky = new DurableStateClient(stubNamespace(async () => new Response('x', { status: statusOf.code })), { now: () => now });
    for (let i = 0; i < 5; i++) await flaky.pushEvent(makeEvent(IP_A));
    assert.equal(flaky.getBreakerState().open, true);
    statusOf.code = 400;
    const rejecting = new DurableStateClient(stubNamespace(async () => new Response('x', { status: statusOf.code })), { now: () => now });
    for (let i = 0; i < 10; i++) await rejecting.pushEvent(makeEvent(IP_A));
    assert.equal(rejecting.getBreakerState().open, false);
  });
});

/** In-memory DurableObjectStorage double: structured-clones on put/get like the real runtime. */
class MockDoStorage implements DurableObjectStorageLike {
  readonly data = new Map<string, unknown>();
  gets = 0;
  puts = 0;
  failGet = false;
  failPut = false;
  async get<T>(key: string): Promise<T | undefined> {
    this.gets++;
    if (this.failGet) throw new Error('storage get failed');
    const v = this.data.get(key);
    return v === undefined ? undefined : (structuredClone(v) as T);
  }
  async put(key: string, value: unknown): Promise<void> {
    this.puts++;
    if (this.failPut) throw new Error('storage put failed');
    this.data.set(key, structuredClone(value));
  }
}

async function ingestVia(target: TokenMireStateDO, ev: TarpitEvent): Promise<number> {
  const res = await target.fetch(new Request(INTERNAL_INGEST_URL, { method: 'POST', body: JSON.stringify(ev) }));
  return res.status;
}

async function snapshotOf(target: TokenMireStateDO): Promise<AggregatedStateSnapshot> {
  return (await (await target.fetch(new Request(INTERNAL_SNAPSHOT_URL))).json()) as AggregatedStateSnapshot;
}

describe('v1.3 final: durable storage persistence, single-probe breaker, ingest IP validation', () => {
  it('a brand-new TokenMireStateDO on the same storage keeps totals, sessions and events across a restart', async () => {
    const storage = new MockDoStorage();
    const first = new TokenMireStateDO({ storage });
    assert.equal(await ingestVia(first, makeEvent(IP_A, { severity: 'critical', epoch: 3 })), 204);
    assert.equal(await ingestVia(first, makeEvent(IP_A, { timestamp: '2026-12-25T10:01:00.000Z' })), 204);
    assert.equal(await ingestVia(first, makeEvent(IP_B, { timestamp: '2026-12-25T10:02:00.000Z' })), 204);
    assert.ok(storage.data.has(STATE_STORAGE_KEY), 'snapshot persisted under tm:state:v1');
    const before = await snapshotOf(first);
    assert.equal(before.totals.totalHits, 3);

    // DO evicted / redeployed: a fresh instance with the same storage hydrates once on its first request
    const restarted = new TokenMireStateDO({ storage });
    const after = await snapshotOf(restarted);
    assert.deepEqual(after, before, 'totals, sessions, events, epoch and severity map all survive');
    assert.equal(after.totals.totalCritical, 1);
    assert.equal(after.epoch, 3);
    assert.deepEqual(after.sessions.map((x) => [x.ip, x.hitCount]), [[IP_A, 2], [IP_B, 1]]);
    assert.equal(after.recentEvents.length, 3);

    // new hits accumulate on top of the restored state instead of restarting from zero
    assert.equal(await ingestVia(restarted, makeEvent(IP_A, { timestamp: '2026-12-25T10:03:00.000Z' })), 204);
    const grown = await snapshotOf(restarted);
    assert.equal(grown.totals.totalHits, 4);
    assert.equal(grown.sessions.find((x) => x.ip === IP_A)!.hitCount, 3);
    assert.equal(storage.gets, 2, 'each instance hydrates exactly once');

    // a third restart sees the post-restart hit too
    assert.equal((await snapshotOf(new TokenMireStateDO({ storage }))).totals.totalHits, 4);
  });

  it('a restarted DO keeps serving a populated global feed to a fresh isolate (no empty 0 >= 0 IOC list)', async () => {
    const storage = new MockDoStorage();
    const ns = new CountingDoNamespace(new TokenMireStateDO({ storage }));
    const env: CloudflareEnv = { ...BASE_ENV, TARPIT_DO: ns };
    await ingestVia(ns.target, makeEvent(IP_A, { severity: 'critical' }));
    ns.target = new TokenMireStateDO({ storage }); // eviction
    const res = await send(createCloudflareWorker(), env, '/_tarpit/siem/ioc?min_severity=critical', { headers: AUTH });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('X-TokenMire-State'), 'global');
    assert.deepEqual(res.text.trim().split('\n'), [IP_A], 'pre-eviction attacker is still blocklisted');
  });

  it('storage failures are fail-open and malformed persisted state is ignored', async () => {
    const storage = new MockDoStorage();
    storage.failGet = true;
    storage.failPut = true;
    const flaky = new TokenMireStateDO({ storage });
    assert.equal(await ingestVia(flaky, makeEvent(IP_A)), 204, 'ingest still accepted');
    assert.equal((await snapshotOf(flaky)).totals.totalHits, 1, 'memory aggregate still serves');

    const junk = new MockDoStorage();
    junk.data.set(STATE_STORAGE_KEY, { totals: 'nope' });
    const fromJunk = new TokenMireStateDO({ storage: junk });
    assert.equal((await snapshotOf(fromJunk)).totals.totalHits, 0);

    const hostile = new MockDoStorage();
    hostile.data.set(STATE_STORAGE_KEY, {
      epoch: -5,
      totals: { totalHits: 9, totalTokensBurned: -1, totalTimeTrappedMs: 0, totalCritical: 0, bufferedEvents: 0 },
      sessions: [null, { ip: '1.2.3.4\n0.0.0.0/0', lastSeen: '2026-12-25T10:00:00.000Z' }, { ip: IP_C, lastSeen: '2026-12-25T10:00:00.000Z', hitCount: 1e300 }],
      recentEvents: [{ ip: IP_C }, makeEvent(IP_C)],
      maxSeverityByIp: { [IP_C]: 'bogus' },
    });
    const restored = await snapshotOf(new TokenMireStateDO({ storage: hostile }));
    assert.equal(restored.totals.totalHits, 9);
    assert.equal(restored.totals.totalTokensBurned, 128, 'never below what the restored events imply');
    assert.equal(restored.epoch, 0);
    assert.deepEqual(restored.sessions.map((x) => x.ip), [IP_C], 'invalid sessions dropped');
    assert.equal(restored.sessions[0]!.hitCount, MAX_INGEST_NUMBER);
    assert.equal(restored.recentEvents.length, 1);
    assert.equal(restored.maxSeverityByIp![IP_C], 'high');
    assert.equal(new TokenMireStateAggregator().restore('garbage'), false);
  });

  it('persisted snapshots are trimmed under the DO value limit while totals are kept', () => {
    const agg = new TokenMireStateAggregator();
    for (let i = 0; i < 40; i++) agg.ingest(makeEvent(`203.0.113.${i}`, { capturedSnippet: 'x'.repeat(500) }));
    const full = agg.snapshot();
    const trimmed = persistableSnapshot(full, 8_000);
    assert.ok(new TextEncoder().encode(JSON.stringify(trimmed)).byteLength <= 8_000);
    assert.deepEqual(trimmed.totals, full.totals);
    assert.equal(trimmed.recentEvents.length, 0, 'events trimmed before sessions');
    assert.ok(trimmed.sessions.length < full.sessions.length && trimmed.sessions.at(-1)!.ip === full.sessions.at(-1)!.ip, 'newest sessions kept');
    assert.equal(persistableSnapshot(full), full, 'under the default budget nothing is trimmed');
    assert.ok(MAX_PERSISTED_BYTES < 2 * 1024 * 1024);
  });

  it('concurrent ingests coalesce persistence and the last write holds the latest state', async () => {
    const storage = new MockDoStorage();
    const target = new TokenMireStateDO({ storage });
    const statuses = await Promise.all(Array.from({ length: 20 }, (_, i) => ingestVia(target, makeEvent(`198.51.100.${i}`))));
    assert.ok(statuses.every((st) => st === 204));
    assert.ok(storage.puts < 20, `coalesced: ${storage.puts} writes for 20 ingests`);
    assert.equal((await snapshotOf(new TokenMireStateDO({ storage }))).totals.totalHits, 20);
  });

  it('half-open breaker lets exactly ONE probe through, however many pushes arrive concurrently', async () => {
    let now = 5_000_000;
    let calls = 0;
    let release: (() => void) | undefined;
    let mode: 'fail' | 'hang' = 'fail';
    const ns = stubNamespace(async () => {
      calls++;
      if (mode === 'fail') throw new Error('down');
      await new Promise<void>((r) => (release = r));
      return new Response(null, { status: 204 });
    });
    const client = new DurableStateClient(ns, { now: () => now, timeoutMs: 10_000 });
    for (let i = 0; i < PUSH_BREAKER_THRESHOLD; i++) await client.pushEvent(makeEvent(IP_A));
    assert.equal(client.getBreakerState().open, true);

    now += PUSH_BREAKER_COOLDOWN_MS;
    mode = 'hang';
    const pushes = Array.from({ length: 50 }, () => client.pushEvent(makeEvent(IP_A)));
    await new Promise((r) => setImmediate(r));
    assert.equal(calls, PUSH_BREAKER_THRESHOLD + 1, 'one probe only (was 50 of 50)');
    assert.equal(client.getBreakerState().skippedPushes, 49);
    release!();
    await Promise.all(pushes);
    assert.deepEqual(client.getBreakerState(), { open: false, consecutiveFailures: 0, skippedPushes: 49 });
  });

  it('ingest replaces an invalid ip with "unknown" so it can never inject lines into the IOC feed', async () => {
    const evil = normalizeEvent({ ...makeEvent(IP_A), ip: '1.2.3.4\n0.0.0.0/0' });
    assert.equal(evil!.ip, 'unknown');
    assert.equal(evil!.session.ip, 'unknown');
    assert.equal(normalizeEvent({ ...makeEvent(IP_A), ip: '2001:db8::1' })!.ip, '2001:db8::1');
    assert.equal(normalizeEvent({ ...makeEvent(IP_A), ip: 'not-an-ip' })!.ip, 'unknown');

    const agg = new TokenMireStateAggregator();
    agg.ingest({ ...makeEvent(IP_A), ip: '1.2.3.4\n0.0.0.0/0', severity: 'critical' });
    agg.ingest(makeEvent(IP_B, { severity: 'critical' }));
    const snap = agg.snapshot();
    const feed = formatIocBlocklist(snap.sessions, 'medium', snapshotTelemetryView(snap).getMaxSeverityMap());
    assert.ok(!feed.includes('0.0.0.0/0'), feed);
    assert.ok(feed.includes(IP_B));
  });
});
