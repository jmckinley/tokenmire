import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createEdgeHandler, createVercelEdgeMiddleware } from '../src/adapters/edge.ts';
import { formatCrowdSecDecisions, formatIocBlocklist, MAX_IOC_TTL_SEC, type CrowdSecDecision } from '../src/core/siem.ts';
import { configFromEnv } from '../src/core/config.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';
import { createCloudflareWorker, TokenMireStateDO } from '../src/adapters/cloudflare.ts';
import { INTERNAL_INGEST_URL } from '../src/core/state-sync.ts';
import type { AttackerSessionSummary, TarpitEvent } from '../src/core/types.ts';
import { encodeServerFrame, parseClientFrames } from '../scripts/verify-workerd.ts';

const ROOT = path.resolve(import.meta.dirname, '..');
const CS = '/_tarpit/siem/crowdsec';
const DECISION_KEYS = ['duration', 'origin', 'scenario', 'scope', 'simulated', 'type', 'value'];

/** Synthetic secret-shaped values are assembled at runtime so no literal trips push protection. */
const synth = (...parts: string[]) => parts.join('');

function session(ip: unknown, over: Partial<AttackerSessionSummary> = {}): AttackerSessionSummary {
  const now = new Date().toISOString();
  return {
    ip: ip as string,
    clusterKey: `ip:${String(ip)}`,
    firstSeen: now,
    lastSeen: now,
    hitCount: 5,
    labyrinthHits: 0,
    credentialAttempts: 0,
    canaryReplays: 1,
    maxAiAgentScore: 90,
    categoriesVisited: ['env_config'],
    totalBytesServed: 100,
    totalTokensBurned: 25,
    totalTimeTrappedMs: 0,
    indicators: [],
    ...over,
  };
}

function envDecoyFor(env: Record<string, string | undefined>): string {
  return new TarpitEngine(configFromEnv(env)).getCatalog().decoys.find((d) => d.category === 'env_config')!.path;
}

const ENGINE_ENV = {
  TARPIT_SEED: 'v15-crowdsec-seed-32chars-min0000',
  DASHBOARD_TOKEN: 'v15-crowdsec-dash-token-32chars00',
  TARPIT_MODE: 'stealth',
  AUTH_GATE_MODE: 'strict',
};
const auth = { Authorization: `Bearer ${ENGINE_ENV.DASHBOARD_TOKEN}` };

/** Engine seeded with a medium decoy hit (IP A) and a critical canary replay (IP B). */
async function seededEngine(extraEnv: Record<string, string> = {}): Promise<TarpitEngine> {
  const env = { ...ENGINE_ENV, ...extraEnv };
  const engine = new TarpitEngine(configFromEnv(env));
  const envDecoy = engine.getCatalog().decoys.find((d) => d.category === 'env_config')!.path;
  await engine.handle(new Request(`https://app.example${envDecoy}`), { remoteAddress: '198.51.100.10' });
  const resB = await engine.handle(new Request(`https://app.example${envDecoy}`), { remoteAddress: '198.51.100.20' });
  const akia = (await resB.response!.text()).match(/AKIA[A-Z2-7]{16}/)?.[0];
  assert.ok(akia, 'expected AKIA canary in env_config decoy');
  await engine.handle(new Request(`https://app.example/real-app?k=${akia}`), { remoteAddress: '198.51.100.20' });
  return engine;
}

async function feed(engine: TarpitEngine, qs = '', init: RequestInit = { headers: auth }) {
  return (await engine.handle(new Request(`https://app.example${CS}${qs}`, init))).response;
}

describe('v1.5: CrowdSec decision feed (/_tarpit/siem/crowdsec)', () => {
  it('exports valid CrowdSec JSON decisions with fail-closed query filters and stealth 404 when unauth', async () => {
    const engine = await seededEngine();

    assert.equal(await feed(engine, '', {}), undefined);
    assert.equal((await feed(engine, '?min_severity=bogus'))?.status, 400);

    const allRes = await feed(engine);
    assert.equal(allRes?.status, 200);
    const all = (await allRes!.json()) as CrowdSecDecision[];
    assert.equal(all.length, 2);
    for (const d of all) {
      assert.deepEqual(Object.keys(d).sort(), DECISION_KEYS);
      assert.ok(d.origin === 'tokenmire' && d.type === 'ban' && d.scope === 'Ip' && d.duration === '14400s' && d.simulated === false);
    }

    const crit = (await (await feed(engine, '?min_severity=critical&canary_only=true&ttl_sec=3600'))!.json()) as CrowdSecDecision[];
    assert.equal(crit.length, 1);
    assert.equal(crit[0]!.value, '198.51.100.20');
    assert.equal(crit[0]!.duration, '3600s');
    assert.equal(crit[0]!.scenario, 'tokenmire/canary-replay-critical');
  });

  describe('fail-closed query validation (400, never a silently wider ban list)', () => {
    const invalid: Array<[string, string]> = [
      ['ttl_sec=0', 'zero ttl'],
      [`ttl_sec=${MAX_IOC_TTL_SEC + 1}`, 'ttl above 7 days'],
      ['ttl_sec=NaN', 'NaN'],
      ['ttl_sec=Infinity', 'Infinity'],
      ['ttl_sec=1.5', 'float'],
      ['ttl_sec=60.0', 'float with zero fraction'],
      ['ttl_sec=-5', 'negative'],
      ['ttl_sec=%2B5', 'explicit plus sign'],
      ['ttl_sec=%205', 'leading space'],
      ['ttl_sec=1e3', 'exponent'],
      ['ttl_sec=0x10', 'hex'],
      ['ttl_sec=', 'empty'],
      ['ttl_sec=99999999999', 'overflow digits'],
      ['ttl_sec=60%00', 'embedded NUL'],
      ['min_severity=low', 'unknown severity'],
      ['min_severity=', 'empty severity'],
      ['min_severity=critical%0d%0a', 'CRLF-suffixed severity'],
      ['min_severity=info', 'info severity'],
      ['canary_only=yes', 'yes'],
      ['canary_only=', 'empty canary_only'],
      ['canary_only=2', 'numeric 2'],
      ['canary_only=truee', 'prefix of true'],
      ['min_severity=high&min_severity=critical', 'duplicate min_severity'],
      ['canary_only=true&canary_only=false', 'duplicate canary_only'],
      ['ttl_sec=60&ttl_sec=3600', 'duplicate ttl_sec'],
      ['ttl_sec=60&ttl_sec=60', 'duplicate identical ttl_sec'],
    ];
    for (const [qs, label] of invalid) {
      it(`rejects ${label} (?${qs}) with 400 JSON and no IP leakage`, async () => {
        const engine = await seededEngine();
        const res = await feed(engine, `?${qs}`);
        assert.equal(res?.status, 400, qs);
        assert.match(res!.headers.get('content-type') ?? '', /application\/json/);
        assert.equal(res!.headers.get('cache-control'), 'no-store');
        const text = await res!.text();
        const body = JSON.parse(text) as { error: string; message: string };
        assert.equal(body.error, 'invalid_query_param');
        assert.doesNotMatch(text, /198\.51\.100/);
      });
    }

    it('accepts boundary and case-insensitive values', async () => {
      const engine = await seededEngine();
      for (const qs of ['ttl_sec=1', `ttl_sec=${MAX_IOC_TTL_SEC}`, 'min_severity=CRITICAL', 'min_severity=High', 'canary_only=1', 'canary_only=0', 'canary_only=FALSE', 'unrelated=ignored']) {
        assert.equal((await feed(engine, `?${qs}`))?.status, 200, qs);
      }
      const max = (await (await feed(engine, `?ttl_sec=${MAX_IOC_TTL_SEC}`))!.json()) as CrowdSecDecision[];
      assert.ok(max.length > 0 && max.every((d) => d.duration === `${MAX_IOC_TTL_SEC}s`));
    });
  });

  describe('stealth auth parity and method rejection', () => {
    it('unauthenticated, wrong-token and wrong-scheme probes are indistinguishable from an unknown path', async () => {
      const engine = await seededEngine();
      const unknown = await engine.handle(new Request('https://app.example/_tarpit/siem/nope'));
      assert.equal(unknown.response, undefined);
      const probes: RequestInit[] = [
        {},
        { headers: { Authorization: 'Bearer wrong-token-wrong-token-wrong-tok' } },
        { headers: { Authorization: `Basic ${ENGINE_ENV.DASHBOARD_TOKEN}` } },
        { headers: { Authorization: `Bearer ${ENGINE_ENV.DASHBOARD_TOKEN.slice(0, -1)}` } },
        { headers: { Authorization: `Bearer ${ENGINE_ENV.DASHBOARD_TOKEN}x` } },
      ];
      for (const init of probes) {
        const r = await engine.handle(new Request(`https://app.example${CS}`, init));
        assert.equal(r.response, undefined);
        assert.equal(r.matched, unknown.matched);
        // An invalid query on an unauthenticated probe must not leak a 400 either (auth is checked first)
        const r2 = await engine.handle(new Request(`https://app.example${CS}?ttl_sec=0`, init));
        assert.equal(r2.response, undefined);
      }
    });

    it('query-string token is refused in strict mode but honoured when explicitly allowed', async () => {
      const strict = await seededEngine();
      assert.equal(await feed(strict, `?token=${ENGINE_ENV.DASHBOARD_TOKEN}`, {}), undefined);
      const relaxed = await seededEngine({ DASHBOARD_ALLOW_QUERY_TOKEN: 'true' });
      assert.equal((await feed(relaxed, `?token=${ENGINE_ENV.DASHBOARD_TOKEN}`, {}))?.status, 200);
    });

    it('authenticated POST / PUT / PATCH / DELETE / HEAD / OPTIONS never serve the feed', async () => {
      const engine = await seededEngine();
      for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']) {
        const withBody = method === 'POST' || method === 'PUT' || method === 'PATCH';
        const r = await engine.handle(
          new Request(`https://app.example${CS}`, { method, headers: auth, ...(withBody ? { body: '{"ip":"1.2.3.4"}' } : {}) }),
        );
        assert.notEqual(r.response?.status, 200, method);
        if (r.response) assert.doesNotMatch(await r.response.text(), /198\.51\.100/);
      }
    });
  });

  describe('formatCrowdSecDecisions / formatIocBlocklist IP sanitization', () => {
    const hostile: unknown[] = [
      'unknown',
      '',
      '198.51.100.9\nfake',
      '198.51.100.9\r\n203.0.113.1',
      '198.51.100.9\u0000',
      '198.51.100.9\u2028',
      '198.51.100.9\t',
      ' 198.51.100.9',
      '198.51.100.9:443',
      '0.0.0.0/0',
      '::/0',
      '999.1.1.1',
      '1.2.3',
      'evil.example',
      '198.51.100.9;drop',
      '2001:db8::1%eth0',
      '2001:db8:::1',
      '[2001:db8::1]',
      '1:2:3:4:5:6:7:8:9',
      'g::1',
      'x'.repeat(4096),
      undefined,
      null,
      42,
    ];

    it('drops every non-literal, control-char or CIDR value from both ban feeds', () => {
      const sessions = hostile.map((ip) => session(ip));
      assert.deepEqual(formatCrowdSecDecisions(sessions), []);
      assert.equal(formatIocBlocklist(sessions), '');
    });

    it('keeps valid IPv4 / IPv6 literals and de-duplicates repeated IPs', () => {
      const valid = ['198.51.100.9', '2001:db8::1', '::1', '2001:0db8:0000:0000:0000:0000:0000:0001', 'fe80::abcd'];
      const sessions = [...valid, '198.51.100.9', ...hostile].map((ip) => session(ip));
      const decisions = formatCrowdSecDecisions(sessions);
      assert.deepEqual(decisions.map((d) => d.value), valid);
      assert.equal(formatIocBlocklist(sessions), valid.join('\n') + '\n');
      for (const d of decisions) assert.doesNotMatch(JSON.stringify(d), /[\u0000-\u001f\u2028\u2029]/);
    });
  });

  describe('TTL expiry boundary', () => {
    const now = Date.parse('2026-12-28T12:00:00.000Z');
    const at = (ms: number) => session('203.0.113.7', { lastSeen: new Date(ms).toISOString() });

    it('includes exactly ttlSec old, excludes ttlSec + 1ms, includes future (clock skew)', () => {
      const ttlSec = 60;
      const f = { ttlSec, nowMs: now };
      assert.equal(formatCrowdSecDecisions([at(now - ttlSec * 1000)], 'medium', undefined, f).length, 1);
      assert.equal(formatCrowdSecDecisions([at(now - ttlSec * 1000 - 1)], 'medium', undefined, f).length, 0);
      assert.equal(formatCrowdSecDecisions([at(now + 5_000)], 'medium', undefined, f).length, 1);
      assert.equal(formatIocBlocklist([at(now - ttlSec * 1000)], 'medium', undefined, f), '203.0.113.7\n');
      assert.equal(formatIocBlocklist([at(now - ttlSec * 1000 - 1)], 'medium', undefined, f), '');
    });

    it('drops unparseable lastSeen only when a ttl is applied', () => {
      const bad = session('203.0.113.8', { lastSeen: 'not-a-date' });
      assert.equal(formatCrowdSecDecisions([bad], 'medium', undefined, { ttlSec: 60, nowMs: now }).length, 0);
      assert.equal(formatCrowdSecDecisions([bad]).length, 1);
    });

    it('ignores out-of-contract ttlSec from direct callers (no TTL filter, default 14400s duration)', () => {
      const old = at(now - 30 * 86_400_000);
      for (const ttlSec of [0, -1, Number.NaN, 1.5, Number.POSITIVE_INFINITY, MAX_IOC_TTL_SEC + 1]) {
        const d = formatCrowdSecDecisions([old], 'medium', undefined, { ttlSec, nowMs: now });
        assert.equal(d.length, 1, String(ttlSec));
        assert.equal(d[0]!.duration, '14400s', String(ttlSec));
        assert.equal(formatIocBlocklist([old], 'medium', undefined, { ttlSec, nowMs: now }), '203.0.113.7\n');
      }
    });

    it('serves ttl filtering end to end through the dashboard with the injected clock', async () => {
      const engine = await seededEngine();
      const fresh = (await (await feed(engine, '?ttl_sec=1'))!.json()) as CrowdSecDecision[];
      assert.equal(fresh.length, 2);
      const later = await engine.handle(new Request(`https://app.example${CS}?ttl_sec=1`, { headers: auth }), {
        nowMs: Date.now() + 60_000,
      });
      assert.deepEqual(await later.response!.json(), []);
    });
  });

  it('severity override map, min_severity ranking and scenario naming', () => {
    const s = [session('203.0.113.1', { canaryReplays: 0, hitCount: 1 }), session('203.0.113.2', { canaryReplays: 0, hitCount: 1, labyrinthHits: 1 }), session('203.0.113.3')];
    assert.deepEqual(formatCrowdSecDecisions(s, 'high').map((d) => d.value), ['203.0.113.2', '203.0.113.3']);
    assert.deepEqual(formatCrowdSecDecisions(s, 'critical').map((d) => d.scenario), ['tokenmire/canary-replay-critical']);
    const override = new Map([['203.0.113.1', 'critical' as const]]);
    assert.equal(formatCrowdSecDecisions(s, 'critical', override)[0]!.scenario, 'tokenmire/ai-honeypot-critical');
  });

  it('never leaks honey credentials, canary values or decoy paths into the feed', async () => {
    const honeyKeyId = synth('AKIA', 'Q7V5HONEYTEST', '2345');
    const honeySecret = synth('wJal', 'rXUtnFEMI', '/K7MDENG/', 'bPxRfiCYHONEYTEST');
    const honeyGh = synth('gh', 'p_', 'HoneyTest', '0123456789abcdefghijklmnopqrstu');
    const engine = await seededEngine({
      HONEY_AWS_ACCESS_KEY_ID: honeyKeyId,
      HONEY_AWS_SECRET_ACCESS_KEY: honeySecret,
      HONEY_GITHUB_TOKEN: honeyGh,
    });
    const text = await (await feed(engine))!.text();
    for (const v of [honeyKeyId, honeySecret, honeyGh, 'AKIA', '/.env', 'env_config']) assert.ok(!text.includes(v), v);
    for (const d of JSON.parse(text) as CrowdSecDecision[]) assert.deepEqual(Object.keys(d).sort(), DECISION_KEYS);
  });

  describe('global TARPIT_DO state (Cloudflare Workers)', () => {
    function doHarness() {
      const doObj = new TokenMireStateDO();
      let doCalls = 0;
      const ns = {
        idFromName: (name: string) => ({ toString: () => name }),
        get: () => ({
          fetch: (req: Request) => {
            doCalls += 1;
            return doObj.fetch(req);
          },
        }),
      };
      const env = {
        TARPIT_SEED: 'v15-do-crowdsec-seed-32chars-0000',
        DASHBOARD_TOKEN: 'v15-do-crowdsec-dash-32chars-0000',
        TARPIT_MODE: 'stealth',
        TARPIT_DO: ns,
      };
      const pending: Promise<unknown>[] = [];
      const ctx = { waitUntil: (p: Promise<unknown>) => void pending.push(p) };
      const { TARPIT_DO: _do, ...plain } = env;
      return { doObj, env, ctx, pending, decoy: envDecoyFor(plain), calls: () => doCalls };
    }

    it('serves /_tarpit/siem/crowdsec from global TARPIT_DO state', async () => {
      const h = doHarness();
      const worker = createCloudflareWorker();
      await worker.fetch(new Request(`https://edge.example${h.decoy}`, { headers: { 'cf-connecting-ip': '203.0.113.55' } }), h.env, h.ctx);
      await Promise.all(h.pending);
      const res = await worker.fetch(new Request(`https://edge.example${CS}`, { headers: { Authorization: `Bearer ${h.env.DASHBOARD_TOKEN}` } }), h.env, h.ctx);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('x-tokenmire-state'), 'global');
      const list = (await res.json()) as CrowdSecDecision[];
      assert.ok(list.some((d) => d.value === '203.0.113.55'));
    });

    it('filters a hostile IP that reached the global snapshot, validates queries, and never touches the DO unauthenticated', async () => {
      const h = doHarness();
      const captured: TarpitEvent[] = [];
      const engine = new TarpitEngine(configFromEnv({ TARPIT_SEED: h.env.TARPIT_SEED, TARPIT_MODE: 'stealth' }), {
        onEvent: (ev) => void captured.push(ev),
      });
      await engine.handle(new Request(`https://edge.example${h.decoy}`), { remoteAddress: '203.0.113.60' });
      assert.equal(captured.length, 1);
      // Simulate a corrupted / restored snapshot: ingest events whose IP is not a literal
      for (const ip of ['203.0.113.61\r\n0.0.0.0', 'evil.example', '10.0.0.0/8', '203.0.113.60']) {
        const ev = { ...captured[0]!, ip, session: { ...captured[0]!.session, ip } };
        const r = await h.doObj.fetch(new Request(INTERNAL_INGEST_URL, { method: 'POST', body: JSON.stringify(ev) }));
        assert.ok(r.status === 204 || r.status === 400, `ingest ${r.status}`);
      }
      const worker = createCloudflareWorker();
      const authH = { Authorization: `Bearer ${h.env.DASHBOARD_TOKEN}` };
      const ok = await worker.fetch(new Request(`https://edge.example${CS}`, { headers: authH }), h.env, h.ctx);
      assert.equal(ok.headers.get('x-tokenmire-state'), 'global');
      const values = ((await ok.json()) as CrowdSecDecision[]).map((d) => d.value);
      assert.deepEqual(values, ['203.0.113.60']);
      const ioc = await worker.fetch(new Request('https://edge.example/_tarpit/siem/ioc', { headers: authH }), h.env, h.ctx);
      assert.equal(await ioc.text(), '203.0.113.60\n');

      const bad = await worker.fetch(new Request(`https://edge.example${CS}?ttl_sec=0`, { headers: authH }), h.env, h.ctx);
      assert.equal(bad.status, 400);

      const before = h.calls();
      const unauth = await worker.fetch(new Request(`https://edge.example${CS}`), h.env, h.ctx);
      const unknown = await worker.fetch(new Request('https://edge.example/_tarpit/siem/nope'), h.env, h.ctx);
      assert.equal(unauth.status, unknown.status);
      assert.equal(await unauth.text(), await unknown.text());
      const post = await worker.fetch(new Request(`https://edge.example${CS}`, { method: 'POST', headers: authH, body: '{}' }), h.env, h.ctx);
      assert.notEqual(post.status, 200);
      assert.equal(post.headers.get('x-tokenmire-state'), null);
      await Promise.all(h.pending);
      assert.equal(h.calls(), before, 'unauthenticated / non-GET probes must not round-trip to TARPIT_DO');
    });
  });
});

describe('v1.5: Runtime-neutral Edge / Vercel Edge Middleware adapter (src/adapters/edge.ts)', () => {
  const seed = 'v15-edge-adapter-seed-32chars-000';
  const dash = 'v15-edge-adapter-dash-32chars-000';
  const env = { TARPIT_SEED: seed, DASHBOARD_TOKEN: dash, TARPIT_MODE: 'stealth', AUTH_GATE_MODE: 'strict' };
  const envDecoy = envDecoyFor(env);
  const csAuth = { Authorization: `Bearer ${dash}` };

  async function feedValues(h: (r: Request) => Promise<Response | null | undefined>): Promise<string[]> {
    const res = await h(new Request(`https://app.example${CS}`, { headers: csAuth }));
    assert.ok(res && res.status === 200);
    return ((await res.json()) as CrowdSecDecision[]).map((d) => d.value);
  }

  it('contains zero Node-only imports or globals (node:*, Buffer, process, require, __dirname)', () => {
    const src = fs
      .readFileSync(path.join(ROOT, 'src', 'adapters', 'edge.ts'), 'utf8')
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/\/\/.*$/gm, '');
    assert.doesNotMatch(src, /from\s+['"]node:/);
    assert.doesNotMatch(src, /\bBuffer\b|\bprocess\b|\brequire\s*\(|__dirname|__filename|\bsetImmediate\b|\bglobal\./);
  });

  it('intercepts decoys & stealth admin routes, passes real routes through as undefined/null, and detects real-route canary replays', async () => {
    const events: TarpitEvent[] = [];
    const pending: Promise<unknown>[] = [];
    const middleware = createVercelEdgeMiddleware(env, { onEvent: (ev) => void events.push(ev) });
    const waitUntil = (p: Promise<unknown>) => void pending.push(p);

    assert.equal(await middleware(new Request('https://app.vercel.app/api/orders', { headers: { 'x-forwarded-for': '198.51.100.77' } }), { waitUntil }), undefined);
    assert.equal(await middleware(new Request('https://app.vercel.app/mcp', { method: 'POST', body: '{}' }), { waitUntil }), undefined);

    const trap = await middleware(new Request(`https://app.vercel.app${envDecoy}`, { headers: { 'x-forwarded-for': '198.51.100.77' } }), { waitUntil });
    assert.ok(trap && trap.status === 200);
    const akia = (await trap.text()).match(/AKIA[A-Z2-7]{16}/)?.[0];
    assert.ok(akia);

    const replay = await middleware(new Request(`https://app.vercel.app/checkout?key=${akia}`, { headers: { 'x-forwarded-for': '198.51.100.77' } }), { waitUntil });
    assert.equal(replay, undefined);
    await Promise.all(pending);
    assert.ok(events.some((e) => e.severity === 'critical' && e.canaryReplays.length > 0));

    const cs = await middleware(new Request(`https://app.vercel.app${CS}?canary_only=true`, { headers: csAuth }));
    assert.ok(cs && cs.status === 200);
    const decisions = (await cs.json()) as CrowdSecDecision[];
    assert.equal(decisions.length, 1);
    assert.equal(decisions[0]!.value, '198.51.100.77');
  });

  describe('client IP trust (X-Forwarded-For spoofing into the ban feed)', () => {
    it('generic createEdgeHandler ignores client-supplied X-Forwarded-For / X-Real-IP by default', async () => {
      const h = createEdgeHandler(env);
      const r = await h(new Request(`https://app.example${envDecoy}`, { headers: { 'x-forwarded-for': '8.8.8.8', 'x-real-ip': '1.1.1.1' } }));
      assert.equal(r?.status, 200);
      assert.deepEqual(await feedValues(h), [], 'spoofed XFF must never become a ban decision');
    });

    it('uses ctx.remoteAddress (Deno / Bun socket peer) and strips ::ffff: mapping', async () => {
      const h = createEdgeHandler(env);
      await h(new Request(`https://app.example${envDecoy}`, { headers: { 'x-forwarded-for': '8.8.8.8' } }), { remoteAddress: '::ffff:203.0.113.9' });
      await h(new Request(`https://app.example${envDecoy}`), { remoteAddress: 'not-an-ip\r\n' });
      assert.deepEqual(await feedValues(h), ['203.0.113.9']);
    });

    it('explicit TRUSTED_PROXY=xff takes the right-most (proxy-appended) hop, not the spoofable left-most', async () => {
      const h = createEdgeHandler({ ...env, TRUSTED_PROXY: 'xff' });
      await h(new Request(`https://app.example${envDecoy}`, { headers: { 'x-forwarded-for': '8.8.8.8, 198.51.100.5' } }));
      await h(new Request(`https://app.example${envDecoy}`, { headers: { 'x-forwarded-for': '9.9.9.9, garbage\r\n' } }), { remoteAddress: '203.0.113.44' });
      assert.deepEqual((await feedValues(h)).sort(), ['198.51.100.5', '203.0.113.44']);
    });

    it('Vercel middleware defaults to xff (Vercel overwrites the header) but honours TRUSTED_PROXY=none', async () => {
      const v = createVercelEdgeMiddleware(env);
      await v(new Request(`https://app.example${envDecoy}`, { headers: { 'x-forwarded-for': '198.51.100.6' } }));
      assert.deepEqual(await feedValues(v), ['198.51.100.6']);
      const none = createVercelEdgeMiddleware({ ...env, TRUSTED_PROXY: 'none' });
      await none(new Request(`https://app.example${envDecoy}`, { headers: { 'x-forwarded-for': '198.51.100.6' } }));
      assert.deepEqual(await feedValues(none), []);
    });
  });

  describe('host hook failures never disable the trap', () => {
    it('synchronously throwing onEvent still serves the decoy (no fail-open bypass)', async () => {
      const h = createEdgeHandler(env, {
        onEvent: () => {
          throw new Error('host hook exploded');
        },
      });
      const r = await h(new Request(`https://app.example${envDecoy}`), { remoteAddress: '203.0.113.20' });
      assert.equal(r?.status, 200);
      assert.match(await r!.text(), /AKIA[A-Z2-7]{16}/);
    });

    it('rejecting async onEvent is swallowed and still handed to waitUntil', async () => {
      const pending: Promise<unknown>[] = [];
      const h = createEdgeHandler(env, { onEvent: async () => Promise.reject(new Error('async boom')) });
      const r = await h(new Request(`https://app.example${envDecoy}`), { remoteAddress: '203.0.113.21', waitUntil: (p) => void pending.push(p) });
      assert.equal(r?.status, 200);
      assert.ok(pending.length > 0);
      await Promise.all(pending);
    });

    it('throwing ctx.waitUntil (response already committed) does not break the decoy', async () => {
      const h = createEdgeHandler(env, { onEvent: () => undefined });
      const r = await h(new Request(`https://app.example${envDecoy}`), {
        remoteAddress: '203.0.113.22',
        waitUntil: () => {
          throw new Error('waitUntil after response');
        },
      });
      assert.equal(r?.status, 200);
    });

    it('throwing fetchFn for alert webhooks does not break the decoy', async () => {
      const pending: Promise<unknown>[] = [];
      const h = createEdgeHandler(
        { ...env, ALERT_WEBHOOK_URL: 'https://hooks.example.invalid/alert' },
        {
          fetchFn: (() => {
            throw new Error('network down');
          }) as unknown as typeof fetch,
        },
      );
      const r = await h(new Request(`https://app.example${envDecoy}`), { remoteAddress: '203.0.113.23', waitUntil: (p) => void pending.push(p) });
      assert.equal(r?.status, 200);
      await Promise.allSettled(pending);
    });

    it('a request whose headers getter throws fails open (null / undefined), never throws to the host', async () => {
      const evil = new Proxy(new Request(`https://app.example${envDecoy}`), {
        get(target, prop) {
          if (prop === 'headers') throw new Error('headers exploded');
          const v = Reflect.get(target, prop, target);
          return typeof v === 'function' ? v.bind(target) : v;
        },
      });
      assert.equal(await createEdgeHandler(env)(evil), null);
      assert.equal(await createVercelEdgeMiddleware(env)(evil), undefined);
    });
  });

  it('handles 60 concurrent mixed requests consistently on one shared engine', async () => {
    const h = createEdgeHandler(env);
    const reqs = Array.from({ length: 60 }, (_, i) =>
      i % 2 === 0
        ? h(new Request(`https://app.example${envDecoy}`), { remoteAddress: `203.0.113.${100 + (i % 20)}` })
        : h(new Request(`https://app.example/api/real/${i}`), { remoteAddress: `203.0.113.${100 + (i % 20)}` }),
    );
    const out = await Promise.all(reqs);
    out.forEach((r, i) => (i % 2 === 0 ? assert.equal(r?.status, 200, `decoy ${i}`) : assert.equal(r, null, `real ${i}`)));
    const stats = await h(new Request('https://app.example/_tarpit/api/stats', { headers: csAuth }));
    assert.equal(((await stats!.json()) as { totals: { totalHits: number } }).totals.totalHits, 30);
    assert.equal((await feedValues(h)).length, 10);
  });

  it('non-GET methods: real routes pass through and admin/SIEM feeds are never served', async () => {
    const h = createEdgeHandler(env);
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']) {
      const body = method === 'OPTIONS' || method === 'DELETE' ? undefined : 'a=1';
      assert.equal(await h(new Request('https://app.example/api/orders', { method, body })), null, method);
      const admin = await h(new Request(`https://app.example${CS}`, { method, headers: csAuth, body }));
      assert.ok(admin === null || admin.status !== 200, `${method} admin`);
    }
    const head = await h(new Request('https://app.example/robots.txt', { method: 'HEAD' }));
    assert.ok(head === null || head.status === 200);
  });

  it('stealth dashboard auth parity: unauthenticated admin == unknown path == null', async () => {
    const h = createEdgeHandler(env);
    for (const p of [CS, '/_tarpit/dashboard', '/_tarpit/api/stats', '/_tarpit/siem/ioc', '/_tarpit/nope']) {
      assert.equal(await h(new Request(`https://app.example${p}`)), null, p);
      assert.equal(await h(new Request(`https://app.example${p}`, { headers: { Authorization: 'Bearer nope' } })), null, p);
    }
    assert.equal(await h(new Request(`https://app.example${CS}?token=${dash}`)), null, 'strict mode refuses ?token=');
    const relaxed = createEdgeHandler({ ...env, DASHBOARD_ALLOW_QUERY_TOKEN: 'true' });
    assert.equal((await relaxed(new Request(`https://app.example${CS}?token=${dash}`)))?.status, 200);
  });

  it('fails open on REQUIRE_PERSISTENT_SEED=true in middleware mode and returns 503 in standalone mode', async () => {
    const mw = createEdgeHandler({ REQUIRE_PERSISTENT_SEED: 'true' }, { middlewareMode: true });
    assert.equal(await mw(new Request('https://app.vercel.app/robots.txt')), null);
    assert.equal(await createVercelEdgeMiddleware({ REQUIRE_PERSISTENT_SEED: 'true' })(new Request('https://app.vercel.app/robots.txt')), undefined);

    const standalone = createEdgeHandler({ REQUIRE_PERSISTENT_SEED: 'true' }, { middlewareMode: false });
    const res = await standalone(new Request('https://sensor.vercel.app/robots.txt'));
    assert.equal(res?.status, 503);

    const seeded = createEdgeHandler({ ...env, REQUIRE_PERSISTENT_SEED: 'true' }, { middlewareMode: false });
    assert.equal((await seeded(new Request(`https://sensor.example${envDecoy}`)))?.status, 200);
  });
});

describe('v1.5: verify-workerd RFC 6455 frame helpers', () => {
  const mask = Buffer.from([0x11, 0x22, 0x33, 0x44]);
  function clientFrame(opcode: number, payload: Buffer, fin = true): Buffer {
    const len = payload.length;
    const head =
      len < 126
        ? Buffer.from([(fin ? 0x80 : 0) | opcode, 0x80 | len])
        : Buffer.from([(fin ? 0x80 : 0) | opcode, 0x80 | 126, len >> 8, len & 0xff]);
    const body = Buffer.from(payload.map((b, i) => b ^ mask[i % 4]!));
    return Buffer.concat([head, mask, body]);
  }

  it('reassembles frames split across reads and parses coalesced frames', () => {
    const a = clientFrame(0x1, Buffer.from('hello'));
    const b = clientFrame(0x1, Buffer.from('m'.repeat(300)));
    const all = Buffer.concat([a, b]);
    let pending = Buffer.alloc(0);
    const got: string[] = [];
    for (let i = 0; i < all.length; i += 3) {
      pending = Buffer.concat([pending, all.subarray(i, i + 3)]);
      const r = parseClientFrames(pending);
      assert.equal(r.protocolError, undefined);
      got.push(...r.frames.map((f) => f.payload.toString()));
      pending = Buffer.from(r.rest);
    }
    assert.deepEqual(got, ['hello', 'm'.repeat(300)]);
    assert.equal(pending.length, 0);
    assert.equal(parseClientFrames(all).frames.length, 2);
  });

  it('rejects unmasked client frames, fragmented / oversized control frames and RSV bits', () => {
    assert.ok(parseClientFrames(Buffer.from([0x81, 0x02, 0x68, 0x69])).protocolError);
    assert.ok(parseClientFrames(clientFrame(0x9, Buffer.alloc(126))).protocolError);
    assert.ok(parseClientFrames(clientFrame(0x8, Buffer.alloc(0), false)).protocolError);
    const rsv = clientFrame(0x1, Buffer.from('x'));
    rsv[0] = rsv[0]! | 0x40;
    assert.ok(parseClientFrames(rsv).protocolError);
    const huge = Buffer.from([0x82, 0x80 | 127, 0, 0, 0, 1, 0, 0, 0, 0]);
    assert.ok(parseClientFrames(huge).protocolError);
  });

  it('encodes 7-, 16- and 64-bit server frame lengths unmasked', () => {
    assert.deepEqual([...encodeServerFrame(0x1, Buffer.from('hi')).subarray(0, 2)], [0x81, 2]);
    const mid = encodeServerFrame(0x2, Buffer.alloc(300));
    assert.deepEqual([...mid.subarray(0, 4)], [0x82, 126, 1, 44]);
    const big = encodeServerFrame(0x2, Buffer.alloc(70_000));
    assert.equal(big[1], 127);
    assert.equal(big.readBigUInt64BE(2), 70_000n);
    assert.equal(big.length, 10 + 70_000);
  });
});
