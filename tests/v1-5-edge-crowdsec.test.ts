import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createEdgeHandler, createVercelEdgeMiddleware } from '../src/adapters/edge.ts';
import { formatCrowdSecDecisions, type CrowdSecDecision } from '../src/core/siem.ts';
import { configFromEnv } from '../src/core/config.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';
import { createCloudflareWorker, TokenMireStateDO } from '../src/adapters/cloudflare.ts';
import type { TarpitEvent } from '../src/core/types.ts';

const ROOT = path.resolve(import.meta.dirname, '..');

describe('v1.5: CrowdSec decision feed (/_tarpit/siem/crowdsec)', () => {
  it('exports valid CrowdSec JSON decisions with fail-closed query filters and stealth 404 when unauth', async () => {
    const dash = 'v15-crowdsec-dash-token-32chars00';
    const cfg = configFromEnv({
      TARPIT_SEED: 'v15-crowdsec-seed-32chars-min0000',
      DASHBOARD_TOKEN: dash,
      TARPIT_MODE: 'stealth',
      AUTH_GATE_MODE: 'strict',
    });
    const engine = new TarpitEngine(cfg);
    const envDecoy = engine.getCatalog().decoys.find((d) => d.category === 'env_config')!.path;

    // 1. Medium-severity initial decoy hit from IP A
    await engine.handle(new Request(`https://app.example${envDecoy}`), { remoteAddress: '198.51.100.10' });

    // 2. Critical canary replay from IP B
    const resB = await engine.handle(new Request(`https://app.example${envDecoy}`), { remoteAddress: '198.51.100.20' });
    const bodyB = await resB.response!.text();
    const akia = bodyB.match(/AKIA[A-Z2-7]{16}/)?.[0];
    assert.ok(akia, 'expected AKIA canary in env_config decoy');
    await engine.handle(new Request(`https://app.example/real-app?k=${akia}`), { remoteAddress: '198.51.100.20' });

    // Unauthenticated probe gets stealth miss (undefined)
    const unauth = await engine.handle(new Request('https://app.example/_tarpit/siem/crowdsec'));
    assert.equal(unauth.response, undefined);

    // Invalid query param fails closed with 400
    const bad = await engine.handle(new Request('https://app.example/_tarpit/siem/crowdsec?min_severity=bogus', {
      headers: { Authorization: `Bearer ${dash}` },
    }));
    assert.equal(bad.response?.status, 400);

    // Default feed includes both IPs with default 14400s duration
    const allRes = await engine.handle(new Request('https://app.example/_tarpit/siem/crowdsec', {
      headers: { Authorization: `Bearer ${dash}` },
    }));
    assert.equal(allRes.response?.status, 200);
    const all = (await allRes.response!.json()) as CrowdSecDecision[];
    assert.equal(all.length, 2);
    assert.ok(all.every((d) => d.origin === 'tokenmire' && d.type === 'ban' && d.scope === 'Ip' && d.duration === '14400s' && d.simulated === false));

    // canary_only=true + min_severity=critical + ttl_sec=3600 returns only IP B with 3600s duration
    const critRes = await engine.handle(
      new Request('https://app.example/_tarpit/siem/crowdsec?min_severity=critical&canary_only=true&ttl_sec=3600', {
        headers: { Authorization: `Bearer ${dash}` },
      }),
    );
    assert.equal(critRes.response?.status, 200);
    const crit = (await critRes.response!.json()) as CrowdSecDecision[];
    assert.equal(crit.length, 1);
    assert.equal(crit[0]!.value, '198.51.100.20');
    assert.equal(crit[0]!.duration, '3600s');
    assert.equal(crit[0]!.scenario, 'tokenmire/canary-replay-critical');

    // Sanitizes unknown / whitespace IPs in direct formatter calls
    const clean = formatCrowdSecDecisions([
      { ip: 'unknown', clusterKey: 'ip:unknown', firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), hitCount: 5, labyrinthHits: 0, credentialAttempts: 0, canaryReplays: 1, maxAiAgentScore: 90, categoriesVisited: ['env_config'], totalBytesServed: 100, totalTokensBurned: 25, totalTimeTrappedMs: 0, indicators: [] },
      { ip: '198.51.100.9\nfake', clusterKey: 'ip:bad', firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), hitCount: 5, labyrinthHits: 0, credentialAttempts: 0, canaryReplays: 1, maxAiAgentScore: 90, categoriesVisited: ['env_config'], totalBytesServed: 100, totalTokensBurned: 25, totalTimeTrappedMs: 0, indicators: [] },
    ]);
    assert.deepEqual(clean, []);
  });

  it('serves /_tarpit/siem/crowdsec from global TARPIT_DO state on Cloudflare Workers', async () => {
    const doObj = new TokenMireStateDO();
    const doNamespace = {
      idFromName: (name: string) => ({ toString: () => name }),
      get: () => ({ fetch: (req: Request) => doObj.fetch(req) }),
    };
    const worker = createCloudflareWorker();
    const env = {
      TARPIT_SEED: 'v15-do-crowdsec-seed-32chars-0000',
      DASHBOARD_TOKEN: 'v15-do-crowdsec-dash-32chars-0000',
      TARPIT_MODE: 'stealth',
      TARPIT_DO: doNamespace,
    };
    const pending: Promise<unknown>[] = [];
    const ctx = { waitUntil: (p: Promise<unknown>) => { pending.push(p); } };

    const envDecoy = new TarpitEngine(configFromEnv(env)).getCatalog().decoys.find((d) => d.category === 'env_config')!.path;
    await worker.fetch(new Request(`https://edge.example${envDecoy}`, { headers: { 'cf-connecting-ip': '203.0.113.55' } }), env, ctx);
    await Promise.all(pending);

    const res = await worker.fetch(
      new Request('https://edge.example/_tarpit/siem/crowdsec', { headers: { Authorization: `Bearer ${env.DASHBOARD_TOKEN}` } }),
      env,
      ctx,
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-tokenmire-state'), 'global');
    const list = (await res.json()) as CrowdSecDecision[];
    assert.ok(list.some((d) => d.value === '203.0.113.55'));
  });
});

describe('v1.5: Runtime-neutral Edge / Vercel Edge Middleware adapter (src/adapters/edge.ts)', () => {
  it('contains zero Node-only imports (node:*, Buffer, process)', () => {
    const src = fs.readFileSync(path.join(ROOT, 'src', 'adapters', 'edge.ts'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
    assert.doesNotMatch(src, /from\s+['"]node:/);
    assert.doesNotMatch(src, /\bBuffer\b|\bprocess\./);
  });

  it('intercepts decoys & stealth admin routes, passes real routes through as undefined/null, and detects real-route canary replays', async () => {
    const events: TarpitEvent[] = [];
    const pending: Promise<unknown>[] = [];
    const seed = 'v15-edge-adapter-seed-32chars-000';
    const dash = 'v15-edge-adapter-dash-32chars-000';
    const env = {
      TARPIT_SEED: seed,
      DASHBOARD_TOKEN: dash,
      TARPIT_MODE: 'stealth',
      AUTH_GATE_MODE: 'strict',
    };

    const middleware = createVercelEdgeMiddleware(env, { onEvent: (ev) => { events.push(ev); } });
    const waitUntil = (p: Promise<unknown>) => { pending.push(p); };

    // Real app route passes through as undefined (and /mcp is NOT claimed in middleware mode under ROOT_LURES=auto)
    const home = await middleware(new Request('https://app.vercel.app/api/orders', { headers: { 'x-forwarded-for': '198.51.100.77' } }), { waitUntil });
    assert.equal(home, undefined);
    const rootMcp = await middleware(new Request('https://app.vercel.app/mcp', { method: 'POST', body: '{}' }), { waitUntil });
    assert.equal(rootMcp, undefined);

    // Decoy path is intercepted and returns 200
    const envDecoy = new TarpitEngine(configFromEnv(env)).getCatalog().decoys.find((d) => d.category === 'env_config')!.path;
    const trap = await middleware(new Request(`https://app.vercel.app${envDecoy}`, { headers: { 'x-forwarded-for': '198.51.100.77' } }), { waitUntil });
    assert.ok(trap && trap.status === 200);
    const body = await trap.text();
    const akia = body.match(/AKIA[A-Z2-7]{16}/)?.[0];
    assert.ok(akia);

    // Replaying the canary on a REAL app route logs CRITICAL while still passing through (undefined)
    const replay = await middleware(new Request(`https://app.vercel.app/checkout?key=${akia}`, { headers: { 'x-forwarded-for': '198.51.100.77' } }), { waitUntil });
    assert.equal(replay, undefined);
    await Promise.all(pending);
    assert.ok(events.some((e) => e.severity === 'critical' && e.canaryReplays.length > 0));

    // Authenticated CrowdSec feed works through Edge middleware
    const cs = await middleware(new Request('https://app.vercel.app/_tarpit/siem/crowdsec?canary_only=true', { headers: { Authorization: `Bearer ${dash}` } }));
    assert.ok(cs && cs.status === 200);
    const decisions = (await cs.json()) as CrowdSecDecision[];
    assert.equal(decisions.length, 1);
    assert.equal(decisions[0]!.value, '198.51.100.77');
  });

  it('fails open on REQUIRE_PERSISTENT_SEED=true in middleware mode and returns 503 in standalone mode', async () => {
    const mw = createEdgeHandler({ REQUIRE_PERSISTENT_SEED: 'true' }, { middlewareMode: true });
    assert.equal(await mw(new Request('https://app.vercel.app/robots.txt')), null);

    const standalone = createEdgeHandler({ REQUIRE_PERSISTENT_SEED: 'true' }, { middlewareMode: false });
    const res = await standalone(new Request('https://sensor.vercel.app/robots.txt'));
    assert.equal(res?.status, 503);
  });
});
