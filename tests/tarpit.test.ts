import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import type http from 'node:http';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { TarpitConfig, TarpitEvent } from '../src/core/types.ts';
import {
  buildDecoyCatalog,
  isValidLabyrinthHop,
  makeLabyrinthHopUrl,
  matchDecoyUrl,
} from '../src/core/path-generator.ts';
import { createRng } from '../src/core/prng.ts';
import {
  generateSyntheticAssets,
  randomAwsAccessKey,
  randomBcryptHash,
  randomValidJwt,
} from '../src/core/asset-generator.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';
import { formatAlertPayload, resolveAlertFormat } from '../src/core/alerting.ts';
import { createTarpitMiddleware } from '../src/adapters/node.ts';

function makeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  return {
    ...DEFAULT_CONFIG,
    seed: 'unit-test-seed-88312',
    baseTtfbMs: 0,
    dripDelayMs: 0,
    ...overrides,
  };
}

describe('Polymorphic decoy paths & multi-grammar labyrinth hops', () => {
  it('generates distinct path catalogs for different seeds with near-zero overlap', () => {
    const catA = buildDecoyCatalog(makeConfig({ seed: 'acme-prod-99182', organizationHint: 'acme' }));
    const catB = buildDecoyCatalog(makeConfig({ seed: 'globex-edge-44710', organizationHint: 'globex' }));

    assert.equal(catA.decoys.length, 42);
    assert.equal(catB.decoys.length, 42);

    const setA = new Set(catA.decoys.map((d) => d.path));
    const overlap = catB.decoys.filter((d) => setA.has(d.path));
    assert.ok(overlap.length <= 2, `Expected near-zero overlap, got ${overlap.length}`);

    // robots.txt should be subtle (2-4 entries, no .env or .sql/.gz filenames)
    assert.ok(catA.robotsPaths.length >= 2 && catA.robotsPaths.length <= 4);
    for (const p of catA.robotsPaths) {
      assert.ok(!/\.env|\.sql|\.gz|\.bak/i.test(p), `robots.txt should not advertise raw secret/backup files: ${p}`);
    }
  });

  it('supports time-window rotation with graceful previous-window overlap', () => {
    const cfg = makeConfig({ seed: 'rotate-seed-abc', rotationWindowHours: 24 });
    const t0 = Date.UTC(2026, 11, 20, 12, 0, 0);
    const tNext = t0 + 24 * 3_600_000;

    const cat0 = buildDecoyCatalog(cfg, t0);
    const cat1 = buildDecoyCatalog(cfg, tNext);

    assert.notEqual(cat0.windowId, cat1.windowId);
    const oldUrl = new URL(`https://example.test${cat0.decoys[0]!.path}`);
    assert.ok(matchDecoyUrl(cfg, oldUrl, tNext), 'Previous-window decoy should still match during overlap');
  });

  it('verifies all 4 polymorphic labyrinth hop grammars and rejects tampered/cross-seed hops', () => {
    const cfg = makeConfig({ seed: 'labyrinth-v2-secret' });
    const otherCfg = makeConfig({ seed: 'different-deployment-seed' });

    const hops: string[] = [];
    for (let i = 0; i < 20; i++) {
      const hop = makeLabyrinthHopUrl(cfg, `/root-${i}`, i + 1);
      hops.push(hop);
      const url = new URL(hop, 'https://example.test');
      assert.equal(isValidLabyrinthHop(cfg, url), true, `Hop should validate: ${hop}`);
      assert.equal(isValidLabyrinthHop(otherCfg, url), false, `Cross-seed hop must fail: ${hop}`);
    }

    // Confirm multiple distinct URL grammars are actually produced (not a single regex)
    const hasQueryGrammar = hops.some((h) => h.includes('?cursor='));
    const hasPathGrammar = hops.some((h) => !h.includes('?cursor='));
    assert.ok(hasQueryGrammar && hasPathGrammar, 'Expected multiple polymorphic labyrinth hop grammars');
  });
});

describe('Randomized prized fake assets & anti-fingerprinting', () => {
  it('generates cryptographically well-formed JWTs, Base32 AWS keys, and valid bcrypt hashes', () => {
    const rng = createRng('asset-crypto-check');
    const jwt = randomValidJwt(rng, 'acme.io');
    const parts = jwt.split('.');
    assert.equal(parts.length, 3);

    const decodeB64Url = (s: string) =>
      JSON.parse(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    const header = decodeB64Url(parts[0]!) as { alg: string; typ: string; kid: string };
    const payload = decodeB64Url(parts[1]!) as { sub: string; iss: string; exp: number; iat: number };

    assert.equal(header.typ, 'JWT');
    assert.ok(['HS256', 'RS256', 'ES256'].includes(header.alg));
    assert.equal(payload.iss, 'https://auth.acme.io');
    assert.ok(payload.exp > payload.iat);

    for (let i = 0; i < 10; i++) {
      assert.match(randomAwsAccessKey(rng), /^AKIA[A-Z2-7]{16}$/);
      assert.match(randomBcryptHash(rng), /^\$2b\$1[0-2]\$[.\/A-Za-z0-9]{53}$/);
    }

    // Two different seeds produce distinct prized asset bundles
    const a = generateSyntheticAssets(createRng('seed-one'), 'acme');
    const b = generateSyntheticAssets(createRng('seed-two'), 'globex');
    assert.notEqual(a.awsAccessKey, b.awsAccessKey);
    assert.notEqual(a.dbDsn, b.dbDsn);
    assert.notEqual(a.jwtToken, b.jwtToken);
  });

  it('strips all synthetic X-* tarpit headers, enforces HTTP methods, gzips .gz decoys, and keeps pagination monotonic', async () => {
    const cfg = makeConfig({
      seed: 'anti-fp-seed-55',
      organizationHint: 'acme',
      mirrorHeaders: { Server: 'nginx', 'X-Frame-Options': 'DENY' },
    });
    const engine = new TarpitEngine(cfg);
    const catalog = engine.getCatalog();

    // 1. Check robots.txt has no honeypot comment and supports HEAD
    const robotsGet = await engine.handle(new Request('https://example.test/robots.txt'));
    const robotsBody = await robotsGet.response!.text();
    assert.ok(!robotsBody.includes('Internal administrative'), 'robots.txt must not include static honeypot comment');
    assert.equal(robotsGet.response!.headers.get('server'), 'nginx');

    const robotsHead = await engine.handle(new Request('https://example.test/robots.txt', { method: 'HEAD' }));
    assert.equal(robotsHead.response!.status, 200);
    assert.equal(await robotsHead.response!.text(), '');

    // 2. Wrong HTTP method on env_config -> 405
    const envDecoy = catalog.decoys.find((d) => d.category === 'env_config')!;
    const delRes = await engine.handle(new Request(`https://example.test${envDecoy.path}`, { method: 'DELETE' }));
    assert.equal(delRes.response!.status, 405);

    // 3. GET on non-playground GraphQL -> 405; empty POST on admin_portal -> 400
    const gqlDecoy =
      catalog.decoys.find((d) => d.category === 'graphql_internal' && !d.path.includes('playground')) ??
      catalog.decoys.find((d) => d.category === 'graphql_internal')!;
    const gqlGet = await engine.handle(new Request(`https://example.test${gqlDecoy.path}`, { method: 'GET' }));
    assert.equal(gqlGet.response!.status, gqlDecoy.path.includes('playground') ? 200 : 405);

    const adminDecoy = catalog.decoys.find((d) => d.category === 'admin_portal')!;
    const emptyPost = await engine.handle(
      new Request(`https://example.test${adminDecoy.path}`, { method: 'POST', body: '' }),
    );
    assert.equal(emptyPost.response!.status, 400);

    // 4. Verify zero bespoke X-* tarpit headers on valid decoy hit
    const envGet = await engine.handle(new Request(`https://example.test${envDecoy.path}`));
    for (const badHeader of [
      'x-config-rev',
      'x-portal-build',
      'x-api-catalog',
      'x-archive-chunk',
      'x-runtime-node',
      'x-graphql-engine',
      'x-page-depth',
      'x-next-cursor',
    ]) {
      assert.equal(envGet.response!.headers.get(badHeader), null, `Header ${badHeader} must not exist`);
    }

    // 5. Monotonic total_count across pages on a labyrinth hop
    const hopUrl = makeLabyrinthHopUrl(cfg, '/chain-root-1', 1);
    const p1Url = new URL(hopUrl, 'https://example.test');
    p1Url.searchParams.set('page', '1');
    const p2Url = new URL(hopUrl, 'https://example.test');
    p2Url.searchParams.set('page', '2');

    const r1 = (await (await engine.handle(new Request(p1Url.toString()))).response!.json()) as {
      total_count: number;
      page: number;
    };
    const r2 = (await (await engine.handle(new Request(p2Url.toString()))).response!.json()) as {
      total_count: number;
      page: number;
    };
    assert.equal(r1.total_count, r2.total_count, 'total_count must stay constant across pages');
    assert.equal(r1.page, 1);
    assert.equal(r2.page, 2);

    // 6. Real gzip magic bytes (0x1f 0x8b) for .gz backup decoys
    const gzDecoy = buildDecoyCatalog(makeConfig({ seed: 'gz-check-seed', decoysPerCategory: 20 }))
      .decoys.find((d) => d.category === 'backup_dump' && d.path.endsWith('.gz'));
    if (gzDecoy) {
      const gzEngine = new TarpitEngine(makeConfig({ seed: 'gz-check-seed', decoysPerCategory: 20 }));
      const gzRes = await gzEngine.handle(new Request(`https://example.test${gzDecoy.path}`));
      assert.equal(gzRes.response!.headers.get('content-type'), 'application/gzip');
      const buf = new Uint8Array(await gzRes.response!.arrayBuffer());
      assert.equal(buf[0], 0x1f);
      assert.equal(buf[1], 0x8b);
    }
  });
});

describe('Alerting, severity escalation & nimble AI synthesizer', () => {
  it('escalates alerts (medium -> high -> critical) and formats Slack/Discord/PagerDuty payloads', async () => {
    const sentWebhooks: Array<{ url: string; body: Record<string, unknown> }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      sentWebhooks.push({
        url: String(input),
        body: JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>,
      });
      return new Response('ok', { status: 200 });
    };

    const cfg = makeConfig({
      seed: 'alert-escalation-seed',
      alertWebhookUrl: 'https://hooks.slack.com/services/T00/B00/XXX',
      alertCooldownSec: 300,
      trustedProxy: 'cloudflare',
    });

    const engine = new TarpitEngine(cfg, { fetchFn: mockFetch });
    const catalog = engine.getCatalog();
    const envDecoy = catalog.decoys.find((d) => d.category === 'env_config')!;
    const adminDecoy = catalog.decoys.find((d) => d.category === 'admin_portal')!;

    // Hit 1: Initial decoy hit -> MEDIUM alert dispatched
    const res1 = await engine.handle(
      new Request(`https://example.test${envDecoy.path}`, { headers: { 'cf-connecting-ip': '203.0.113.9' } }),
    );
    assert.equal(res1.event?.severity, 'medium');
    assert.equal(sentWebhooks.length, 1);
    assert.ok(Array.isArray(sentWebhooks[0]!.body.blocks), 'Should auto-format Slack Block Kit');

    // Hit 2: Repeat same-severity decoy within cooldown -> suppressed
    await engine.handle(
      new Request(`https://example.test${envDecoy.path}`, { headers: { 'cf-connecting-ip': '203.0.113.9' } }),
    );
    assert.equal(sentWebhooks.length, 1, 'Same-severity repeat within cooldown should be suppressed');

    // Hit 3: Labyrinth hop -> escalates to HIGH (bypasses cooldown!)
    const hop = makeLabyrinthHopUrl(cfg, envDecoy.path, 2);
    const res3 = await engine.handle(
      new Request(new URL(hop, 'https://example.test').toString(), {
        headers: { 'cf-connecting-ip': '203.0.113.9' },
      }),
    );
    assert.equal(res3.event?.severity, 'critical'); // 3rd hit triggers sustained_autonomous_agent_loop (critical)!
    assert.equal(sentWebhooks.length, 2, 'Escalation must bypass cooldown immediately');

    // Hit 4: Credential POST from a fresh IP -> immediate CRITICAL
    const res4 = await engine.handle(
      new Request(`https://example.test${adminDecoy.path}`, {
        method: 'POST',
        headers: { 'cf-connecting-ip': '203.0.113.55', 'content-type': 'application/x-www-form-urlencoded' },
        body: 'email=admin@acme.io&password=Password123!',
      }),
    );
    assert.equal(res4.event?.severity, 'critical');
    assert.equal(res4.event?.triggerReason, 'credential_submission_in_tarpit');
    assert.equal(sentWebhooks.length, 3);

    // Verify Discord & PagerDuty formatters
    const discordCfg = makeConfig({ alertWebhookUrl: 'https://discord.com/api/webhooks/123/abc' });
    assert.equal(resolveAlertFormat(discordCfg), 'discord');
    assert.ok(Array.isArray(formatAlertPayload(discordCfg, res4.event!).embeds));

    const pdCfg = makeConfig({
      alertWebhookUrl: 'https://events.pagerduty.com/v2/enqueue',
      pagerDutyRoutingKey: 'rk_123',
    });
    assert.equal(resolveAlertFormat(pdCfg), 'pagerduty');
    assert.equal(formatAlertPayload(pdCfg, res4.event!).event_action, 'trigger');
  });

  it('uses optional AI synthesizer with caching and seamless fallback', async () => {
    let aiCalls = 0;
    const mockFetch: typeof fetch = async (_u, init) => {
      aiCalls++;
      const parsed = JSON.parse(String(init?.body ?? '{}')) as { systemInstruction?: { parts?: Array<{ text?: string }> } };
      const sys = parsed.systemInstruction?.parts?.[0]?.text ?? '';
      const hopMatch = sys.match(/next-hop references: (\/[^,\s]+)/);
      const hop = hopMatch ? hopMatch[1]! : '/v1/sync';
      return new Response(
        JSON.stringify({
          candidates: [{ content: { parts: [{ text: `AI_ENV=production\nAI_CUSTOM_SECRET=fake_12345\nSYNC=${hop}\n` }] } }],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const cfg = makeConfig({
      seed: 'ai-synth-seed',
      aiProvider: 'gemini',
      aiApiKey: 'test-key',
      aiBusinessContext: 'Healthcare billing API',
    });

    const engine = new TarpitEngine(cfg, { fetchFn: mockFetch });
    const envDecoy =
      engine.getCatalog().decoys.find((d) => d.category === 'env_config' && !d.path.endsWith('.json')) ??
      engine.getCatalog().decoys.find((d) => d.category === 'env_config')!;

    const r1 = await engine.handle(new Request(`https://example.test${envDecoy.path}`));
    const b1 = await r1.response!.text();
    assert.ok(b1.includes('AI_CUSTOM_SECRET=fake_12345'));
    assert.equal(aiCalls, 1);

    // Second identical hit must use cache (0 extra LLM calls!)
    const r2 = await engine.handle(new Request(`https://example.test${envDecoy.path}`));
    const b2 = await r2.response!.text();
    assert.equal(b2, b1);
    assert.equal(aiCalls, 1, 'Repeated hit should be served from cache without calling LLM again');
  });
});

describe('Node.js middleware safety (does not drain non-decoy POST bodies)', () => {
  it('passes legitimate POST requests to next() with request stream completely intact', async () => {
    const cfg = makeConfig({ seed: 'node-safe-mw-seed' });
    const middleware = createTarpitMiddleware(cfg);

    const payload = JSON.stringify({ orderId: 'ord_999', amount: 4200 });
    const reqStream = new PassThrough();
    const req = Object.assign(reqStream, {
      url: '/api/real-checkout',
      method: 'POST',
      headers: { host: 'shop.example.test', 'content-type': 'application/json' },
      socket: { remoteAddress: '127.0.0.1' },
    }) as unknown as http.IncomingMessage;
    reqStream.end(payload);

    const res = new PassThrough() as unknown as http.ServerResponse;

    let nextCalled = false;
    let downstreamBody = '';
    await middleware(req, res, () => {
      nextCalled = true;
    });

    assert.equal(nextCalled, true, 'Non-decoy POST must call next()');

    // Read the stream downstream just like express.json() would
    for await (const chunk of req) {
      downstreamBody += Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
    }
    assert.equal(downstreamBody, payload, 'Downstream body parser must receive the untouched POST body');
  });
});

describe('Stealth Live Dashboard & SIEM Feeds (Pull + Push)', () => {
  it('hides dashboard/SIEM endpoints (stealth 404) when unauthenticated and serves CEF/ECS/NDJSON/IOC feeds when authorized', async () => {
    const pushedSiem: Array<{ url: string; auth: string | null; body: string }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const hdrs = new Headers(init?.headers);
      pushedSiem.push({
        url: String(input),
        auth: hdrs.get('authorization'),
        body: String(init?.body ?? ''),
      });
      return new Response('ok', { status: 200 });
    };

    const cfg = makeConfig({
      seed: 'siem-dashboard-seed',
      trustedProxy: 'cloudflare',
      dashboardToken: 'super-secret-soc-token',
      siemPushUrl: 'https://siem.example.test/hec',
      siemPushToken: 'Splunk hec-999',
      siemPushFormat: 'cef',
    });

    const engine = new TarpitEngine(cfg, { fetchFn: mockFetch });
    const catalog = engine.getCatalog();
    const envDecoy = catalog.decoys.find((d) => d.category === 'env_config')!;
    const adminDecoy = catalog.decoys.find((d) => d.category === 'admin_portal')!;

    // 1. Stealth check: unauthenticated or wrong-token requests must NOT match (404)
    const unauth = await engine.handle(new Request('https://example.test/_tarpit/dashboard'));
    assert.equal(unauth.matched, false);
    const wrongTok = await engine.handle(
      new Request('https://example.test/_tarpit/siem/cef', { headers: { Authorization: 'Bearer wrong' } }),
    );
    assert.equal(wrongTok.matched, false);

    // 2. Trigger two trapped hits (1 medium from IP A, 1 critical cred POST from IP B)
    await engine.handle(
      new Request(`https://example.test${envDecoy.path}`, { headers: { 'cf-connecting-ip': '198.51.100.10' } }),
    );
    await engine.handle(
      new Request(`https://example.test${adminDecoy.path}`, {
        method: 'POST',
        headers: { 'cf-connecting-ip': '198.51.100.20' },
        body: 'email=ops@acme.io&password=secret',
      }),
    );

    // Verify Push SIEM forwarded both events as CEF with Splunk HEC Authorization header
    assert.equal(pushedSiem.length, 2);
    assert.equal(pushedSiem[0]!.auth, 'Splunk hec-999');
    assert.ok(pushedSiem[0]!.body.startsWith('CEF:0|TokenMire|TarpitEngine|1.2.0|'));

    const authHeaders = { Authorization: 'Bearer super-secret-soc-token' };

    // 3. Dashboard HTML & Stats API
    const dashRes = await engine.handle(
      new Request('https://example.test/_tarpit/dashboard', { headers: authHeaders }),
    );
    assert.equal(dashRes.matched, true);
    assert.ok((await dashRes.response!.text()).includes('TokenMire — Live Telemetry'));

    const statsRes = await engine.handle(
      new Request('https://example.test/_tarpit/api/stats', { headers: authHeaders }),
    );
    const stats = (await statsRes.response!.json()) as {
      totals: { totalHits: number; totalCritical: number };
      sessions: unknown[];
    };
    assert.equal(stats.totals.totalHits, 2);
    assert.equal(stats.totals.totalCritical, 1);
    assert.equal(stats.sessions.length, 2);

    // 4. Pull SIEM Feeds: CEF, ECS, NDJSON, and severity-filtered IOC IP Blocklist
    const cefText = await (
      await engine.handle(new Request('https://example.test/_tarpit/siem/cef', { headers: authHeaders }))
    ).response!.text();
    assert.equal(cefText.trim().split('\n').length, 2);
    assert.ok(cefText.includes('src=198.51.100.20'));

    const ecsText = await (
      await engine.handle(new Request('https://example.test/_tarpit/siem/ecs', { headers: authHeaders }))
    ).response!.text();
    const ecsFirst = JSON.parse(ecsText.trim().split('\n')[0]!) as { ecs: { version: string }; source: { ip: string } };
    assert.equal(ecsFirst.ecs.version, '8.11.0');
    assert.equal(ecsFirst.source.ip, '198.51.100.10');

    const ndjsonText = await (
      await engine.handle(new Request('https://example.test/_tarpit/siem/ndjson', { headers: authHeaders }))
    ).response!.text();
    assert.equal(ndjsonText.trim().split('\n').length, 2);

    const iocAll = await (
      await engine.handle(new Request('https://example.test/_tarpit/siem/ioc', { headers: authHeaders }))
    ).response!.text();
    assert.ok(iocAll.includes('198.51.100.10') && iocAll.includes('198.51.100.20'));

    const iocCrit = await (
      await engine.handle(
        new Request('https://example.test/_tarpit/siem/ioc?min_severity=critical', { headers: authHeaders }),
      )
    ).response!.text();
    assert.ok(!iocCrit.includes('198.51.100.10') && iocCrit.includes('198.51.100.20'));
  });
});

describe('High-Leverage Signals (Canary Replay, Cadence Fan-Out, JA4/ASN) & STIX/OCSF/Canary Feeds', () => {
  it('detects cross-IP canary replay, parallel worker fan-out, JA4 clustering, and serves STIX 2.1 / OCSF / Canary feeds', async () => {
    const cfg = makeConfig({
      seed: 'signals-and-stix-seed-99',
      trustedProxy: 'cloudflare',
      dashboardToken: 'soc-token-xyz',
    });
    const engine = new TarpitEngine(cfg);
    const t0 = Date.UTC(2026, 11, 21, 17, 0, 0);
    const catalog = engine.getCatalog(t0);
    // Pick a .env / plain-text env_config decoy that emits a JWT + AKIA key
    const envDecoy =
      catalog.decoys.find((d) => d.category === 'env_config' && !d.path.endsWith('.json') && !d.path.endsWith('.yaml') && !d.path.endsWith('.yml') && !d.path.endsWith('.toml') && !d.path.endsWith('.ini') && !d.path.endsWith('.conf') && !d.path.endsWith('.properties')) ??
      catalog.decoys.find((d) => d.category === 'env_config')!;
    const debugDecoy = catalog.decoys.find((d) => d.category === 'debug_telemetry')!;
    const apiDecoy = catalog.decoys.find((d) => d.category === 'api_schema')!;

    // 1. Attacker IP 1 fetches env_config (with JA4 + ASN headers)
    const r1 = await engine.handle(
      new Request(`https://example.test${envDecoy.path}`, {
        headers: {
          'cf-connecting-ip': '203.0.113.10',
          'x-ja4': 't13d1516h2_8daaf6152771_e5627efa2ab1',
          'x-client-asn': '14061',
          'x-client-as-org': 'DigitalOcean, LLC',
        },
      }),
      { nowMs: t0 },
    );
    const body1 = await r1.response!.text();
    const akiaMatch = body1.match(/\b(AKIA[A-Z2-7]{16})\b/);
    assert.ok(akiaMatch, 'env_config should emit a valid AKIA canary key');
    assert.equal(r1.event?.session.clusterKey, 'ja4:t13d1516h2_8daaf6152771_e5627efa2ab1');

    // 2. Attacker rotates to IP 2 and replays the fake AKIA key in a query/header -> immediate CRITICAL!
    const rReplay = await engine.handle(
      new Request(`https://example.test${debugDecoy.path}?key=${akiaMatch![1]}`, {
        headers: { 'cf-connecting-ip': '198.51.100.77' },
      }),
      { nowMs: t0 + 1500 },
    );
    assert.equal(rReplay.event?.severity, 'critical');
    assert.equal(rReplay.event?.triggerReason, 'canary_asset_replayed_by_agent');
    assert.ok(rReplay.event!.artexIndicators.includes('canary:replayed:aws_access_key'));
    assert.equal(rReplay.event!.canaryReplays[0]!.originallyIssuedToIp, '203.0.113.10');
    assert.ok(rReplay.event!.aiAgentScore >= 65);

    // 3. Parallel worker fan-out burst (2 more hits from IP 1 within 600ms -> 3 hits in 2s)
    await engine.handle(
      new Request(`https://example.test${apiDecoy.path}`, { headers: { 'cf-connecting-ip': '203.0.113.10' } }),
      { nowMs: t0 + 250 },
    );
    const rBurst = await engine.handle(
      new Request(`https://example.test${debugDecoy.path}`, { headers: { 'cf-connecting-ip': '203.0.113.10' } }),
      { nowMs: t0 + 500 },
    );
    assert.ok(rBurst.event!.artexIndicators.includes('behavior:parallel-worker-fanout'));
    assert.ok(rBurst.event!.artexIndicators.includes('behavior:machine-speed-cadence'));

    const auth = { Authorization: 'Bearer soc-token-xyz' };

    // 4. Verify STIX 2.1 Bundle feed
    const stixRes = await engine.handle(new Request('https://example.test/_tarpit/siem/stix', { headers: auth }));
    assert.equal(stixRes.response!.headers.get('content-type'), 'application/stix+json; version=2.1');
    const stix = (await stixRes.response!.json()) as { type: string; objects: Array<{ type: string; pattern?: string }> };
    assert.equal(stix.type, 'bundle');
    assert.ok(stix.objects.some((o) => o.type === 'indicator' && o.pattern?.includes('198.51.100.77')));
    assert.ok(stix.objects.some((o) => o.type === 'attack-pattern'));
    assert.ok(stix.objects.some((o) => o.type === 'relationship'));

    // 5. Verify OCSF v1.3 Detection Finding feed
    const ocsfText = await (
      await engine.handle(new Request('https://example.test/_tarpit/siem/ocsf', { headers: auth }))
    ).response!.text();
    const ocsfFirst = JSON.parse(ocsfText.trim().split('\n')[0]!) as {
      class_uid: number;
      metadata: { version: string };
      observables: Array<{ name: string; value: string }>;
    };
    assert.equal(ocsfFirst.class_uid, 2004);
    assert.equal(ocsfFirst.metadata.version, '1.3.0');
    assert.ok(ocsfFirst.observables.some((o) => o.name === 'tls.ja4'));

    // 6. Verify Canary Watchlist feed with CloudTrail KQL/Splunk queries
    const canaries = (await (
      await engine.handle(new Request('https://example.test/_tarpit/siem/canaries', { headers: auth }))
    ).response!.json()) as {
      watchlists: { aws_access_key_ids: string[] };
      detection_queries: { aws_cloudtrail_kql: string; splunk_cloudtrail: string };
    };
    assert.ok(canaries.watchlists.aws_access_key_ids.includes(akiaMatch![1]!));
    assert.ok(canaries.detection_queries.aws_cloudtrail_kql.includes(akiaMatch![1]!));
  });
});
