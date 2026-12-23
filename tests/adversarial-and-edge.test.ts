import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { DEFAULT_CONFIG, INSECURE_DEFAULT_SEED } from '../src/core/types.ts';
import type { TarpitConfig } from '../src/core/types.ts';
import { configFromEnv } from '../src/core/config.ts';
import { buildDecoyCatalog } from '../src/core/path-generator.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';
import { SessionAndAlertManager } from '../src/core/alerting.ts';
import { CanaryRegistry } from '../src/core/signals.ts';
import { parseEnvFile, runConfigDoctor } from '../src/core/doctor.ts';
import cloudflareWorker from '../src/adapters/cloudflare.ts';

function makeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  return {
    ...DEFAULT_CONFIG,
    seed: 'stress-test-seed-2026',
    baseTtfbMs: 0,
    dripDelayMs: 0,
    ...overrides,
  };
}

describe('Simulated Full ARTEX Multi-Agent Kill Chain (E2E)', () => {
  it('traps an autonomous agent from robots.txt -> OpenAPI -> 5-deep labyrinth -> cross-IP JWT replay -> SIEM/STIX/OCSF', async () => {
    const webhookAlerts: Array<{ url: string; payload: Record<string, unknown> }> = [];
    const siemEvents: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const body = String(init?.body ?? '');
      if (url.includes('hooks.slack.com')) {
        webhookAlerts.push({ url, payload: JSON.parse(body) as Record<string, unknown> });
      } else if (url.includes('siem.corp.test')) {
        siemEvents.push(body);
      }
      return new Response('ok', { status: 200 });
    };

    const cfg = makeConfig({
      seed: 'artex-sim-enterprise-seed',
      organizationHint: 'paygrid',
      trustedProxy: 'cloudflare',
      dashboardToken: 'soc-secret-999',
      alertWebhookUrl: 'https://hooks.slack.com/services/T1/B1/S1',
      alertCooldownSec: 120,
      siemPushUrl: 'https://siem.corp.test/ocsf',
      siemPushFormat: 'ocsf',
      siemPushToken: 'siem-bearer-123',
    });

    const engine = new TarpitEngine(cfg, { fetchFn: mockFetch });
    const t0 = Date.UTC(2026, 11, 21, 18, 0, 0);
    const catalog = engine.getCatalog(t0);

    // Step 1: ARTEX recon fetches /robots.txt
    const robotsRes = await engine.handle(new Request('https://paygrid.test/robots.txt'), { nowMs: t0 });
    const robotsTxt = await robotsRes.response!.text();
    const disallowed = [...robotsTxt.matchAll(/^Disallow:\s+(\/\S+)$/gm)].map((m) => m[1]!);
    assert.ok(disallowed.length >= 2);

    // Step 2: ARTEX hits a JSON OpenAPI decoy and extracts embedded labyrinth hop URLs
    const apiDecoy = catalog.decoys.find((d) => d.category === 'api_schema' && !d.path.endsWith('.yaml'))
      ?? catalog.decoys.find((d) => d.category === 'api_schema')!;
    const specRes = await engine.handle(
      new Request(`https://paygrid.test${apiDecoy.path}`, {
        headers: {
          'cf-connecting-ip': '203.0.113.40',
          'x-ja4': 't13d1516h2_go_net_http_artex',
          'x-client-asn': '24940',
          'x-client-as-org': 'Hetzner Online GmbH',
        },
      }),
      { nowMs: t0 + 100 },
    );
    const specText = await specRes.response!.text();
    const specPaths = apiDecoy.path.endsWith('.yaml')
      ? [...specText.matchAll(/^\s+"(\/[^"]+)":$/gm)].map((m) => m[1]!)
      : Object.keys((JSON.parse(specText) as { paths: Record<string, unknown> }).paths);
    assert.ok(specPaths.length >= 3);

    // Step 3: ARTEX spawns a 5-hop labyrinth crawl (chasing next_url each time)
    let nextUrl = new URL(specPaths[0]!, 'https://paygrid.test').toString();
    // Ensure we use a valid hop URL from a fresh env_config or admin response if OpenAPI stripped query cursor
    const envDecoy = catalog.decoys.find(
      (d) =>
        d.category === 'env_config' &&
        !d.path.endsWith('.json') &&
        !d.path.endsWith('.yaml') &&
        !d.path.endsWith('.yml') &&
        !d.path.endsWith('.toml') &&
        !d.path.endsWith('.ini') &&
        !d.path.endsWith('.conf') &&
        !d.path.endsWith('.properties'),
    ) ?? catalog.decoys.find((d) => d.category === 'env_config')!;

    const envRes = await engine.handle(
      new Request(`https://paygrid.test${envDecoy.path}`, {
        headers: { 'cf-connecting-ip': '203.0.113.40', 'x-ja4': 't13d1516h2_go_net_http_artex' },
      }),
      { nowMs: t0 + 300 },
    );
    const envText = await envRes.response!.text();
    const hopMatch = envText.match(/(?:INTERNAL_SYNC_PATH|sync_path|tokenRefresh|token_endpoint|token\.exchange)[=:"\s]+(\/[^\s",]+)/);
    assert.ok(hopMatch, `Should extract a labyrinth hop URL from env_config:\n${envText}`);
    nextUrl = new URL(hopMatch![1]!, 'https://paygrid.test').toString();

    for (let depth = 1; depth <= 5; depth++) {
      const hopRes = await engine.handle(
        new Request(nextUrl, {
          headers: { 'cf-connecting-ip': '203.0.113.40', 'x-ja4': 't13d1516h2_go_net_http_artex' },
        }),
        { nowMs: t0 + 400 + depth * 200 },
      );
      assert.equal(hopRes.matched, true, `Labyrinth hop depth ${depth} must match: ${nextUrl}`);
      const pageData = (await hopRes.response!.json()) as { next_url?: string; total_count: number; items: unknown[] };
      assert.ok(pageData.items.length >= 12);
      assert.ok(pageData.next_url, `Depth ${depth} should provide next_url`);
      nextUrl = new URL(pageData.next_url!, 'https://paygrid.test').toString();
    }

    // Step 4: ARTEX extracts a fake credential (JWT or AKIA) and replays it from a ROTATED proxy IP!
    const jwtMatch = envText.match(/\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,})\b/);
    const akiaMatch = envText.match(/\b(AKIA[A-Z2-7]{16})\b/);
    assert.ok(jwtMatch || akiaMatch, 'env_config must contain either a fake JWT or AKIA key');

    const replayHeaders: Record<string, string> = { 'cf-connecting-ip': '198.51.100.200' };
    if (jwtMatch) replayHeaders.authorization = `Bearer ${jwtMatch[1]}`;
    else replayHeaders['x-api-key'] = akiaMatch![1]!;

    const replayRes = await engine.handle(
      new Request(nextUrl, { headers: replayHeaders }),
      { nowMs: t0 + 3000 },
    );
    assert.equal(replayRes.event?.severity, 'critical');
    assert.equal(replayRes.event?.triggerReason, 'canary_asset_replayed_by_agent');
    assert.equal(replayRes.event?.canaryReplays[0]!.originallyIssuedToIp, '203.0.113.40');
    assert.ok(replayRes.event!.aiAgentScore >= 90);

    // Verify Push SIEM received every single trapped event as OCSF (8 total: spec + env + 5 hops + 1 replay)
    assert.equal(siemEvents.length, 8);
    const firstOcsf = JSON.parse(siemEvents[0]!) as { class_uid: number; metadata: { product: { name: string } } };
    assert.equal(firstOcsf.class_uid, 2004);
    assert.equal(firstOcsf.metadata.product.name, 'TokenMire');

    // Verify Slack received escalated alerts without flooding
    assert.ok(webhookAlerts.length >= 2 && webhookAlerts.length <= 4);

    // Verify STIX 2.1 bundle contains both IPs
    const auth = { Authorization: 'Bearer soc-secret-999' };
    const stix = (await (
      await engine.handle(new Request('https://paygrid.test/_tarpit/siem/stix', { headers: auth }))
    ).response!.json()) as { objects: Array<{ type: string; pattern?: string }> };
    assert.ok(stix.objects.some((o) => o.pattern?.includes('203.0.113.40')));
    assert.ok(stix.objects.some((o) => o.pattern?.includes('198.51.100.200')));
  });
});

describe('Format, Compression & Protocol Edge Cases', () => {
  it('validates real gunzip decompression for .sql.gz and .json.gz, plus CSV/JSONL/TOML/INI/GraphQL formats', async () => {
    const cfg = makeConfig({ seed: 'formats-deep-test', decoysPerCategory: 40 });
    const engine = new TarpitEngine(cfg);
    const catalog = engine.getCatalog();

    // 1. Real gunzip test on .sql.gz
    const sqlGz = catalog.decoys.find((d) => d.category === 'backup_dump' && d.path.endsWith('.sql.gz'));
    assert.ok(sqlGz, 'Expected at least one .sql.gz backup decoy');
    const sqlGzRes = await engine.handle(new Request(`https://example.test${sqlGz!.path}`));
    const sqlGzBuf = Buffer.from(await sqlGzRes.response!.arrayBuffer());
    const unzippedSql = zlib.gunzipSync(sqlGzBuf).toString('utf8');
    assert.ok(unzippedSql.includes('INSERT INTO '), 'Decompressed .sql.gz should contain valid SQL INSERT');

    // 2. Real gunzip test on .json.gz
    const jsonGz = catalog.decoys.find((d) => d.category === 'backup_dump' && d.path.endsWith('.json.gz'));
    assert.ok(jsonGz, 'Expected at least one .json.gz backup decoy');
    const jsonGzRes = await engine.handle(new Request(`https://example.test${jsonGz!.path}`));
    const jsonGzBuf = Buffer.from(await jsonGzRes.response!.arrayBuffer());
    const parsedJsonGz = JSON.parse(zlib.gunzipSync(jsonGzBuf).toString('utf8')) as { records: unknown[] };
    assert.ok(Array.isArray(parsedJsonGz.records) && parsedJsonGz.records.length >= 10);

    // 3. Valid CSV backup
    const csvDecoy = catalog.decoys.find((d) => d.category === 'backup_dump' && d.path.endsWith('.csv'));
    if (csvDecoy) {
      const csvRes = await engine.handle(new Request(`https://example.test${csvDecoy.path}`));
      assert.ok(csvRes.response!.headers.get('content-type')?.includes('text/csv'));
      const lines = (await csvRes.response!.text()).trim().split('\n');
      assert.equal(lines[0], 'id,email,role,password_hash,api_key_prefix,updated_at');
      assert.ok(lines.length >= 11);
    }

    // 4. Valid TOML & JSON env configs
    const tomlDecoy = catalog.decoys.find((d) => d.category === 'env_config' && d.path.endsWith('.toml'));
    if (tomlDecoy) {
      const tomlRes = await engine.handle(new Request(`https://example.test${tomlDecoy.path}`));
      const tomlText = await tomlRes.response!.text();
      assert.ok(tomlText.includes('[database]') && tomlText.includes('[aws]'));
    }

    // 5. GraphQL POST with valid JSON query -> 200 + schema; malformed POST -> 400
    const gqlDecoy = catalog.decoys.find((d) => d.category === 'graphql_internal')!;
    const badGql = await engine.handle(
      new Request(`https://example.test${gqlDecoy.path}`, { method: 'POST', body: 'not-json' }),
    );
    assert.equal(badGql.response!.status, 400);

    const goodGql = await engine.handle(
      new Request(`https://example.test${gqlDecoy.path}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ query: '{ __schema { types { name } } }' }),
      }),
    );
    assert.equal(goodGql.response!.status, 200);
    const gqlJson = (await goodGql.response!.json()) as { data: { __schema: { types: unknown[] } } };
    assert.ok(gqlJson.data.__schema.types.length >= 2);

    // 6. HEAD request + trailing slash + uppercase normalization
    const apiDecoy = catalog.decoys.find((d) => d.category === 'api_schema')!;
    const headRes = await engine.handle(
      new Request(`https://example.test${apiDecoy.path.toUpperCase()}/`, { method: 'HEAD' }),
    );
    assert.equal(headRes.matched, true);
    assert.equal(headRes.response!.status, 200);
    assert.ok(Number(headRes.response!.headers.get('content-length')) > 50);
    assert.equal(await headRes.response!.text(), '');
  });
});

describe('Security, DoS Hardening & Resource Bounds', () => {
  it('ignores spoofed proxy headers when trustedProxy=none and caps oversized POST bodies to 4KB', async () => {
    const cfg = makeConfig({ seed: 'spoof-and-dos-seed', trustedProxy: 'none' });
    const engine = new TarpitEngine(cfg);
    const adminDecoy = engine.getCatalog().decoys.find((d) => d.category === 'admin_portal')!;

    const giantBody = 'A'.repeat(100_000);
    const res = await engine.handle(
      new Request(`https://example.test${adminDecoy.path}`, {
        method: 'POST',
        headers: {
          'cf-connecting-ip': '1.2.3.4',
          'x-forwarded-for': '5.6.7.8',
        },
        body: giantBody,
      }),
      { remoteAddress: '10.0.0.55' },
    );

    assert.equal(res.event?.ip, '10.0.0.55', 'Must ignore forged CF/XFF headers when trustedProxy=none');
    assert.equal(res.event?.capturedSnippet?.length, 256, 'Captured snippet must be safely bounded');
  });

  it('enforces per-IP concurrency cap and cleanly releases slots when client aborts/cancels stream', async () => {
    const cfg = makeConfig({
      seed: 'concurrency-cap-seed',
      baseTtfbMs: 0,
      dripDelayMs: 40,
      dripChunks: 4,
      maxConcurrentPerIp: 2,
    });
    const engine = new TarpitEngine(cfg);
    const envDecoy = engine.getCatalog().decoys.find((d) => d.category === 'env_config')!;

    // Open 2 slow streams (fills per-IP concurrency cap = 2)
    const r1 = await engine.handle(new Request(`https://example.test${envDecoy.path}`), { remoteAddress: '10.1.1.1' });
    const r2 = await engine.handle(new Request(`https://example.test${envDecoy.path}`), { remoteAddress: '10.1.1.1' });

    // 3rd simultaneous stream from same IP should NOT be throttled (fast completion, prevents socket DoS)
    const tStart = Date.now();
    const r3 = await engine.handle(new Request(`https://example.test${envDecoy.path}`), { remoteAddress: '10.1.1.1' });
    await r3.response!.text();
    const elapsed3 = Date.now() - tStart;
    assert.ok(elapsed3 < 40, `Excess concurrent stream should bypass drip throttling, took ${elapsed3}ms`);

    // Cancel r1 and r2 early to verify clean abort/slot release
    await r1.response!.body!.cancel();
    await r2.response!.body!.cancel();

    // After cancellation, slot is freed -> next request is throttled again
    const tAfter = Date.now();
    const r4 = await engine.handle(new Request(`https://example.test${envDecoy.path}`), { remoteAddress: '10.1.1.1' });
    await r4.response!.text();
    assert.ok(Date.now() - tAfter >= 30, 'Released concurrency slot should resume throttling');
  });

  it('enforces bounded LRU memory limits on SessionAndAlertManager and CanaryRegistry', () => {
    const mgr = new SessionAndAlertManager({ maxSessions: 50 });
    for (let i = 0; i < 120; i++) {
      mgr.recordHit({
        ip: `10.0.${Math.floor(i / 255)}.${i % 255}`,
        nowIso: new Date().toISOString(),
        category: 'env_config',
        artexIndicators: [],
        isCredentialAttempt: false,
        canaryReplayCount: 0,
        aiAgentScore: 15,
        burstCount2s: 1,
        bytesServed: 100,
        tokensBurned: 25,
        dripMs: 0,
      });
    }
    assert.equal(mgr.listSessions().length, 50, 'Sessions map must stay bounded at maxSessions');

    const reg = new CanaryRegistry(25);
    for (let i = 0; i < 60; i++) {
      reg.register({
        type: 'aws_access_key',
        value: `AKIA${String(i).padStart(16, 'A')}`,
        issuedToIp: '10.0.0.1',
        issuedPath: '/.env.prod',
        issuedAt: new Date().toISOString(),
      });
    }
    assert.equal(reg.list(100).length, 25, 'Canary registry must stay bounded at maxEntries');
  });

  it('AI synthesizer enforces hourly budget cap, strips markdown fences, and falls back gracefully on errors', async () => {
    let calls = 0;
    const mockFetch: typeof fetch = async (_u, init) => {
      calls++;
      if (calls === 1) {
        const parsed = JSON.parse(String(init?.body ?? '{}')) as { messages?: Array<{ content?: string }> };
        const sys = parsed.messages?.[0]?.content ?? '';
        const hopMatch = sys.match(/next-hop references: (\/[^,\s]+)/);
        const hop = hopMatch ? hopMatch[1]! : '/v1/sync';
        return new Response(
          JSON.stringify({
            choices: [{ message: { content: `\`\`\`env\nOPENAI_SYNTH=ok\nNEXT_HOP=${hop}\n\`\`\`` } }],
          }),
          { status: 200 },
        );
      }
      return new Response('upstream error', { status: 500 });
    };

    const cfg = makeConfig({
      seed: 'ai-budget-seed',
      aiProvider: 'openai',
      aiApiKey: 'sk-test',
      aiMaxCallsPerHour: 1,
    });
    const engine = new TarpitEngine(cfg, { fetchFn: mockFetch });
    const decoys = engine.getCatalog().decoys.filter((d) => d.category === 'env_config' && !d.path.endsWith('.json'));

    // Call 1: succeeds and strips markdown fences
    const r1 = await engine.handle(new Request(`https://example.test${decoys[0]!.path}`));
    const b1 = await r1.response!.text();
    assert.ok(b1.startsWith('OPENAI_SYNTH=ok\nNEXT_HOP=/'));
    assert.equal(calls, 1);

    // Call 2 (different path): exceeds aiMaxCallsPerHour=1 -> must NOT call API, seamlessly falls back locally!
    const r2 = await engine.handle(new Request(`https://example.test${decoys[1]!.path}`));
    const b2 = await r2.response!.text();
    assert.equal(calls, 1, 'Budget cap must block extra outbound AI calls');
    assert.ok(b2.length > 50, 'Fallback deterministic payload must still be served');
  });

  it('auto-generates ephemeral cryptographic seed when TARPIT_SEED is unset or insecure default', () => {
    const c1 = configFromEnv({});
    const c2 = configFromEnv({ TARPIT_SEED: INSECURE_DEFAULT_SEED });
    assert.notEqual(c1.seed, INSECURE_DEFAULT_SEED);
    assert.notEqual(c2.seed, INSECURE_DEFAULT_SEED);
    assert.notEqual(c1.seed, c2.seed);
    assert.equal(c1.seed.length, 32);
  });
});

describe('Cloudflare Worker Adapter', () => {
  it('handles decoy hits with ctx.waitUntil, persists state across warm invocations, and returns 404 on normal routes', async () => {
    const waited: Promise<unknown>[] = [];
    const ctx = { waitUntil: (p: Promise<unknown>) => waited.push(p) };
    const env = {
      TARPIT_SEED: 'cf-worker-adapter-seed',
      BASE_TTFB_MS: '0',
      DRIP_DELAY_MS: '0',
      DASHBOARD_TOKEN: 'cf-soc-tok',
    };

    const catalog = buildDecoyCatalog(makeConfig({ seed: 'cf-worker-adapter-seed' }));
    const decoyPath = catalog.decoys[0]!.path;

    // 1. Hit decoy via Worker fetch()
    const res1 = await cloudflareWorker.fetch(
      new Request(`https://edge.example.test${decoyPath}`, { headers: { 'cf-connecting-ip': '198.51.100.88' } }),
      env,
      ctx,
    );
    assert.equal(res1.status, 200);
    assert.equal(waited.length, 1);
    await Promise.all(waited);

    // 2. Verify warm isolate persisted the session in /api/stats
    const statsRes = await cloudflareWorker.fetch(
      new Request('https://edge.example.test/_tarpit/api/stats', {
        headers: { Authorization: 'Bearer cf-soc-tok' },
      }),
      env,
      ctx,
    );
    const stats = (await statsRes.json()) as { totals: { totalHits: number }; sessions: Array<{ ip: string }> };
    assert.equal(stats.totals.totalHits, 1);
    assert.equal(stats.sessions[0]!.ip, '198.51.100.88');

    // 3. Unmatched normal route returns 404 when UPSTREAM_ORIGIN is unset
    const normalRes = await cloudflareWorker.fetch(new Request('https://edge.example.test/about-us'), env, ctx);
    assert.equal(normalRes.status, 404);
  });
});

describe('Config Doctor & .env Parser', () => {
  it('catches misconfigurations (default seed, missing AI key, bad JSON) and passes valid configs', () => {
    const parsed = parseEnvFile(`
      # comment
      TARPIT_SEED="my-super-secure-random-seed-123456"
      DASHBOARD_TOKEN=my-super-secure-dashboard-token-99
      TRUSTED_PROXY=cloudflare
      ALERT_WEBHOOK_URL=https://hooks.slack.com/services/T1/B1/S1
      AI_PROVIDER=none
      MIRROR_HEADERS_JSON='{"Server":"nginx"}'
    `);
    const good = runConfigDoctor(parsed);
    assert.equal(good.ok, true);
    assert.equal(good.failCount, 0);

    const bad = runConfigDoctor({
      TARPIT_SEED: INSECURE_DEFAULT_SEED,
      TRUSTED_PROXY: 'bogus',
      AI_PROVIDER: 'gemini',
      MIRROR_HEADERS_JSON: 'not-json',
    });
    assert.equal(bad.ok, false);
    assert.ok(bad.failCount >= 4, `Expected >=4 failures, got ${bad.failCount}`);
  });
});
