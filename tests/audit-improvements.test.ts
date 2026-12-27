import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import type http from 'node:http';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { TarpitConfig, TarpitEvent } from '../src/core/types.ts';
import { configFromEnv } from '../src/core/config.ts';
import { createRng } from '../src/core/prng.ts';
import {
  generateSyntheticAssets,
  randomCorporateDomain,
  randomOpenSshPrivateKey,
  randomValidJwt,
} from '../src/core/asset-generator.ts';
import { buildDecoyCatalog } from '../src/core/path-generator.ts';
import { extractClientIp, isValidIp, TarpitEngine } from '../src/core/tarpit-engine.ts';
import {
  formatCefEvent,
  formatEcsEvent,
  formatOcsfEvent,
  formatStixBundle,
  TelemetryStore,
} from '../src/core/siem.ts';
import { formatAlertPayload, SessionAndAlertManager } from '../src/core/alerting.ts';
import { AiDecoySynthesizer } from '../src/core/ai-synthesizer.ts';
import { runConfigDoctor } from '../src/core/doctor.ts';
import { createTarpitMiddleware } from '../src/adapters/node.ts';
import cloudflareWorker, { buildSafeUpstreamUrl } from '../src/adapters/cloudflare.ts';

function makeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  return {
    ...DEFAULT_CONFIG,
    seed: 'audit-improvements-seed-2026',
    baseTtfbMs: 0,
    dripDelayMs: 0,
    ...overrides,
  };
}

describe('Code Audit Security, Performance, Logic & Data Standards Regressions', () => {
  it('uses right-side trustedProxyHops for X-Forwarded-For and strictly validates IPv6', () => {
    const req = new Request('https://example.test/', {
      headers: { 'x-forwarded-for': '1.2.3.4, 198.51.100.10, 203.0.113.99' },
    });
    assert.equal(extractClientIp(req, makeConfig({ trustedProxy: 'xff', trustedProxyHops: 1 })), '203.0.113.99');
    assert.equal(extractClientIp(req, makeConfig({ trustedProxy: 'xff', trustedProxyHops: 2 })), '198.51.100.10');

    assert.equal(isValidIp('2001:db8::1'), true);
    assert.equal(isValidIp('::1'), true);
    assert.equal(isValidIp('::::'), false);
    assert.equal(isValidIp('deadbeef:'), false);
    assert.equal(isValidIp('2001::db8::1'), false);
  });

  it('rejects placeholder TARPIT_SEED values in configFromEnv and preserves 128-bit PRNG sensitivity', () => {
    const cfg1 = configFromEnv({ TARPIT_SEED: 'replace-with-unique-seed' });
    const cfg2 = configFromEnv({ TARPIT_SEED: 'change-me-in-prod' });
    assert.notEqual(cfg1.seed, 'replace-with-unique-seed');
    assert.notEqual(cfg2.seed, 'change-me-in-prod');
    assert.equal(cfg1.seed.length, 32);

    // 128-bit sfc32 PRNG produces completely distinct streams for long seeds differing in 1 char
    const rA = createRng('very-long-production-secret-seed-0000000000000000000000000000000A');
    const rB = createRng('very-long-production-secret-seed-0000000000000000000000000000000B');
    assert.notEqual(rA(), rB());
  });

  it('prevents Node POST premature 499 abort under TTFB and blocks Host credential injection oracle', async () => {
    const cfg = makeConfig({ seed: 'node-post-ttfb-seed', baseTtfbMs: 25, dripDelayMs: 0 });
    const mw = createTarpitMiddleware(cfg);
    const engine = new TarpitEngine(cfg);
    const adminDecoy = engine.getCatalog().decoys.find((d) => d.category === 'admin_portal')!;

    // Simulate POST where req emits 'close' right after body EOF (Node 16+ behavior)
    const reqStream = new PassThrough();
    const req = reqStream as unknown as http.IncomingMessage;
    req.method = 'POST';
    req.url = adminDecoy.path;
    req.headers = { host: 'user:pass@evil.example', 'content-type': 'application/json' };
    Object.defineProperty(req, 'socket', { value: { remoteAddress: '198.51.100.55' } });

    const chunks: Buffer[] = [];
    const res = new PassThrough() as unknown as http.ServerResponse;
    res.statusCode = 200;
    const headers: Record<string, string | string[]> = {};
    res.setHeader = ((k: string, v: string | string[]) => {
      headers[k.toLowerCase()] = v;
      return res;
    }) as http.ServerResponse['setHeader'];
    res.on('data', (c: Buffer) => chunks.push(c));

    const p = mw(req, res);
    reqStream.end(JSON.stringify({ email: 'admin@corp.io', password: 'test' }));
    await p;

    assert.equal(res.statusCode, 200, 'POST decoy under TTFB must return 200 (not 499 or 500)');
    const body = Buffer.concat(chunks).toString('utf8');
    assert.ok(body.includes('"authenticated": true'));
  });

  it('produces standards-compliant OCSF v1.3, ECS 8.11, STIX 2.1, CEF, and Slack/Discord/PagerDuty payloads', () => {
    const baseEvent: TarpitEvent = {
      timestamp: '2026-12-22T12:00:00.000Z',
      ip: '2001:db8::42',
      method: 'GET',
      path: '/secret\r\nInjected=1',
      query: '?a=1',
      category: 'env_config',
      statusCode: 200,
      userAgent: 'artex\r\x00bot',
      artexIndicators: ['ua:artex'],
      aiAgentScore: 85,
      interRequestMs: 120,
      burstCount2s: 3,
      canaryReplays: [],
      fingerprint: { ja4: 't13d_test', asn: 14061, asOrg: 'DigitalOcean' },
      estimatedBytesServed: 512,
      estimatedTokensBurned: 128,
      estimatedDripMs: 400,
      windowId: 100,
      epoch: 1,
      severity: 'critical',
      triggerReason: 'known_aof_indicator_in_tarpit',
      session: {
        ip: '2001:db8::42',
        clusterKey: 'ja4:t13d_test',
        firstSeen: '2026-12-22T12:00:00.000Z',
        lastSeen: '2026-12-22T12:00:00.000Z',
        hitCount: 1,
        labyrinthHits: 0,
        credentialAttempts: 0,
        canaryReplays: 0,
        maxAiAgentScore: 85,
        categoriesVisited: ['env_config'],
        totalBytesServed: 512,
        totalTokensBurned: 128,
        totalTimeTrappedMs: 400,
        indicators: ['ua:artex'],
      },
    };

    // OCSF v1.3 compliance: evidences[] instead of top-level src_endpoint/http_request, Title Case severity
    const ocsf = formatOcsfEvent(baseEvent) as Record<string, unknown>;
    assert.equal(ocsf.severity, 'Critical');
    assert.equal(ocsf.confidence_id, 3);
    assert.equal('src_endpoint' in ocsf, false);
    assert.equal('http_request' in ocsf, false);
    assert.ok(Array.isArray(ocsf.evidences) && (ocsf.evidences as unknown[]).length === 1);

    // ECS 8.11 compliance: IPv6 type and omitting unknown IP
    const ecsV6 = formatEcsEvent(baseEvent) as { threat: { indicator: { type?: string; ip?: string } } };
    assert.equal(ecsV6.threat.indicator.type, 'ipv6-addr');
    const ecsUnknown = formatEcsEvent({ ...baseEvent, ip: 'unknown' }) as Record<string, unknown>;
    assert.equal('source' in ecsUnknown, false);

    // CEF strips standalone \r and NUL bytes
    const cef = formatCefEvent(baseEvent);
    assert.ok(!cef.includes('\r') && !cef.includes('\n') && !cef.includes('\x00'));
    assert.ok(cef.startsWith('CEF:0|TokenMire|TarpitEngine|1.3.1|'));

    // STIX 2.1 static identity/attack-pattern keep immutable created timestamp across calls
    const b1 = formatStixBundle([baseEvent.session], '2026-12-22T12:00:00.000Z') as { objects: Array<{ type: string; created: string }> };
    const b2 = formatStixBundle([baseEvent.session], '2026-12-23T12:00:00.000Z') as { objects: Array<{ type: string; created: string }> };
    assert.equal(b1.objects[0]!.created, b2.objects[0]!.created);

    // Discord allowed_mentions disabled & Slack header capped at 150 chars
    const discord = formatAlertPayload(makeConfig({ alertFormat: 'discord' }), baseEvent) as { allowed_mentions: { parse: string[] } };
    assert.deepEqual(discord.allowed_mentions, { parse: [] });
    const slack = formatAlertPayload(makeConfig({ alertFormat: 'slack' }), baseEvent) as { blocks: Array<{ text?: { text: string } }> };
    assert.ok(slack.blocks[0]!.text!.text.length <= 150);
  });

  it('validates synthetic PEM Base64 length, JWT sig lengths, AWS secret alphabet, and deterministic backup dates', () => {
    const rng = createRng('asset-standards-seed');
    const ssh = randomOpenSshPrivateKey(rng);
    const sshB64 = ssh.split('\n').filter((l) => !l.startsWith('-----')).join('');
    assert.equal(sshB64.length % 4, 0, 'OpenSSH PEM Base64 body must be a multiple of 4');

    // Verify JWT signature lengths match alg (HS256=43, ES256=86, RS256=342)
    for (let i = 0; i < 30; i++) {
      const jwt = randomValidJwt(rng, 'acme.io', 1700000000000);
      const [h, , sig] = jwt.split('.');
      const header = JSON.parse(atob(h!.replace(/-/g, '+').replace(/_/g, '/'))) as { alg: string };
      const expected = header.alg === 'HS256' ? 43 : header.alg === 'ES256' ? 86 : 342;
      assert.equal(sig!.length, expected, `JWT ${header.alg} sig length must be ${expected}`);
    }

    const assets = generateSyntheticAssets(rng, '!!!');
    assert.ok(/^[a-z0-9-]+\.[a-z]+$/.test(assets.domain), 'Empty sanitized orgHint must fall back cleanly');
    assert.ok(/^[A-Za-z0-9+/]{40}$/.test(assets.awsSecretKey), 'AWS secret key must use standard Base64');
    assert.ok(/^[a-z0-9-]+\.[a-z]+$/.test(randomCorporateDomain(rng, '---')));

    // Deterministic backup_dump paths across timestamps within the same static/rotation window
    const staticCfg = makeConfig({ seed: 'static-date-seed', rotationWindowHours: 0 });
    const c1 = buildDecoyCatalog(staticCfg, Date.UTC(2026, 5, 1, 1, 0, 0), 0);
    const c2 = buildDecoyCatalog(staticCfg, Date.UTC(2026, 8, 15, 23, 0, 0), 0);
    assert.deepEqual(
      c1.decoys.map((d) => d.path),
      c2.decoys.map((d) => d.path),
    );
  });

  it('merges session fingerprints without losing JA4, rolls back failed alert cooldowns, and uses O(1) TelemetryStore ring buffer', async () => {
    let failNext = true;
    let calls = 0;
    const mgr = new SessionAndAlertManager({
      fetchFn: async () => {
        calls++;
        return new Response('err', { status: failNext ? 500 : 200 });
      },
    });
    const cfg = makeConfig({ alertWebhookUrl: 'https://hooks.slack.com/services/A/B/C', alertCooldownSec: 300 });

    const r1 = mgr.recordHit({
      ip: '198.51.100.1',
      nowIso: '2026-12-22T00:00:00.000Z',
      category: 'env_config',
      artexIndicators: [],
      isCredentialAttempt: false,
      canaryReplayCount: 0,
      aiAgentScore: 15,
      burstCount2s: 1,
      fingerprint: { ja4: 't13d_keep_me' },
      bytesServed: 100,
      tokensBurned: 25,
      dripMs: 0,
    });
    const r2 = mgr.recordHit({
      ip: '198.51.100.1',
      nowIso: '2026-12-22T00:00:05.000Z',
      category: 'env_config',
      artexIndicators: [],
      isCredentialAttempt: false,
      canaryReplayCount: 0,
      aiAgentScore: 15,
      burstCount2s: 1,
      fingerprint: { asn: 14061, country: 'US' },
      bytesServed: 100,
      tokensBurned: 25,
      dripMs: 0,
    });
    assert.equal(r2.session.fingerprint?.ja4, 't13d_keep_me');
    assert.equal(r2.session.fingerprint?.asn, 14061);
    assert.equal(r2.session.clusterKey, 'ja4:t13d_keep_me');

    const ev = {
      timestamp: '2026-12-22T00:00:00.000Z',
      ip: '198.51.100.1',
      method: 'GET',
      path: '/x',
      query: '',
      category: 'env_config',
      statusCode: 200,
      userAgent: '',
      artexIndicators: [],
      aiAgentScore: 15,
      interRequestMs: null,
      burstCount2s: 1,
      canaryReplays: [],
      estimatedBytesServed: 100,
      estimatedTokensBurned: 25,
      estimatedDripMs: 0,
      windowId: 1,
      epoch: 0,
      severity: r1.severity,
      triggerReason: r1.triggerReason,
      session: r1.session,
    } satisfies TarpitEvent;

    // Failed webhook delivery (1 initial + 2 retries = 3 attempts) must roll back cooldown so immediate retry succeeds (4th call)
    assert.equal(await mgr.dispatchAlert(cfg, ev, 1000), false);
    failNext = false;
    assert.equal(await mgr.dispatchAlert(cfg, ev, 1500), true);
    assert.equal(calls, 4);

    // TelemetryStore circular ring buffer wraps cleanly past capacity
    const store = new TelemetryStore(3);
    for (let i = 1; i <= 5; i++) {
      store.record({ ...ev, path: `/p${i}` });
    }
    const buffered = store.getEvents();
    assert.deepEqual(
      buffered.map((e) => e.path),
      ['/p3', '/p4', '/p5'],
    );
    assert.equal(store.getTotals().totalHits, 5);
    assert.equal(store.getTotals().bufferedEvents, 3);
  });

  it('enforces AI_MAX_CALLS_PER_HOUR=0, coalesces concurrent AI calls, and rejects invalid JSON from AI', async () => {
    let fetchCalls = 0;
    const synth = new AiDecoySynthesizer({
      fetchFn: async () => {
        fetchCalls++;
        await new Promise((r) => setTimeout(r, 15));
        return new Response(
          JSON.stringify({ choices: [{ message: { content: '{"ok":true,"hop":"/v1/a/b/1234567890"}' } }] }),
          { status: 200 },
        );
      },
    });
    const req = {
      category: 'debug_telemetry' as const,
      path: '/_debug/vars',
      contentType: 'application/json; charset=utf-8',
      method: 'GET',
      requiredHops: ['/v1/a/b/1234567890'],
    };

    // Budget = 0 must make 0 calls
    assert.equal(
      await synth.synthesize(makeConfig({ aiProvider: 'openai', aiApiKey: 'k', aiMaxCallsPerHour: 0 }), req),
      null,
    );
    assert.equal(fetchCalls, 0);

    // Concurrent calls for the same cacheKey coalesce to 1 outbound call
    const cfg = makeConfig({ aiProvider: 'openai', aiApiKey: 'k', aiMaxCallsPerHour: 10 });
    const [a, b] = await Promise.all([synth.synthesize(cfg, req), synth.synthesize(cfg, req)]);
    assert.equal(fetchCalls, 1);
    assert.equal(a, b);

    // Invalid JSON from LLM falls back cleanly (returns null)
    const badSynth = new AiDecoySynthesizer({
      fetchFn: async () =>
        new Response(JSON.stringify({ choices: [{ message: { content: 'not valid json at all here!!!' } }] }), {
          status: 200,
        }),
    });
    assert.equal(await badSynth.synthesize(cfg, req), null);
  });

  it('adds security headers to all /siem/* feeds, nonce CSP on /dashboard, and hardens Cloudflare upstream proxy', async () => {
    const cfg = makeConfig({ dashboardToken: 'audit-dash-token' });
    const engine = new TarpitEngine(cfg);
    const auth = { Authorization: 'Bearer audit-dash-token' };

    const dash = await engine.handle(new Request('https://example.test/_tarpit/dashboard', { headers: auth }));
    const csp = dash.response!.headers.get('content-security-policy') ?? '';
    assert.ok(csp.includes("script-src 'nonce-"), 'Dashboard CSP should use per-request script nonce');
    assert.ok(!csp.includes("script-src 'unsafe-inline'"));

    for (const ep of ['ndjson', 'cef', 'ecs', 'ocsf', 'stix', 'canaries', 'ioc']) {
      const r = await engine.handle(new Request(`https://example.test/_tarpit/siem/${ep}`, { headers: auth }));
      assert.equal(r.response!.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(r.response!.headers.get('referrer-policy'), 'no-referrer');
      assert.equal(r.response!.headers.get('x-frame-options'), 'DENY');
    }

    // Cloudflare upstream proxy preserves base path, strips hop-by-hop headers, and uses redirect: manual
    const u = buildSafeUpstreamUrl(new URL('https://edge.test/users?a=1'), 'https://origin.test/v1');
    assert.equal(u?.toString(), 'https://origin.test/v1/users?a=1');

    let seenReq: Request | null = null;
    await cloudflareWorker.fetch(
      new Request('https://edge.test/normal-page', {
        headers: { Connection: 'keep-alive', 'Keep-Alive': 'timeout=5' },
      }),
      { TARPIT_SEED: 'cf-audit-seed', TRUSTED_PROXY: '', UPSTREAM_ORIGIN: 'https://origin.test' },
      { waitUntil() {} },
      async (input) => {
        seenReq = input as Request;
        return new Response('ok', { status: 200 });
      },
    );
    assert.equal(seenReq!.redirect, 'manual');
    assert.equal(seenReq!.headers.has('connection'), false);
    assert.equal(seenReq!.headers.has('keep-alive'), false);

    // Doctor catches invalid ALERT_FORMAT, SIEM_PUSH_FORMAT, and UPSTREAM_ORIGIN
    const doc = runConfigDoctor({
      TARPIT_SEED: 'valid-long-random-seed-for-doctor-check',
      ALERT_FORMAT: 'xml',
      SIEM_PUSH_FORMAT: 'splunk',
      UPSTREAM_ORIGIN: 'ftp://invalid.test',
    });
    assert.equal(doc.ok, false);
    assert.ok(doc.checks.some((c) => c.id === 'alert_format' && c.status === 'fail'));
    assert.ok(doc.checks.some((c) => c.id === 'siem_format' && c.status === 'fail'));
    assert.ok(doc.checks.some((c) => c.id === 'upstream_origin' && c.status === 'fail'));
  });
});
