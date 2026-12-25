import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import type http from 'node:http';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { TarpitConfig } from '../src/core/types.ts';
import { TarpitEngine, isValidIp } from '../src/core/tarpit-engine.ts';
import { runConfigDoctor } from '../src/core/doctor.ts';
import { normalizeAdminPrefix } from '../src/core/dashboard.ts';
import { createTarpitMiddleware } from '../src/adapters/node.ts';
import cloudflareWorker, { buildSafeUpstreamUrl } from '../src/adapters/cloudflare.ts';

function makeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  return {
    ...DEFAULT_CONFIG,
    seed: 'hardening-suite-seed-2026',
    baseTtfbMs: 0,
    dripDelayMs: 0,
    ...overrides,
  };
}

describe('Post-Attack Epoch Refresh & Named Content Rotation', () => {
  it('bumps epoch after CRITICAL hit with cooldown, mutates catalog/assets, and keeps previous epoch alive in overlap', async () => {
    const cfg = makeConfig({
      seed: 'epoch-refresh-seed-42',
      trustedProxy: 'cloudflare',
      epochRefreshCooldownMin: 60,
    });
    const engine = new TarpitEngine(cfg);
    const t0 = Date.UTC(2026, 11, 21, 12, 0, 0);

    assert.equal(engine.getEpoch(), 0);
    const cat0 = engine.getCatalog(t0);
    const admin0 = cat0.decoys.find((d) => d.category === 'admin_portal')!;

    // Trigger CRITICAL via credential POST -> should bump epoch 0 -> 1
    const rCrit = await engine.handle(
      new Request(`https://example.test${admin0.path}`, {
        method: 'POST',
        headers: { 'cf-connecting-ip': '203.0.113.10' },
        body: 'email=ops@acme.io&password=Secret123!',
      }),
      { nowMs: t0 },
    );
    assert.equal(rCrit.event?.severity, 'critical');
    assert.equal(rCrit.event?.epoch, 0);
    assert.equal(engine.getEpoch(), 1);

    // New catalog at epoch 1 should have fresh paths
    const cat1 = engine.getCatalog(t0 + 1000);
    const set0 = new Set(cat0.decoys.map((d) => d.path));
    const overlap = cat1.decoys.filter((d) => set0.has(d.path));
    assert.ok(overlap.length <= 2, `Expected refreshed catalog at epoch 1, got ${overlap.length} overlap`);

    // Previous-epoch path MUST still match (graceful overlap for active trapped agent)
    const stillValid = await engine.handle(
      new Request(`https://example.test${admin0.path}`, { headers: { 'cf-connecting-ip': '203.0.113.10' } }),
      { nowMs: t0 + 2000 },
    );
    assert.equal(stillValid.matched, true);

    // Second CRITICAL within 60-min cooldown must NOT bump epoch again
    await engine.handle(
      new Request(`https://example.test${admin0.path}`, {
        method: 'POST',
        headers: { 'cf-connecting-ip': '203.0.113.10' },
        body: 'email=ops@acme.io&password=Secret456!',
      }),
      { nowMs: t0 + 10 * 60_000 },
    );
    assert.equal(engine.getEpoch(), 1, 'Cooldown must prevent rapid epoch churn');

    // CRITICAL after 60-min cooldown expires bumps epoch 1 -> 2
    const admin1 = cat1.decoys.find((d) => d.category === 'admin_portal')!;
    await engine.handle(
      new Request(`https://example.test${admin1.path}`, {
        method: 'POST',
        headers: { 'cf-connecting-ip': '203.0.113.99' },
        body: 'email=root@acme.io&password=Secret789!',
      }),
      { nowMs: t0 + 61 * 60_000 },
    );
    assert.equal(engine.getEpoch(), 2);
  });
});

describe('Security Regression Tests (SSRF, IP/JA4 Injection, Concurrency Race, OpenAPI, AI Headers)', () => {
  it('blocks protocol-relative SSRF in Cloudflare UPSTREAM_ORIGIN and rewrites Host header', async () => {
    const safe = buildSafeUpstreamUrl(new URL('https://edge.test//evil.com/steal?a=1'), 'https://origin.internal:8443');
    assert.ok(safe);
    assert.equal(safe!.origin, 'https://origin.internal:8443');
    assert.equal(safe!.pathname, '/evil.com/steal');
    assert.equal(buildSafeUpstreamUrl(new URL('https://edge.test/x'), 'javascript:alert(1)'), null);

    let forwardedUrl = '';
    let forwardedHost = '';
    const mockFetch: typeof fetch = async (input) => {
      const req = input as Request;
      forwardedUrl = req.url;
      forwardedHost = req.headers.get('host') ?? '';
      return new Response('origin-ok', { status: 200 });
    };

    const res = await cloudflareWorker.fetch(
      new Request('https://edge.test/pricing?plan=pro', { headers: { host: 'edge.test' } }),
      { TARPIT_SEED: 'cf-proxy-test-seed', UPSTREAM_ORIGIN: 'https://real-app.example.com', BASE_TTFB_MS: '0', DRIP_DELAY_MS: '0' },
      { waitUntil() {} },
      mockFetch,
    );
    assert.equal(res.status, 200);
    assert.equal(await res.text(), 'origin-ok');
    assert.equal(forwardedUrl, 'https://real-app.example.com/pricing?plan=pro');
    assert.equal(forwardedHost, 'real-app.example.com');
  });

  it('rejects malformed/injected IPs and ignores forged x-ja4 when trustedProxy=none', async () => {
    assert.equal(isValidIp('203.0.113.5'), true);
    assert.equal(isValidIp('2001:db8::1'), true);
    assert.equal(isValidIp("1.2.3.4' OR 1=1"), false);
    assert.equal(isValidIp('999.999.999.999'), false);

    const cfg = makeConfig({ seed: 'ip-injection-seed', trustedProxy: 'xff', dashboardToken: 'tok-1234567890123456' });
    const engine = new TarpitEngine(cfg);
    const envDecoy = engine.getCatalog().decoys.find((d) => d.category === 'env_config')!;

    const res = await engine.handle(
      new Request(`https://example.test${envDecoy.path}`, {
        headers: { 'x-forwarded-for': "1.2.3.4' OR [ipv4-addr:value = '0.0.0.0']" },
      }),
    );
    assert.equal(res.event?.ip, 'unknown', 'Malformed XFF injection must be rejected to unknown');

    // Under trustedProxy=none, forged x-ja4/asn must be ignored
    const noneEngine = new TarpitEngine(makeConfig({ seed: 'no-fp-spoof', trustedProxy: 'none' }));
    const d2 = noneEngine.getCatalog().decoys[0]!;
    const r2 = await noneEngine.handle(
      new Request(`https://example.test${d2.path}`, {
        headers: { 'x-ja4': 'forged_ja4', 'x-client-asn': '64512' },
      }),
      { remoteAddress: '10.0.0.2' },
    );
    assert.equal(r2.event?.fingerprint, undefined);
    assert.equal(r2.event?.session.clusterKey, 'ip:10.0.0.2');
  });

  it('prevents TTFB concurrency race, applies +15 aiAgentScore on hit 3, and keeps 100% of OpenAPI hops live', async () => {
    // 1. Concurrency race under non-zero TTFB
    const raceEngine = new TarpitEngine(
      makeConfig({ seed: 'ttfb-race-seed', baseTtfbMs: 90, dripDelayMs: 0, maxConcurrentPerIp: 1 }),
    );
    const d0 = raceEngine.getCatalog().decoys[0]!;
    const pSlow = raceEngine.handle(new Request(`https://example.test${d0.path}`), { remoteAddress: '10.9.9.1' });
    const rFast = await raceEngine.handle(new Request(`https://example.test${d0.path}`), { remoteAddress: '10.9.9.1' });
    const rSlow = await pSlow;
    await rSlow.response!.text();
    await rFast.response!.text();
    assert.ok(rSlow.event!.estimatedDripMs > 0, 'First request must reserve slot and apply TTFB throttle');
    assert.equal(rFast.event!.estimatedDripMs, 0, 'Second concurrent request during TTFB must bypass throttle');

    // 2. aiAgentScore +15 on 3rd non-burst hit
    const scoreEngine = new TarpitEngine(makeConfig({ seed: 'score-progression-seed', epochRefreshCooldownMin: 0 }));
    const t0 = Date.UTC(2026, 11, 21, 14, 0, 0);
    const envDecoy = scoreEngine.getCatalog(t0).decoys.find((d) => d.category === 'env_config')!;
    const h1 = await scoreEngine.handle(new Request(`https://example.test${envDecoy.path}`), { remoteAddress: '10.2.2.2', nowMs: t0 });
    const h2 = await scoreEngine.handle(new Request(`https://example.test${envDecoy.path}`), { remoteAddress: '10.2.2.2', nowMs: t0 + 10_000 });
    const h3 = await scoreEngine.handle(new Request(`https://example.test${envDecoy.path}`), { remoteAddress: '10.2.2.2', nowMs: t0 + 20_000 });
    assert.equal(h1.event!.aiAgentScore, 15);
    assert.equal(h2.event!.aiAgentScore, 15);
    assert.equal(h3.event!.aiAgentScore, 30, '3rd session hit must add +15 to aiAgentScore');

    // 3. Every OpenAPI decoy path (both .json and .yaml) must resolve to a live 200 OK labyrinth hop (zero 404s)
    const apiDecoys = scoreEngine.getCatalog(t0).decoys.filter((d) => d.category === 'api_schema');
    for (const apiDecoy of apiDecoys) {
      const specRes = await scoreEngine.handle(new Request(`https://example.test${apiDecoy.path}`), { nowMs: t0 });
      const specText = await specRes.response!.text();
      const hopPaths = apiDecoy.path.endsWith('.yaml')
        ? [...specText.matchAll(/^\s+"(\/[^"]+)":$/gm)].map((m) => m[1]!)
        : Object.keys((JSON.parse(specText) as { paths: Record<string, unknown> }).paths);
      assert.ok(hopPaths.length >= 3);
      for (const hopPath of hopPaths) {
        const hopRes = await scoreEngine.handle(new Request(`https://example.test${hopPath}`), { nowMs: t0 });
        assert.equal(hopRes.matched, true, `OpenAPI hop ${hopPath} must be live`);
        assert.equal(hopRes.response!.status, 200);
      }
    }
  });

  it('sends Gemini key via x-goog-api-key header (not URL) and falls back cleanly on HTTP 500', async () => {
    let seenUrl = '';
    let seenKeyHeader = '';
    const mockFetch: typeof fetch = async (input, init) => {
      seenUrl = String(input);
      seenKeyHeader = new Headers(init?.headers).get('x-goog-api-key') ?? '';
      return new Response('err', { status: 500 });
    };

    const engine = new TarpitEngine(
      makeConfig({ seed: 'gemini-hdr-seed', aiProvider: 'gemini', aiApiKey: 'secret-gem-key' }),
      { fetchFn: mockFetch },
    );
    const envDecoy = engine.getCatalog().decoys.find((d) => d.category === 'env_config')!;
    const res = await engine.handle(new Request(`https://example.test${envDecoy.path}`));
    assert.equal(res.response!.status, 200);
    assert.ok(!seenUrl.includes('secret-gem-key'), 'Gemini API key must NOT appear in URL query string');
    assert.equal(seenKeyHeader, 'secret-gem-key');
  });

  it('hardens dashboard security headers, prefix normalization, case-insensitive Bearer, and HEAD 0-byte telemetry', async () => {
    assert.equal(normalizeAdminPrefix('/'), '/_tarpit');
    assert.equal(normalizeAdminPrefix('_soc/'), '/_soc');

    const cfg = makeConfig({ seed: 'dash-hardening-seed', dashboardToken: 'my-token-1234567890', adminPathPrefix: '/' });
    const engine = new TarpitEngine(cfg);

    // Case-insensitive bearer + trailing slash on /dashboard/
    const dashRes = await engine.handle(
      new Request('https://example.test/_tarpit/dashboard/', { headers: { authorization: 'bearer my-token-1234567890' } }),
    );
    assert.equal(dashRes.matched, true);
    assert.equal(dashRes.response!.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(dashRes.response!.headers.get('x-frame-options'), 'DENY');
    assert.ok(dashRes.response!.headers.get('content-security-policy')?.includes("frame-ancestors 'none'"));

    // HEAD request records 0 transmitted bytes/tokens
    const envDecoy = engine.getCatalog().decoys.find((d) => d.category === 'env_config')!;
    const headRes = await engine.handle(new Request(`https://example.test${envDecoy.path}`, { method: 'HEAD' }));
    assert.equal(headRes.event?.estimatedBytesServed, 0);
    assert.equal(headRes.event?.estimatedTokensBurned, 0);
  });
});

describe('Node Middleware Full Coverage, Decoy Formats, Doctor Branches & CLI Subprocess', () => {
  it('handles decoy GET/POST, malformed Host headers, and 404 without next() in Node middleware', async () => {
    const cfg = makeConfig({ seed: 'node-full-cov-seed' });
    const middleware = createTarpitMiddleware(cfg);
    const engine = new TarpitEngine(cfg);
    const adminDecoy = engine.getCatalog().decoys.find((d) => d.category === 'admin_portal')!;

    const runMw = (url: string, method: string, body = '', host = 'app.test', withNext = false) =>
      new Promise<{ status: number; body: string; nextCalled: boolean }>((resolve, reject) => {
        const reqStream = new PassThrough();
        const req = Object.assign(reqStream, {
          url,
          method,
          headers: { host },
          socket: { remoteAddress: '127.0.0.1' },
        }) as unknown as http.IncomingMessage;
        reqStream.end(body);

        const chunks: Buffer[] = [];
        const resStream = new PassThrough();
        resStream.on('data', (c: Buffer) => chunks.push(c));
        const res = Object.assign(resStream, {
          statusCode: 200,
          setHeader() {},
        }) as unknown as http.ServerResponse;

        let nextCalled = false;
        resStream.on('finish', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8'), nextCalled }));

        middleware(req, res, withNext ? () => { nextCalled = true; resolve({ status: 0, body: '', nextCalled: true }); } : undefined).catch(reject);
      });

    // 1. GET admin_portal HTML page
    const getHtml = await runMw(adminDecoy.path, 'GET');
    assert.equal(getHtml.status, 200);
    assert.ok(getHtml.body.includes('<form method="POST"'));

    // 2. POST admin_portal with credentials
    const postCreds = await runMw(adminDecoy.path, 'POST', 'email=admin@test.io&password=pw');
    assert.equal(postCreds.status, 200);
    assert.ok(postCreds.body.includes('access_token'));

    // 3. DELETE admin_portal -> 405
    const delRes = await runMw(adminDecoy.path, 'DELETE');
    assert.equal(delRes.status, 405);

    // 4. Malformed Host header does not crash and returns 404 when no next()
    const badHost = await runMw('/not-a-decoy', 'GET', '', 'bad host:999999');
    assert.equal(badHost.status, 404);
  });

  it('covers .jsonl backup format, doctor PagerDuty/SIEM/Node checks, and CLI init/doctor/paths subprocesses', async () => {
    const engine = new TarpitEngine(makeConfig({ seed: 'jsonl-cov-seed', decoysPerCategory: 40 }));
    const jsonl = engine.getCatalog().decoys.find((d) => d.category === 'backup_dump' && d.path.endsWith('.jsonl'));
    if (jsonl) {
      const res = await engine.handle(new Request(`https://example.test${jsonl.path}`));
      assert.ok(res.response!.headers.get('content-type')?.includes('application/x-ndjson'));
      const lines = (await res.response!.text()).trim().split('\n');
      assert.ok(lines.length >= 11);
      assert.doesNotThrow(() => JSON.parse(lines[0]!));
    }

    const doc = runConfigDoctor(
      {
        TARPIT_SEED: 'short',
        DASHBOARD_TOKEN: 'short',
        ALERT_WEBHOOK_URL: 'https://events.pagerduty.com/v2/enqueue',
        SIEM_PUSH_URL: 'not-a-url',
        AI_PROVIDER: 'invalid',
      },
      '18.0.0',
    );
    assert.equal(doc.ok, false);
    assert.ok(doc.checks.some((c) => c.id === 'node_version' && c.status === 'fail'));
    assert.ok(doc.checks.some((c) => c.id === 'pagerduty_key' && c.status === 'fail'));
    assert.ok(doc.checks.some((c) => c.id === 'siem_push' && c.status === 'fail'));

    // CLI subprocess test: init -> doctor -> cleanup
    const tmpEnv = '/tmp/tokenmire-cli-test.env';
    try {
      execFileSync('node', ['src/cli.ts', 'init', '--non-interactive', '--org', 'testco', '--out', tmpEnv], {
        cwd: process.cwd(),
      });
      const stat = fs.statSync(tmpEnv);
      assert.equal(stat.mode & 0o777, 0o600, '.env created by init must have 0600 permissions');
      const doctorOut = execFileSync('node', ['src/cli.ts', 'doctor', '--env', tmpEnv], {
        cwd: process.cwd(),
        encoding: 'utf8',
      });
      assert.ok(doctorOut.includes('[PASS] TARPIT_SEED is set'));
    } finally {
      if (fs.existsSync(tmpEnv)) fs.unlinkSync(tmpEnv);
    }
  });
});

describe('Crypto, Infrastructure & Admin Recovery Content Traps (crypto_infra)', () => {
  it('generates valid SSH/TLS PEM keys, kubeconfig, terraform.tfstate, .git/config, .npmrc, and triggers canary replay on seed admin password/MFA code', async () => {
    const cfg = makeConfig({
      seed: 'crypto-infra-deep-seed-77',
      organizationHint: 'acme',
      decoysPerCategory: 35,
      trustedProxy: 'cloudflare',
    });
    const engine = new TarpitEngine(cfg);
    const cryptoDecoys = engine.getCatalog().decoys.filter((d) => d.category === 'crypto_infra');

    const byTemplate = new Map<string, string>();
    for (const d of cryptoDecoys) {
      if (!byTemplate.has(d.template)) byTemplate.set(d.template, d.path);
    }

    // 1. OpenSSH private key PEM with real openssh-key-v1 base64 magic prefix
    const sshPath = byTemplate.get('ssh-private-key');
    assert.ok(sshPath, 'Expected ssh-private-key decoy');
    const sshText = await (await engine.handle(new Request(`https://example.test${sshPath!}`))).response!.text();
    assert.ok(sshText.includes('-----BEGIN OPENSSH PRIVATE KEY-----'));
    assert.ok(sshText.includes('b3BlbnNzaC1rZXktdjEAAAAA'));

    // 2. PKCS#8 TLS private key PEM
    const tlsPath = byTemplate.get('tls-private-key');
    assert.ok(tlsPath, 'Expected tls-private-key decoy');
    const tlsText = await (await engine.handle(new Request(`https://example.test${tlsPath!}`))).response!.text();
    assert.ok(tlsText.includes('-----BEGIN PRIVATE KEY-----'));

    // 3. Kubernetes kubeconfig YAML
    const kubePath = byTemplate.get('kubeconfig');
    assert.ok(kubePath, 'Expected kubeconfig decoy');
    const kubeText = await (await engine.handle(new Request(`https://example.test${kubePath!}`))).response!.text();
    assert.ok(kubeText.includes('apiVersion: v1') && kubeText.includes('kind: Config'));
    // v1.2 Phase 4: no unparseable random CA blob and no dead :6443 host; the server is the proxied K8s API lure
    assert.ok(!kubeText.includes('certificate-authority-data') && !kubeText.includes(':6443'));
    assert.match(kubeText, /^ {6}server: https:\/\/example\.test\/\S+$/m);

    // 4. Terraform v4 tfstate JSON
    const tfPath = byTemplate.get('terraform-state');
    assert.ok(tfPath, 'Expected terraform-state decoy');
    const tfJson = (await (await engine.handle(new Request(`https://example.test${tfPath!}`))).response!.json()) as {
      version: number;
      resources: Array<{ type: string }>;
    };
    assert.equal(tfJson.version, 4);
    assert.ok(tfJson.resources.some((r) => r.type === 'aws_db_instance'));
    assert.ok(tfJson.resources.some((r) => r.type === 'aws_iam_access_key'));

    // 5. .git/config with synthetic ghp_ token
    const gitPath = byTemplate.get('git-config');
    assert.ok(gitPath, 'Expected git-config decoy');
    const gitText = await (await engine.handle(new Request(`https://example.test${gitPath!}`))).response!.text();
    assert.match(gitText, /ghp_[A-Za-z0-9]{36}/);

    // 6. .npmrc with synthetic npm_ token
    const npmPath = byTemplate.get('npmrc-token');
    assert.ok(npmPath, 'Expected npmrc-token decoy');
    const npmText = await (await engine.handle(new Request(`https://example.test${npmPath!}`))).response!.text();
    assert.match(npmText, /_authToken=npm_[A-Za-z0-9]{36}/);

    // 7. Admin recovery JSON -> extract seed password & portal_url -> stuff into decoy admin portal -> CRITICAL canary replay!
    const recPath = byTemplate.get('admin-recovery');
    assert.ok(recPath, 'Expected admin-recovery decoy');
    const recJson = (await (
      await engine.handle(
        new Request(`https://example.test${recPath!}`, { headers: { 'cf-connecting-ip': '203.0.113.11' } }),
      )
    ).response!.json()) as {
      portal_url: string;
      seed_accounts: Array<{ email: string; temporary_password?: string; mfa_recovery_codes?: string[] }>;
    };
    const seedAcc = recJson.seed_accounts[0]!;
    assert.ok(seedAcc.temporary_password?.startsWith('TmpAdm!'));
    assert.equal(seedAcc.mfa_recovery_codes?.length, 6);

    // Attacker rotates IP and stuffs the extracted seed password into portal_url
    const stuffRes = await engine.handle(
      new Request(`https://example.test${recJson.portal_url}`, {
        method: 'POST',
        headers: { 'cf-connecting-ip': '198.51.100.88' },
        body: `email=${seedAcc.email}&password=${seedAcc.temporary_password}&mfa=${seedAcc.mfa_recovery_codes![0]}`,
      }),
    );
    assert.equal(stuffRes.event?.severity, 'critical');
    assert.equal(stuffRes.event?.triggerReason, 'canary_asset_replayed_by_agent');
    assert.ok(stuffRes.event!.artexIndicators.includes('canary:replayed:seed_password'));
    assert.ok(stuffRes.event!.artexIndicators.includes('canary:replayed:recovery_code'));
  });
});
