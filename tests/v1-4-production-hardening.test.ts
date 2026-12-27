import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync, spawn } from 'node:child_process';
import { configFromEnv, PersistentSeedRequiredError } from '../src/core/config.ts';
import { runConfigDoctor } from '../src/core/doctor.ts';
import { PersistentStateHost, FLUSH_INTERVAL_MS, STATE_STORAGE_KEY, type DurableObjectStorageLike } from '../src/core/state-persist.ts';
import { fetchWithRetry } from '../src/core/http-retry.ts';
import { SessionAndAlertManager } from '../src/core/alerting.ts';
import { SiemPushForwarder } from '../src/core/siem.ts';
import { createCloudflareWorker } from '../src/adapters/cloudflare.ts';
import { createTarpitServer } from '../src/adapters/node.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';
import type { TarpitEvent } from '../src/core/types.ts';

const ROOT = path.resolve(import.meta.dirname, '..');

function makeEvent(ip = '198.51.100.10'): TarpitEvent {
  const ts = new Date().toISOString();
  return {
    timestamp: ts,
    ip,
    method: 'GET',
    path: '/.env.prod',
    query: '',
    category: 'env_config',
    statusCode: 200,
    userAgent: 'test-agent/1.0',
    artexIndicators: [],
    aiAgentScore: 80,
    interRequestMs: 100,
    burstCount2s: 2,
    canaryReplays: [],
    estimatedBytesServed: 512,
    estimatedTokensBurned: 128,
    estimatedDripMs: 0,
    windowId: 1,
    epoch: 0,
    severity: 'critical',
    triggerReason: 'canary_asset_replayed_by_agent',
    session: {
      ip,
      clusterKey: `ip:${ip}`,
      firstSeen: ts,
      lastSeen: ts,
      hitCount: 1,
      labyrinthHits: 0,
      credentialAttempts: 0,
      canaryReplays: 1,
      maxAiAgentScore: 80,
      categoriesVisited: ['env_config'],
      totalBytesServed: 512,
      totalTokensBurned: 128,
      totalTimeTrappedMs: 0,
      indicators: [],
    },
  };
}

describe('v1.4 Phase 1: Workers epoch drift & REQUIRE_PERSISTENT_SEED', () => {
  it('wrangler.toml does not set an active EPOCH_REFRESH_COOLDOWN_MIN', () => {
    const toml = fs.readFileSync(path.join(ROOT, 'wrangler.toml'), 'utf8');
    const activeLines = toml.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
    assert.equal(activeLines.some((l) => l.startsWith('EPOCH_REFRESH_COOLDOWN_MIN')), false);
  });

  it('doctor warns on EPOCH_REFRESH_COOLDOWN_MIN > 0 when target=workers and not for default node', () => {
    const base = {
      TARPIT_SEED: 'v14-phase1-seed-32chars-minimum00',
      DASHBOARD_TOKEN: 'v14-dash-token-32chars-minimum000',
      EPOCH_REFRESH_COOLDOWN_MIN: '120',
    };
    const nodeRep = runConfigDoctor(base, '24.0.0');
    assert.equal(nodeRep.checks.some((c) => c.id === 'epoch_refresh_workers'), false);

    const workersRep = runConfigDoctor(base, '24.0.0', { target: 'workers' });
    const warn = workersRep.checks.find((c) => c.id === 'epoch_refresh_workers');
    assert.ok(warn && warn.status === 'warn');

    const cli = spawnSync('node', ['src/cli.ts', 'doctor', '--wrangler', 'wrangler.toml'], {
      cwd: ROOT,
      env: { PATH: process.env.PATH },
      encoding: 'utf8',
    });
    assert.equal(cli.status, 0, cli.stderr || cli.stdout);
    assert.match(cli.stdout, /target=workers/);
    assert.match(cli.stdout, /wrangler secret put TARPIT_SEED/);
  });

  it('REQUIRE_PERSISTENT_SEED=true throws PersistentSeedRequiredError on placeholder/missing seed', () => {
    for (const badSeed of [undefined, '', 'replace-with-a-long-random-seed']) {
      assert.throws(
        () => configFromEnv({ TARPIT_SEED: badSeed, REQUIRE_PERSISTENT_SEED: 'true' }),
        PersistentSeedRequiredError,
      );
    }
    const ok = configFromEnv({ TARPIT_SEED: 'real-persistent-seed-32chars-0000', REQUIRE_PERSISTENT_SEED: 'true' });
    assert.equal(ok.seed, 'real-persistent-seed-32chars-0000');
  });

  it('server.ts exits 1 with a clear error when REQUIRE_PERSISTENT_SEED=true and seed is missing', () => {
    const res = spawnSync('node', ['src/server.ts'], {
      cwd: ROOT,
      env: { PATH: process.env.PATH, REQUIRE_PERSISTENT_SEED: 'true', TARPIT_SEED: '' },
      encoding: 'utf8',
      timeout: 5000,
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /REQUIRE_PERSISTENT_SEED|TARPIT_SEED/i);
  });

  it('Worker with REQUIRE_PERSISTENT_SEED=true fails closed to 503 standalone and passthrough with UPSTREAM_ORIGIN', async () => {
    const worker = createCloudflareWorker();
    const standaloneRes = await worker.fetch(
      new Request('https://sensor.example/robots.txt'),
      { REQUIRE_PERSISTENT_SEED: 'true' },
      { waitUntil() {} },
    );
    assert.equal(standaloneRes.status, 503);

    let proxiedUrl = '';
    const workerWithUpstream = createCloudflareWorker();
    const proxyRes = await workerWithUpstream.fetch(
      new Request('https://app.example/hello'),
      { REQUIRE_PERSISTENT_SEED: 'true', UPSTREAM_ORIGIN: 'https://origin.internal' },
      { waitUntil() {} },
      async (input) => {
        proxiedUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        return new Response('real-upstream-ok', { status: 200 });
      },
    );
    assert.equal(proxyRes.status, 200);
    assert.equal(await proxyRes.text(), 'real-upstream-ok');
    assert.equal(proxiedUrl, 'https://origin.internal/hello');
  });
});

describe('v1.4 Phase 2: Inline proxy WebSocket Upgrade & UPSTREAM_TIMEOUT_MS', () => {
  it('forwards GET Upgrade: websocket (normalized Connection: Upgrade) while stripping h2c and POST upgrades', async () => {
    const seen: Array<{ method: string; headers: Headers }> = [];
    const worker = createCloudflareWorker();
    const captureFetch: typeof fetch = async (input) => {
      const req = input as Request;
      seen.push({ method: req.method, headers: new Headers(req.headers) });
      return new Response('ok', { status: 200 });
    };
    const env = {
      TARPIT_SEED: 'v14-phase2-seed-32chars-minimum00',
      UPSTREAM_ORIGIN: 'https://origin.internal',
    };

    await worker.fetch(
      new Request('https://app.example/ws', {
        method: 'GET',
        headers: {
          Upgrade: 'WebSocket',
          Connection: 'keep-alive, Upgrade',
          'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
          'Sec-WebSocket-Version': '13',
        },
      }),
      env,
      { waitUntil() {} },
      captureFetch,
    );
    assert.equal(seen[0]!.headers.get('upgrade'), 'websocket');
    assert.equal(seen[0]!.headers.get('connection'), 'Upgrade');
    assert.equal(seen[0]!.headers.get('sec-websocket-version'), '13');

    // Non-websocket upgrade (h2c) and POST Upgrade must stay stripped
    await worker.fetch(
      new Request('https://app.example/h2c', {
        method: 'GET',
        headers: { Upgrade: 'h2c', Connection: 'Upgrade' },
      }),
      env,
      { waitUntil() {} },
      captureFetch,
    );
    assert.equal(seen[1]!.headers.get('upgrade'), null);
    assert.equal(seen[1]!.headers.get('connection'), null);

    await worker.fetch(
      new Request('https://app.example/ws-post', {
        method: 'POST',
        headers: { Upgrade: 'websocket', Connection: 'Upgrade' },
        body: 'hi',
      }),
      env,
      { waitUntil() {} },
      captureFetch,
    );
    assert.equal(seen[2]!.headers.get('upgrade'), null);
    assert.equal(seen[2]!.headers.get('connection'), null);
  });

  it('returns 504 on upstream timeout and 502 on upstream fetch rejection', async () => {
    const env = {
      TARPIT_SEED: 'v14-phase2-timeout-seed-32chars00',
      UPSTREAM_ORIGIN: 'https://origin.internal',
      UPSTREAM_TIMEOUT_MS: '1000',
    };

    const rejectWorker = createCloudflareWorker();
    const r502 = await rejectWorker.fetch(
      new Request('https://app.example/api'),
      env,
      { waitUntil() {} },
      async () => {
        throw new TypeError('connect ECONNREFUSED');
      },
    );
    assert.equal(r502.status, 502);

    const abortWorker = createCloudflareWorker();
    const r504 = await abortWorker.fetch(
      new Request('https://app.example/slow'),
      env,
      { waitUntil() {} },
      (_input, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(init.signal?.reason ?? new DOMException('aborted', 'AbortError')));
        }),
    );
    assert.equal(r504.status, 504);
  });
});

describe('v1.4 Phase 3: DO alarm-batched flushing & HTTP push retries', () => {
  it('batches 500 ingests inside one FLUSH_INTERVAL_MS into at most 2 storage puts, and alarm() on clean host is a no-op', async () => {
    let now = 1_700_000_000_000;
    let puts = 0;
    let alarmAt: number | null = null;
    const store = new Map<string, unknown>();
    const storage: DurableObjectStorageLike = {
      async get<T>(k: string) { return store.get(k) as T | undefined; },
      async put(k: string, v: unknown) { puts += 1; store.set(k, v); },
      async setAlarm(ms: number) { alarmAt = ms; },
    };

    const host = new PersistentStateHost({ storage }, { now: () => now });
    for (let i = 0; i < 500; i++) {
      now += 1;
      const res = await host.fetch(new Request('https://state.internal/_internal/ingest', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(makeEvent(`198.51.100.${(i % 50) + 1}`)),
      }));
      assert.equal(res.status, 204);
    }
    assert.equal(puts, 1, 'leading-edge put only before alarm fires');
    assert.ok(alarmAt !== null);

    now = alarmAt!;
    await host.alarm();
    assert.equal(puts, 2, 'single trailing alarm flush persists all 500 events');

    // Fresh evicted instance waking on an alarm must NOT overwrite populated storage
    const fresh = new PersistentStateHost({ storage }, { now: () => now + 5000 });
    await fresh.alarm();
    assert.equal(puts, 2, 'clean alarm() does zero puts');
    assert.ok(store.has(STATE_STORAGE_KEY));
  });

  it('fetchWithRetry retries 500/429/throw up to 2 times, never retries 400, and SiemPushForwarder opens breaker after consecutive failures', async () => {
    let calls = 0;
    const okAfterTwo = await fetchWithRetry(
      async () => {
        calls += 1;
        return new Response('err', { status: calls < 3 ? 500 : 200 });
      },
      'https://alerts.example.test/hook',
      () => ({ method: 'POST', body: '{}' }),
      { backoffMs: [0] },
    );
    assert.equal(okAfterTwo.ok, true);
    assert.equal(calls, 3);

    let badReqCalls = 0;
    const badReq = await fetchWithRetry(
      async () => {
        badReqCalls += 1;
        return new Response('bad', { status: 400 });
      },
      'https://alerts.example.test/hook',
      () => ({ method: 'POST', body: '{}' }),
      { backoffMs: [0] },
    );
    assert.equal(badReq.ok, false);
    assert.equal(badReqCalls, 1);

    // SIEM forwarder circuit breaker stops hammering a dead endpoint
    let siemCalls = 0;
    const cfg = configFromEnv({
      TARPIT_SEED: 'v14-siem-breaker-seed-32chars-000',
      SIEM_PUSH_URL: 'https://siem.example.test/ingest',
      SIEM_PUSH_FORMAT: 'ocsf',
    });
    const fwd = new SiemPushForwarder({
      fetchFn: async () => {
        siemCalls += 1;
        return new Response('down', { status: 503 });
      },
      retry: { backoffMs: [0] },
    });
    const ev = makeEvent();
    for (let i = 0; i < 8; i++) {
      await fwd.push(cfg, ev);
    }
    // 5 failed pushes * 3 attempts (15) + 3 open-breaker single-attempt pushes (3) = 18 (vs 24 without breaker)
    assert.equal(fwd.getBreakerState().open, true);
    assert.equal(siemCalls, 18);

    // Concurrent burst against a slow/dead SIEM caps retries via in-flight guard
    let burstCalls = 0;
    const burstFwd = new SiemPushForwarder({
      fetchFn: async () => {
        burstCalls += 1;
        await new Promise((r) => setTimeout(r, 15));
        return new Response('down', { status: 503 });
      },
      retry: { backoffMs: [0] },
    });
    await Promise.all(Array.from({ length: 12 }, () => burstFwd.push(cfg, ev)));
    // First 5 in-flight get 3 attempts (15), remaining 7 get 1 attempt each (7) = 22 (vs 36 without in-flight guard)
    assert.ok(burstCalls <= 24, `expected concurrent burst cap <= 24, got ${burstCalls}`);

    // Alert manager rate counter increments once per alert even across retries
    let alertCalls = 0;
    const mgr = new SessionAndAlertManager({
      fetchFn: async () => {
        alertCalls += 1;
        return new Response('err', { status: 502 });
      },
      retry: { backoffMs: [0] },
    });
    const alertCfg = configFromEnv({
      TARPIT_SEED: 'v14-alert-retry-seed-32chars-0000',
      ALERT_WEBHOOK_URL: 'https://alerts.example.test/slack',
    });
    assert.equal(await mgr.dispatchAlert(alertCfg, ev, 1000), false);
    assert.equal(alertCalls, 3);
  });
});

describe('v1.4 Phase 4: DO/KV flood benchmark script', () => {
  it('runs default deterministic mode with --json --assert and refuses unacknowledged remote --url', () => {
    const ok = spawnSync('node', ['scripts/bench-do-flood.ts', '--events', '100', '--duration-ms', '4000', '--kv-ips', '10', '--json', '--assert'], {
      cwd: ROOT,
      encoding: 'utf8',
    });
    assert.equal(ok.status, 0, ok.stderr);
    const data = JSON.parse(ok.stdout) as { flushIntervalMs: number; putReductionPct: number; batched: { puts: number }; writeThrough: { puts: number } };
    assert.equal(data.flushIntervalMs, FLUSH_INTERVAL_MS);
    assert.ok(data.batched.puts < data.writeThrough.puts);
    assert.ok(data.putReductionPct > 90);

    const failAssert = spawnSync('node', ['scripts/bench-do-flood.ts', '--events', '50', '--max-puts-per-event', '0.0001', '--assert'], {
      cwd: ROOT,
      encoding: 'utf8',
    });
    assert.equal(failAssert.status, 1);

    const refused = spawnSync('node', ['scripts/bench-do-flood.ts', '--url', 'https://example.com'], {
      cwd: ROOT,
      encoding: 'utf8',
    });
    assert.equal(refused.status, 1);
    assert.match(refused.stderr, /--i-own-this-target/);
  });
});

describe('v1.4 Phase 5: Supply-chain pins, Docker HEALTHCHECK, and DASHBOARD_ALLOW_QUERY_TOKEN', () => {
  it('pins every GitHub Action in .github/workflows/*.yml to a 40-char commit SHA and sets permissions in ci.yml', () => {
    const wfDir = path.join(ROOT, '.github', 'workflows');
    for (const file of fs.readdirSync(wfDir).filter((f) => f.endsWith('.yml'))) {
      const content = fs.readFileSync(path.join(wfDir, file), 'utf8');
      const usesLines = content.split('\n').map((l) => l.trim()).filter((l) => l.startsWith('uses:') || l.startsWith('- uses:'));
      assert.ok(usesLines.length > 0, `${file} should have uses: entries`);
      for (const line of usesLines) {
        assert.match(line, /@[0-9a-f]{40}\s+#\s+v\d+/, `Unpinned action in ${file}: ${line}`);
      }
    }
    const ci = fs.readFileSync(path.join(wfDir, 'ci.yml'), 'utf8');
    assert.match(ci, /^permissions:\s*\n\s+contents:\s*read/m);
    assert.ok(fs.existsSync(path.join(ROOT, '.github', 'dependabot.yml')));
  });

  it('Dockerfile pins base image by sha256 digest and src/healthcheck.ts exits 0 on live server and 1 on dead port', async () => {
    const df = fs.readFileSync(path.join(ROOT, 'Dockerfile'), 'utf8');
    assert.match(df, /^FROM node:24-alpine@sha256:[0-9a-f]{64}$/m);
    assert.match(df, /^HEALTHCHECK .* CMD \["node","src\/healthcheck\.ts"\]$/m);
    assert.ok(fs.existsSync(path.join(ROOT, 'src', 'healthcheck.ts')));

    const cfg = configFromEnv({
      TARPIT_SEED: 'v14-healthcheck-seed-32chars-0000',
      ENABLE_ROBOTS_LURE: 'false',
      TARPIT_MODE: 'stealth',
    });
    const srv = createTarpitServer(cfg);
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const addr = srv.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    try {
      const liveCode = await new Promise<number | null>((resolve) => {
        const child = spawn('node', ['src/healthcheck.ts'], { cwd: ROOT, env: { ...process.env, PORT: String(port) } });
        child.on('exit', (code) => resolve(code));
      });
      assert.equal(liveCode, 0);
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
    const deadCode = await new Promise<number | null>((resolve) => {
      const child = spawn('node', ['src/healthcheck.ts'], { cwd: ROOT, env: { ...process.env, PORT: String(port) } });
      child.on('exit', (code) => resolve(code));
    });
    assert.equal(deadCode, 1);
  });

  it('DASHBOARD_ALLOW_QUERY_TOKEN defaults false under strict (with stealth POST cookie login) and true under permissive', async () => {
    const dashTok = 'v14-strict-dash-token-32chars-000';
    const strictEngine = new TarpitEngine(configFromEnv({
      TARPIT_SEED: 'v14-strict-query-seed-32chars-000',
      DASHBOARD_TOKEN: dashTok,
      AUTH_GATE_MODE: 'strict',
    }));

    // ?token= is stealth 404 under strict by default
    const qRes = await strictEngine.handle(new Request(`https://app.example/_tarpit/dashboard?token=${dashTok}`));
    assert.equal(qRes.response, undefined);

    // Bearer header works
    const bRes = await strictEngine.handle(new Request('https://app.example/_tarpit/dashboard', {
      headers: { Authorization: `Bearer ${dashTok}` },
    }));
    assert.equal(bRes.response?.status, 200);

    // POST /_tarpit/dashboard with valid token sets HttpOnly cookie; wrong token is stealth 404
    const badPost = await strictEngine.handle(new Request('https://app.example/_tarpit/dashboard', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: 'wrong-token' }),
    }));
    assert.equal(badPost.response, undefined);

    const goodPost = await strictEngine.handle(new Request('https://app.example/_tarpit/dashboard', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: dashTok }),
    }));
    assert.ok(goodPost.response?.status === 200 || goodPost.response?.status === 303);
    assert.match(String(goodPost.response?.headers.get('set-cookie')), /^tm_auth=.*; Path=\/_tarpit; HttpOnly; SameSite=Strict/);

    // Permissive mode keeps ?token= working by default
    const permEngine = new TarpitEngine(configFromEnv({
      TARPIT_SEED: 'v14-perm-query-seed-32chars-00000',
      DASHBOARD_TOKEN: dashTok,
      AUTH_GATE_MODE: 'permissive',
    }));
    const permQ = await permEngine.handle(new Request(`https://app.example/_tarpit/dashboard?token=${dashTok}`));
    assert.equal(permQ.response?.status, 200);
  });
});
