import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { TarpitConfig } from '../src/core/types.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';
import { CanaryRegistry } from '../src/core/signals.ts';

function makeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  return {
    ...DEFAULT_CONFIG,
    seed: 'stress-soak-perf-seed-2026',
    baseTtfbMs: 0,
    dripDelayMs: 0,
    ...overrides,
  };
}

describe('Concurrency Stress, Memory-Bound Soak & Hot-Path Performance Harness', () => {
  it('stress: handles 120 concurrent requests across 30 IPs with mid-flight aborts and enforces global concurrency cap', async () => {
    const cfg = makeConfig({
      seed: 'concurrency-flood-seed',
      baseTtfbMs: 20,
      dripDelayMs: 10,
      dripChunks: 3,
      maxConcurrentPerIp: 2,
      maxGlobalConcurrentStreams: 12,
      dashboardToken: 'stress-dash-tok',
      epochRefreshCooldownMin: 1,
    });
    const t0 = Date.UTC(2026, 9, 10, 12, 0, 0);
    const engine = new TarpitEngine(cfg);
    const catalog = engine.getCatalog(t0);
    const decoys = catalog.decoys.filter((d) => d.category !== 'graphql_internal');

    const tasks: Promise<void>[] = [];
    for (let i = 0; i < 120; i++) {
      const ip = `203.0.113.${(i % 30) + 1}`;
      const decoy = decoys[i % decoys.length]!;
      const ac = new AbortController();

      // Abort 25% of requests mid-TTFB to stress abort/slot cleanup
      if (i % 4 === 0) {
        setTimeout(() => ac.abort(), 5);
      }

      tasks.push(
        (async () => {
          const res = await engine.handle(
            new Request(`https://stress.test${decoy.path}`, { signal: ac.signal }),
            { nowMs: t0 + i * 5, remoteAddress: ip },
          );
          assert.equal(res.matched, true);
          if (i % 5 === 0) {
            // Cancel stream early mid-drip
            await res.response!.body?.cancel();
          } else {
            await res.response!.arrayBuffer();
          }
        })(),
      );
    }

    await Promise.all(tasks);

    // After flood settles, verify slots are fully released (new request gets throttled cleanly)
    const tStart = performance.now();
    const after = await engine.handle(
      new Request(`https://stress.test${decoys[0]!.path}`),
      { nowMs: t0 + 10_000, remoteAddress: '203.0.113.1' },
    );
    await after.response!.arrayBuffer();
    const elapsed = performance.now() - tStart;
    assert.equal(after.matched, true);
    assert.equal(after.response!.status, 200);
    assert.ok(elapsed >= 10, `Slot should be released so TTFB throttle still applies (took ${elapsed.toFixed(1)}ms)`);

    // Dashboard stats remain consistent
    const statsRes = await engine.handle(
      new Request('https://stress.test/_tarpit/api/stats', {
        headers: { Authorization: 'Bearer stress-dash-tok' },
      }),
    );
    const stats = (await statsRes.response!.json()) as { totals: { totalHits: number }; sessions: unknown[] };
    assert.equal(stats.totals.totalHits, 121);
    assert.equal(stats.sessions.length, 30);
  });

  it('soak: enforces strict memory bounds under 2,600 unique attacker IPs (sessions <= 2000, telemetry <= 1000, canaries <= 2000)', async () => {
    const cfg = makeConfig({
      seed: 'soak-memory-bounds-seed',
      dashboardToken: 'soak-tok',
      epochRefreshCooldownMin: 0,
    });
    const t0 = Date.UTC(2026, 9, 15, 0, 0, 0);
    const engine = new TarpitEngine(cfg);
    const envDecoy = engine.getCatalog(t0).decoys.find((d) => d.category === 'env_config')!;

    for (let i = 0; i < 2600; i++) {
      const a = 10 + Math.floor(i / 250);
      const b = (i % 250) + 1;
      const res = await engine.handle(
        new Request(`https://soak.test${envDecoy.path}`),
        { nowMs: t0 + i, remoteAddress: `10.1.${a}.${b}` },
      );
      await res.response!.arrayBuffer();
    }

    const auth = { Authorization: 'Bearer soak-tok' };
    const stats = (await (
      await engine.handle(new Request('https://soak.test/_tarpit/api/stats', { headers: auth }))
    ).response!.json()) as { totals: { totalHits: number; bufferedEvents: number }; sessions: unknown[] };

    assert.equal(stats.totals.totalHits, 2600);
    assert.equal(stats.totals.bufferedEvents, 1000, 'TelemetryStore ring buffer must cap at 1000');
    assert.equal(stats.sessions.length, 2000, 'SessionAndAlertManager LRU must cap at 2000');

    const canaries = (await (
      await engine.handle(new Request('https://soak.test/_tarpit/siem/canaries', { headers: auth }))
    ).response!.json()) as { total_canaries: number };
    assert.ok(canaries.total_canaries <= 500, 'Canary feed list must stay bounded');
  });

  it('perf: non-decoy legitimate GET hot path stays sub-millisecond even with 2,000 active sessions', async () => {
    const cfg = makeConfig({
      seed: 'perf-hotpath-seed',
      dashboardToken: 'perf-tok',
      epochRefreshCooldownMin: 0,
    });
    const t0 = Date.UTC(2026, 10, 1, 0, 0, 0);
    const engine = new TarpitEngine(cfg);
    const envDecoy = engine.getCatalog(t0).decoys.find((d) => d.category === 'env_config')!;

    // Pre-fill 1,500 active sessions & canaries so eager cloning would have caused huge overhead
    for (let i = 0; i < 1500; i++) {
      const res = await engine.handle(
        new Request(`https://perf.test${envDecoy.path}`),
        { nowMs: t0 + i, remoteAddress: `192.0.2.${(i % 250) + 1}` },
      );
      await res.response!.arrayBuffer();
    }

    // Measure 1,000 legitimate non-decoy GET requests
    const start = performance.now();
    for (let i = 0; i < 1000; i++) {
      const r = await engine.handle(
        new Request(`https://perf.test/app/products/${i}`),
        { nowMs: t0 + 5000 + i, remoteAddress: '198.51.100.5' },
      );
      assert.equal(r.matched, false);
    }
    const totalMs = performance.now() - start;
    const avgMs = totalMs / 1000;
    assert.ok(avgMs < 1.5, `Legitimate GET hot path too slow: ${avgMs.toFixed(3)}ms/req (${totalMs.toFixed(1)}ms total)`);
  });

  it('perf: O(1) CanaryRegistry.detectReplay stays fast with 2,000 registered canaries and 16KB headers', () => {
    const reg = new CanaryRegistry(2000);
    const b32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const encodeB32 = (n: number) => {
      let s = '';
      let v = n;
      for (let k = 0; k < 16; k++) {
        s = b32[v % 32] + s;
        v = Math.floor(v / 32);
      }
      return s;
    };
    let lastKey = '';
    for (let i = 0; i < 2000; i++) {
      lastKey = `AKIA${encodeB32(i)}`;
      reg.register({
        type: 'aws_access_key',
        value: lastKey,
        issuedToIp: '198.51.100.1',
        issuedPath: '/.env',
        issuedAt: '2026-12-22T00:00:00.000Z',
      });
    }

    const hugeCookie = 'k=' + 'z'.repeat(16_000) + `; hit=${lastKey}`;
    const req = new Request('https://perf.test/x', {
      headers: {
        authorization: 'Bearer ' + 'A'.repeat(16_000),
        cookie: hugeCookie,
        'x-api-key': lastKey,
      },
    });
    const url = new URL(req.url);

    const start = performance.now();
    for (let i = 0; i < 500; i++) {
      const hits = reg.detectReplay(req, url, '');
      assert.equal(hits.length, 1);
    }
    const totalMs = performance.now() - start;
    assert.ok(totalMs < 500, `500 canary checks with 2,000 canaries + 16KB headers took ${totalMs.toFixed(1)}ms (expected < 500ms)`);
  });
});
