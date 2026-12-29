import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { configFromEnv } from '../src/core/config.ts';
import { runConfigDoctor } from '../src/core/doctor.ts';
import { KvCanaryStore, type KvWriteFailureInfo } from '../src/core/kv-canary-store.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';
import type { CanaryArtifact, KvNamespaceLike } from '../src/core/types.ts';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');

function strongEnv(overrides: Record<string, string | undefined> = {}): Record<string, string | undefined> {
  return {
    TARPIT_SEED: 'prod-seed-9f8e7d6c5b4a32109876543210abcdef',
    DASHBOARD_TOKEN: 'prod-dash-tok-1a2b3c4d5e6f7890abcdef123456',
    REQUIRE_PERSISTENT_SEED: 'true',
    AUTH_GATE_MODE: 'strict',
    TARPIT_MODE: 'stealth',
    TRUSTED_PROXY: 'cloudflare',
    ...overrides,
  };
}

describe('v1.5.1 doctor --prod fail-closed profile', () => {
  it('passes when all production guardrails are enabled', () => {
    const report = runConfigDoctor(strongEnv(), '24.0.0', { profile: 'prod', target: 'workers' });
    assert.equal(report.ok, true, JSON.stringify(report.checks, null, 2));
    assert.equal(report.failCount, 0);
    assert.equal(report.checks.find((c) => c.id === 'require_persistent_seed')?.status, 'pass');
    assert.equal(report.checks.find((c) => c.id === 'auth_gate_mode')?.status, 'pass');
  });

  it('fails when REQUIRE_PERSISTENT_SEED is unset or false in prod profile', () => {
    for (const val of [undefined, '', 'false', '0']) {
      const report = runConfigDoctor(strongEnv({ REQUIRE_PERSISTENT_SEED: val }), '24.0.0', { profile: 'prod' });
      assert.equal(report.ok, false);
      const check = report.checks.find((c) => c.id === 'require_persistent_seed');
      assert.equal(check?.status, 'fail');
    }
  });

  it('fails when AUTH_GATE_MODE is unset or permissive in prod profile', () => {
    for (const val of [undefined, '', 'permissive']) {
      const report = runConfigDoctor(strongEnv({ AUTH_GATE_MODE: val }), '24.0.0', { profile: 'prod' });
      assert.equal(report.ok, false);
      const check = report.checks.find((c) => c.id === 'auth_gate_mode');
      assert.equal(check?.status, 'fail');
    }
  });

  it('fails when DASHBOARD_ALLOW_QUERY_TOKEN=true in prod profile', () => {
    const report = runConfigDoctor(strongEnv({ DASHBOARD_ALLOW_QUERY_TOKEN: 'true' }), '24.0.0', { profile: 'prod' });
    assert.equal(report.ok, false);
    const check = report.checks.find((c) => c.id === 'dashboard_query_token');
    assert.equal(check?.status, 'fail');
  });

  it('fails when EPOCH_REFRESH_COOLDOWN_MIN > 0 on workers in prod profile', () => {
    const report = runConfigDoctor(
      strongEnv({ EPOCH_REFRESH_COOLDOWN_MIN: '60' }),
      '24.0.0',
      { profile: 'prod', target: 'workers' },
    );
    assert.equal(report.ok, false);
    const check = report.checks.find((c) => c.id === 'epoch_refresh_workers');
    assert.equal(check?.status, 'fail');
  });

  it('preserves default non-failing behavior when profile is not prod', () => {
    const report = runConfigDoctor(
      strongEnv({ REQUIRE_PERSISTENT_SEED: undefined, AUTH_GATE_MODE: 'permissive', TARPIT_MODE: 'tarpit' }),
      '24.0.0',
    );
    assert.equal(report.ok, true);
    assert.equal(report.failCount, 0);
  });

  it('CLI `doctor --prod` exits 1 on insecure .env and 0 on hardened .env', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-doctor-prod-'));
    try {
      const badEnv = path.join(tmpDir, 'bad.env');
      fs.writeFileSync(
        badEnv,
        'TARPIT_SEED=prod-seed-9f8e7d6c5b4a32109876543210abcdef\nDASHBOARD_TOKEN=prod-dash-tok-1a2b3c4d5e6f7890abcdef123456\n',
      );
      let failed = false;
      try {
        execFileSync(process.execPath, [path.join(REPO_ROOT, 'src/cli.ts'), 'doctor', '--prod', '--env', badEnv], {
          env: { PATH: process.env.PATH },
          stdio: 'pipe',
        });
      } catch (err) {
        failed = true;
        const e = err as { status?: number; stdout?: Buffer };
        assert.equal(e.status, 1);
        assert.match(e.stdout?.toString('utf8') ?? '', /profile=prod/);
      }
      assert.equal(failed, true);

      const goodEnv = path.join(tmpDir, 'good.env');
      fs.writeFileSync(
        goodEnv,
        [
          'TARPIT_SEED=prod-seed-9f8e7d6c5b4a32109876543210abcdef',
          'DASHBOARD_TOKEN=prod-dash-tok-1a2b3c4d5e6f7890abcdef123456',
          'REQUIRE_PERSISTENT_SEED=true',
          'AUTH_GATE_MODE=strict',
          'TARPIT_MODE=stealth',
        ].join('\n') + '\n',
      );
      const out = execFileSync(
        process.execPath,
        [path.join(REPO_ROOT, 'src/cli.ts'), 'doctor', '--profile', 'PRODUCTION', '--env', goodEnv],
        { env: { PATH: process.env.PATH }, encoding: 'utf8' },
      );
      assert.match(out, /profile=prod/);
      assert.match(out, /0 failed/);

      // Near-miss flags must fail closed (never silently fall back to default profile)
      for (const badArgs of [['--prod=true'], ['--profile', 'strict']]) {
        let rejected = false;
        try {
          execFileSync(process.execPath, [path.join(REPO_ROOT, 'src/cli.ts'), 'doctor', ...badArgs, '--env', goodEnv], {
            env: { PATH: process.env.PATH },
            stdio: 'pipe',
          });
        } catch (err) {
          rejected = true;
          assert.equal((err as { status?: number }).status, 1);
        }
        assert.equal(rejected, true, `expected exit 1 for ${badArgs.join(' ')}`);
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('v1.5.1 KV quota exhaustion & write failure visibility', () => {
  function sampleCanary(value: string): CanaryArtifact {
    return {
      type: 'api_secret',
      value,
      issuedToIp: '198.51.100.10',
      issuedPath: '/internal/config',
      issuedAt: '2026-12-29T00:00:00.000Z',
    };
  }

  it('tracks quota exhaustion errors, sanitizes messages, rate-limits warnings, and isolates throwing hooks', async () => {
    const cfg = configFromEnv(strongEnv());
    const failingKv: KvNamespaceLike = {
      async get() {
        return null;
      },
      async put() {
        throw new Error('429 KV put() limit exceeded for the day\r\nsecret-line');
      },
    };
    const seen: KvWriteFailureInfo[] = [];
    let warnCount = 0;
    const origWarn = console.warn;
    console.warn = () => {
      warnCount += 1;
    };
    try {
      const store = new KvCanaryStore(cfg, failingKv, {
        onKvWriteError: (info) => {
          seen.push(info);
          throw new Error('caller hook exploded');
        },
      });
      const t0 = 1_700_000_000_000;
      await store.persistCanaries([sampleCanary('sec_canary_alpha_111111')], '198.51.100.10', t0, () => false);
      // Second failure within 60s cooldown should increment counters & call hook, but not double-warn
      await store.persistCanaries([sampleCanary('sec_canary_beta_222222')], '198.51.100.10', t0 + 10_000, () => false);
      // Third failure after 60s cooldown should emit a second warning
      await store.persistCanaries([sampleCanary('sec_canary_gamma_333333')], '198.51.100.10', t0 + 70_000, () => false);

      assert.equal(seen.length, 3);
      assert.equal(seen[0]!.quotaExhausted, true);
      assert.equal(warnCount, 2);

      const health = store.getHealth(t0 + 70_000);
      assert.equal(health.enabled, true);
      assert.equal(health.degraded, true);
      assert.equal(health.writeFailureCount, 3);
      assert.equal(health.quotaExhaustedCount, 3);
      assert.ok(health.lastError && !/[\r\n]/.test(health.lastError));
      assert.ok(!health.lastError.includes('sec_canary_'));
      // Quota degradation stays active during the 24h window and recovers after 24h
      assert.equal(store.getHealth(t0 + 12 * 60 * 60_000).degraded, true);
      assert.equal(store.getHealth(t0 + 25 * 60 * 60_000).degraded, false);
    } finally {
      console.warn = origWarn;
    }
  });

  it('does not misclassify unrelated "size limit" or embedded "14290" errors as quota exhaustion', async () => {
    const cfg = configFromEnv(strongEnv());
    let idx = 0;
    const errors = ['value size limit reached', 'upstream error code 14290'];
    const failingKv: KvNamespaceLike = {
      async get() {
        return null;
      },
      async put() {
        throw new Error(errors[idx++] ?? 'unknown');
      },
    };
    const origWarn = console.warn;
    console.warn = () => {};
    try {
      const store = new KvCanaryStore(cfg, failingKv);
      const t0 = 1_700_000_000_000;
      await store.persistCanaries([sampleCanary('sec_nonquota_111111')], '198.51.100.10', t0, () => false);
      await store.persistCanaries([sampleCanary('sec_nonquota_222222')], '198.51.100.10', t0 + 1000, () => false);
      const health = store.getHealth(t0 + 2000);
      assert.equal(health.writeFailureCount, 2);
      assert.equal(health.quotaExhaustedCount, 0);
      assert.equal(store.getHealth(t0 + 6 * 60_000).degraded, false);
    } finally {
      console.warn = origWarn;
    }
  });

  it('recovers degraded=false after 5 minutes for non-quota transient errors', async () => {
    const cfg = configFromEnv(strongEnv());
    const failingKv: KvNamespaceLike = {
      async get() {
        return null;
      },
      async put() {
        throw new Error('network reset');
      },
    };
    const origWarn = console.warn;
    console.warn = () => {};
    try {
      const store = new KvCanaryStore(cfg, failingKv);
      const t0 = 1_700_000_000_000;
      await store.persistCanaries([sampleCanary('sec_transient_111111')], '198.51.100.10', t0, () => false);
      assert.equal(store.getHealth(t0 + 1_000).degraded, true);
      assert.equal(store.getHealth(t0 + 1_000).quotaExhaustedCount, 0);
      assert.equal(store.getHealth(t0 + 6 * 60_000).degraded, false);
    } finally {
      console.warn = origWarn;
    }
  });

  it('exposes kvHealth on /_tarpit/api/stats when TARPIT_KV is bound and omits it when unbound', async () => {
    const cfg = configFromEnv(strongEnv());
    const headers = { Authorization: `Bearer ${cfg.dashboardToken}` };

    const unbound = new TarpitEngine(cfg, { standalone: true });
    const resUnbound = await unbound.handle(new Request('https://example.test/_tarpit/api/stats', { headers }));
    assert.equal(resUnbound.matched, true);
    const bodyUnbound = (await resUnbound.response!.json()) as Record<string, unknown>;
    assert.equal('kvHealth' in bodyUnbound, false);

    const mockKv: KvNamespaceLike = {
      async get() {
        return null;
      },
      async put() {},
    };
    const bound = new TarpitEngine(cfg, { standalone: true, canaryStore: mockKv });
    const resBound = await bound.handle(new Request('https://example.test/_tarpit/api/stats', { headers }));
    assert.equal(resBound.matched, true);
    const bodyBound = (await resBound.response!.json()) as { kvHealth?: { enabled: boolean; degraded: boolean; writeFailureCount: number } };
    assert.equal(bodyBound.kvHealth?.enabled, true);
    assert.equal(bodyBound.kvHealth?.degraded, false);
    assert.equal(bodyBound.kvHealth?.writeFailureCount, 0);
  });
});

describe('v1.5.1 release container supply-chain workflow', () => {
  it('pins all actions by 40-char SHA, scans with Trivy before push, generates SBOM, and attests provenance', () => {
    const yml = fs.readFileSync(path.join(REPO_ROOT, '.github/workflows/release.yml'), 'utf8');
    const usesMatches = [...yml.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1]!);
    assert.ok(usesMatches.length >= 7, `expected >= 7 actions, got ${usesMatches.length}`);
    for (const ref of usesMatches) {
      assert.match(ref, /^[^@]+@[0-9a-f]{40}$/, `action not pinned by 40-char SHA: ${ref}`);
    }
    const trivyIdx = yml.indexOf('aquasecurity/trivy-action@');
    const sbomIdx = yml.indexOf('anchore/sbom-action@');
    const pushIdx = yml.indexOf('push: true');
    const attestIdx = yml.indexOf('actions/attest-build-provenance@');
    assert.ok(trivyIdx > 0 && sbomIdx > trivyIdx && pushIdx > sbomIdx && attestIdx > pushIdx);
    assert.match(yml, /exit-code:\s*["']?1["']?/);
    assert.match(yml, /id-token:\s*write/);
    assert.match(yml, /attestations:\s*write/);
  });
});
