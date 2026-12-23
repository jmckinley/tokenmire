import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { TarpitConfig } from '../src/core/types.ts';
import { createRng, keyedTag, randAlnum, randInt } from '../src/core/prng.ts';
import {
  buildDecoyCatalog,
  isValidLabyrinthHop,
  makeLabyrinthHopUrl,
  matchDecoyUrl,
} from '../src/core/path-generator.ts';
import {
  generateSyntheticAssets,
  randomOpenSshPrivateKey,
  randomTlsPrivateKey,
  randomValidJwt,
} from '../src/core/asset-generator.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';

function makeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  return {
    ...DEFAULT_CONFIG,
    seed: 'fuzz-property-base-seed-2026',
    baseTtfbMs: 0,
    dripDelayMs: 0,
    ...overrides,
  };
}

describe('Property-Based Invariants & Adversarial Fuzzing Harness', () => {
  it('property: 40 random seeds produce deterministic catalogs with 100% round-trip URL matching and near-zero overlap', () => {
    const masterRng = createRng('property-catalog-master-2026');
    const seenPathSets: Set<string>[] = [];

    for (let i = 0; i < 40; i++) {
      const seed = `seed-${randAlnum(masterRng, 24)}`;
      const orgHint = i % 3 === 0 ? `org-${randAlnum(masterRng, 6)}` : undefined;
      const cfg = makeConfig({ seed, organizationHint: orgHint, decoysPerCategory: 4 });
      const nowMs = Date.UTC(2026, 0, 1) + randInt(masterRng, 0, 365) * 86_400_000;

      const c1 = buildDecoyCatalog(cfg, nowMs, 0);
      const c2 = buildDecoyCatalog(cfg, nowMs, 0);
      assert.deepEqual(
        c1.decoys.map((d) => d.path),
        c2.decoys.map((d) => d.path),
        'Catalog must be 100% deterministic for identical (seed, windowId, epoch)',
      );

      // Every generated decoy path must match back via matchDecoyUrl
      const pathSet = new Set<string>();
      for (const d of c1.decoys) {
        pathSet.add(d.path);
        const hit = matchDecoyUrl(cfg, new URL(`https://target.test${d.path}`), nowMs, 0);
        assert.ok(hit, `Generated decoy ${d.path} must resolve via matchDecoyUrl`);
        assert.equal(hit!.decoy.category, d.category);
      }
      seenPathSets.push(pathSet);
    }

    // Pairwise overlap across distinct seeds must remain near-zero
    let maxOverlap = 0;
    for (let i = 0; i < seenPathSets.length; i++) {
      for (let j = i + 1; j < seenPathSets.length; j++) {
        let overlap = 0;
        for (const p of seenPathSets[i]!) {
          if (seenPathSets[j]!.has(p)) overlap++;
        }
        if (overlap > maxOverlap) maxOverlap = overlap;
      }
    }
    assert.ok(maxOverlap <= 4, `Unexpectedly high cross-seed path overlap: ${maxOverlap}`);
  });

  it('property: 200 generated labyrinth hops across all 4 grammars verify, reject 1-char mutations, and reject cross-seed', () => {
    const cfgA = makeConfig({ seed: 'hop-prop-seed-alpha-99999999' });
    const cfgB = makeConfig({ seed: 'hop-prop-seed-beta-88888888' });
    const grammarsSeen = new Set<string>();

    for (let i = 0; i < 200; i++) {
      const hop = makeLabyrinthHopUrl(cfgA, `chain-${i}`, (i % 7) + 1);
      const url = new URL(`https://target.test${hop}`);
      assert.equal(isValidLabyrinthHop(cfgA, url), true, `Hop must validate: ${hop}`);
      assert.equal(isValidLabyrinthHop(cfgB, url), false, `Cross-seed hop must fail: ${hop}`);

      if (url.searchParams.has('cursor')) grammarsSeen.add('B');
      else if (/\/[a-z0-9]{6}-[a-z0-9]{10}$/.test(url.pathname)) grammarsSeen.add('C');
      else if (url.pathname.startsWith('/internal/')) grammarsSeen.add('D');
      else grammarsSeen.add('A');

      // Mutate last character of signature and ensure rejection
      const mutated = new URL(url.toString());
      if (mutated.searchParams.has('cursor')) {
        const cur = mutated.searchParams.get('cursor')!;
        const flip = cur[0] === 'a' ? 'b' : 'a';
        mutated.searchParams.set('cursor', flip + cur.slice(1));
      } else {
        const flip = mutated.pathname.endsWith('a') ? 'b' : 'a';
        mutated.pathname = mutated.pathname.slice(0, -1) + flip;
      }
      assert.equal(isValidLabyrinthHop(cfgA, mutated), false, `Mutated hop must fail: ${mutated}`);
    }

    assert.equal(grammarsSeen.size, 4, `Expected all 4 labyrinth grammars, saw: ${[...grammarsSeen].join(',')}`);
  });

  it('property: 100% of synthetic JWTs, PEM keys, gzipped backups, and JSON/YAML decoys parse cleanly across 50 iterations', async () => {
    const rng = createRng('asset-property-invariants-2026');
    for (let i = 0; i < 50; i++) {
      const assets = generateSyntheticAssets(rng, i % 4 === 0 ? 'acme' : undefined, 1767225600000 + i * 1000);
      assert.match(assets.awsAccessKey, /^AKIA[A-Z2-7]{16}$/);
      assert.match(assets.awsSecretKey, /^[A-Za-z0-9+/]{40}$/);

      const jwt = randomValidJwt(rng, assets.domain, 1767225600000);
      const parts = jwt.split('.');
      assert.equal(parts.length, 3);
      const header = JSON.parse(atob(parts[0]!.replace(/-/g, '+').replace(/_/g, '/'))) as { alg: string; typ: string };
      const payload = JSON.parse(atob(parts[1]!.replace(/-/g, '+').replace(/_/g, '/'))) as { sub: string; jti: string };
      assert.equal(header.typ, 'JWT');
      assert.ok(payload.sub.startsWith('usr_') && payload.jti.length === 16);
      const expectedSigLen = header.alg === 'HS256' ? 43 : header.alg === 'ES256' ? 86 : 342;
      assert.equal(parts[2]!.length, expectedSigLen);

      const sshPem = randomOpenSshPrivateKey(rng);
      const sshB64 = sshPem.split('\n').filter((l) => !l.startsWith('-----')).join('');
      assert.equal(sshB64.length % 4, 0);
      assert.ok(atob(sshB64).startsWith('openssh-key-v1\0'));

      const tlsPem = randomTlsPrivateKey(rng);
      const tlsB64 = tlsPem.split('\n').filter((l) => !l.startsWith('-----')).join('');
      assert.equal(tlsB64.length % 4, 0);
      assert.doesNotThrow(() => atob(tlsB64));
    }

    // Verify every decoy in a full catalog renders valid status & valid gzip/JSON payloads
    const cfg = makeConfig({ seed: 'full-catalog-render-seed', decoysPerCategory: 6 });
    const t0 = Date.UTC(2026, 6, 15, 12, 0, 0);
    const engine = new TarpitEngine(cfg);
    const catalog = engine.getCatalog(t0);

    for (const d of catalog.decoys) {
      const method = d.category === 'graphql_internal' ? 'POST' : 'GET';
      const body = method === 'POST' ? JSON.stringify({ query: '{ __schema { queryType { name } } }' }) : undefined;
      const res = await engine.handle(new Request(`https://target.test${d.path}`, { method, body }), {
        nowMs: t0,
        remoteAddress: '198.51.100.12',
      });
      assert.equal(res.matched, true, `Decoy ${d.path} must match`);
      assert.equal(res.response!.status, 200, `Decoy ${d.path} (${method}) must return 200`);

      const ct = res.response!.headers.get('content-type') ?? '';
      if (ct.includes('gzip')) {
        const rawBuf = Buffer.from(await res.response!.arrayBuffer());
        const decompressed = zlib.gunzipSync(rawBuf).toString('utf8');
        if (d.path.endsWith('.json.gz')) {
          assert.doesNotThrow(() => JSON.parse(decompressed));
        } else {
          assert.ok(decompressed.includes('INSERT INTO'));
        }
      } else {
        const text = await res.response!.text();
        assert.ok(text.length > 20, `Decoy ${d.path} body must be non-empty`);
        if (ct.includes('application/json')) {
          assert.doesNotThrow(() => JSON.parse(text), `Invalid JSON on ${d.path}`);
        }
      }
    }
  });

  it('fuzz: survives 250 hostile, malformed, oversized, and exotic HTTP requests with zero 5xx or exceptions', async () => {
    const cfg = makeConfig({
      seed: 'fuzz-hostile-seed-2026',
      trustedProxy: 'xff',
      trustedProxyHops: 1,
      dashboardToken: 'fuzz-secret-dashboard-token',
    });
    const t0 = Date.UTC(2026, 8, 1, 10, 0, 0);
    const engine = new TarpitEngine(cfg);
    const catalog = engine.getCatalog(t0);
    const decoyPaths = catalog.decoys.map((d) => d.path);
    const rng = createRng('fuzz-requests-rng');

    const hostilePaths = [
      '/../../etc/passwd',
      '/%2e%2e/%2e%2e/etc/shadow',
      '//evil.example/admin',
      '/_tarpit/dashboard?token=' + 'A'.repeat(4096),
      '/_tarpit/siem/cef?limit=-999&since=not-a-date',
      '/robots.txt?%00%0a%0d',
      '/' + 'x'.repeat(2048),
      '/unicode/\u202e\u0000/test',
      ...decoyPaths.slice(0, 10),
    ];
    const methods = ['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'];

    for (let i = 0; i < 250; i++) {
      const rawPath = hostilePaths[i % hostilePaths.length]!;
      const method = methods[i % methods.length]!;
      const query = i % 3 === 0 ? `?q=${'Z'.repeat(2500)}&page=${i % 2 === 0 ? '-5' : 'NaN'}` : '';
      const hugeVal = 'X'.repeat(12_000);
      const headers = new Headers({
        'user-agent': i % 2 === 0 ? `FuzzBot/${i} ${'U'.repeat(2000)}` : 'artex-enrich/9.9',
        'x-forwarded-for': i % 4 === 0 ? 'not-an-ip, :::: , 999.999.999.999' : `198.51.100.${(i % 250) + 1}`,
        authorization: i % 5 === 0 ? `Bearer ${hugeVal}` : `Bearer eyJhbGciOiJub25lIn0.invalid.sig`,
        cookie: `sid=${'a'.repeat(8000)}`,
      });
      const body = method === 'POST' || method === 'PUT' ? (i % 2 === 0 ? '{bad json' : 'k=' + 'B'.repeat(8192)) : undefined;

      const res = await engine.handle(
        new Request(`https://target.test${rawPath}${query}`, { method, headers, body }),
        { nowMs: t0 + i * 10, remoteAddress: '10.0.0.1' },
      );

      if (res.matched && res.response) {
        assert.ok(res.response.status < 500, `Hostile fuzz request #${i} produced 5xx: ${res.response.status}`);
        // Drain body to release any stream slots
        await res.response.arrayBuffer();
      }
      if (res.event) {
        assert.ok(res.event.userAgent.length <= 512, 'Event userAgent must be truncated <= 512');
        assert.ok(res.event.path.length <= 512, 'Event path must be truncated <= 512');
        assert.ok(res.event.query.length <= 1024, 'Event query must be truncated <= 1024');
      }
    }

    // Confirm keyedTag stays well-formed across edge inputs
    assert.equal(keyedTag('', '', 10).length, 10);
    assert.equal(keyedTag('s'.repeat(1000), 'v'.repeat(1000), 12).length, 12);
  });
});
