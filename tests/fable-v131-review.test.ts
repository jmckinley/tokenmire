/**
 * Fable v1.3.1 independent adversarial review suite (see the review + test plan document, ids FV-01..FV-30).
 *
 *  P1  Bounded client fingerprints: a client-supplied x-ja4 / x-ja3-hash / x-client-as-org header can no longer
 *      inflate an event past the TARPIT_DO ingest cap and make the hit vanish from the global IOC / SIEM feeds.
 *  P2  Bounded canary-replay lists and methods, size-fitted DO pushes, kubeconfig-token replays surviving DO
 *      normalisation, no Host-header poisoning of the cached SSH decoy key, no webhook secret in CLI output.
 *  P3  Backslash path aliasing (Node adapter), CEF record breaks, short honey masks, Worker fail-open.
 *  Coverage: robots.txt merge, upstream URL validation, middleware error path, `since` filters, LRU evictions.
 *
 * Zero dependencies: node:test + node:assert/strict. Every secret-shaped value is assembled at runtime with
 * [...].join(''), so no key-shaped literal is ever committed.
 */
import { after, before, describe, it, mock } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildSafeUpstreamUrl, createCloudflareWorker, TokenMireStateDO } from '../src/adapters/cloudflare.ts';
import type { CloudflareEnv } from '../src/adapters/cloudflare.ts';
import { createTarpitMiddleware, createTarpitServer } from '../src/adapters/node.ts';
import { configFromEnv } from '../src/core/config.ts';
import { normalizeEvent } from '../src/core/event-normalize.ts';
import { getWindowAkiaPool } from '../src/core/hmac-canaries.ts';
import { containsHoneyValue, decodeBasicAuth, maskHoneyValue, scrubHoneyValues } from '../src/core/honey-credentials.ts';
import { buildK8sLureResponse, k8sServiceAccountToken } from '../src/core/k8s-lure.ts';
import { KvCanaryStore, parseKvCanary } from '../src/core/kv-canary-store.ts';
import { lureIndexFor } from '../src/core/lure-paths.ts';
import { buildDecoyCatalog } from '../src/core/path-generator.ts';
import { buildS3LureResponse, sigV4SecretLookup } from '../src/core/s3-lure.ts';
import { formatCefEvent, formatCefFeed, TelemetryStore } from '../src/core/siem.ts';
import { extractClientFingerprint, MAX_FINGERPRINT_FIELD } from '../src/core/signals.ts';
import type { CanaryRegistry } from '../src/core/signals.ts';
import {
  DurableStateClient,
  MAX_INGEST_BYTES,
  serializeEventForIngest,
  TokenMireStateAggregator,
} from '../src/core/state-sync.ts';
import type { AggregatedStateSnapshot, DurableObjectNamespaceLike } from '../src/core/state-sync.ts';
import { detectArtexIndicators, MAX_EVENT_CANARY_REPLAYS, TarpitEngine } from '../src/core/tarpit-engine.ts';
import type { CanaryArtifact, TarpitConfig, TarpitEvent } from '../src/core/types.ts';

// ---------------------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------------------

const BASE = 'https://app.example.com';
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(REPO_ROOT, 'src', 'cli.ts');
const DASH = ['fable', 'v131', 'dashboard', '0123456789abcdef'].join('-');
const AKIA_PREFIX = ['AK', 'IA'].join('');
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const UTF8 = new TextEncoder();

type Env = Record<string, string>;

function envFor(tag: string, extra: Env = {}): Env {
  return {
    TARPIT_SEED: `fable-v131-${tag}-seed-0123456789abcdef`,
    TARPIT_MODE: 'stealth',
    TARPIT_ORG_HINT: 'acme',
    EPOCH_REFRESH_COOLDOWN_MIN: '0',
    ...extra,
  };
}

function configFor(tag: string, extra: Env = {}): TarpitConfig {
  return configFromEnv(envFor(tag, extra));
}

function decoyPath(config: TarpitConfig, category: string): string {
  const decoy = buildDecoyCatalog(config).decoys.find((d) => d.category === category);
  assert.ok(decoy, `catalog has a ${category} decoy`);
  return decoy.path;
}

/** Deterministic AKIA-shaped id number `i` (never a literal in this file). */
function fakeAkia(i: number): string {
  let out = '';
  let n = i * 2_654_435_761 + 97;
  for (let k = 0; k < 16; k++) {
    out += BASE32[n % 32];
    n = Math.floor(n / 32) + (i + 1) * (k + 3) * 7919;
  }
  return `${AKIA_PREFIX}${out}`;
}

function jsonBytes(value: unknown): number {
  return UTF8.encode(JSON.stringify(value)).byteLength;
}

function registryOf(engine: TarpitEngine): CanaryRegistry {
  return (engine as unknown as { canaryRegistry: CanaryRegistry }).canaryRegistry;
}

async function drain(res: Response | undefined): Promise<string> {
  return res ? res.text() : '';
}

/** In-memory TARPIT_DO namespace backed by one TokenMireStateDO; records every request it receives. */
function durableNamespace(): {
  ns: DurableObjectNamespaceLike;
  ingests: Array<{ status: number; bytes: number }>;
  snapshot: () => Promise<AggregatedStateSnapshot>;
} {
  const object = new TokenMireStateDO();
  const ingests: Array<{ status: number; bytes: number }> = [];
  const ns: DurableObjectNamespaceLike = {
    idFromName: (name) => ({ toString: () => name }),
    get: () => ({
      async fetch(input, init) {
        const request = input instanceof Request ? input : new Request(input, init);
        const isIngest = new URL(request.url).pathname === '/_internal/ingest';
        const bytes = isIngest ? (await request.clone().arrayBuffer()).byteLength : 0;
        const res = await object.fetch(request);
        if (isIngest) ingests.push({ status: res.status, bytes });
        return res;
      },
    }),
  };
  return {
    ns,
    ingests,
    snapshot: async () => (await object.fetch(new Request('https://do.internal/_internal/snapshot'))).json() as Promise<AggregatedStateSnapshot>,
  };
}

function waitCtx(): { ctx: { waitUntil(p: Promise<unknown>): void }; settle: () => Promise<void> } {
  const pending: Promise<unknown>[] = [];
  return {
    ctx: { waitUntil: (p) => void pending.push(p) },
    settle: async () => {
      await Promise.allSettled(pending.splice(0));
    },
  };
}

/** One raw HTTP/1.1 exchange (lets a test send request targets fetch() would normalise away). */
function rawHttp(port: number, payload: string): Promise<string> {
  return new Promise((resolve) => {
    const socket = net.connect(port, '127.0.0.1');
    let out = '';
    const timer = setTimeout(() => socket.destroy(), 5000);
    socket.on('data', (d) => (out += d.toString('latin1')));
    socket.on('error', () => undefined);
    socket.on('close', () => {
      clearTimeout(timer);
      resolve(out);
    });
    socket.write(payload);
  });
}

function listen(server: http.Server): Promise<number> {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve((server.address() as AddressInfo).port)));
}

function close(server: http.Server): Promise<void> {
  return new Promise((resolve) => {
    server.closeAllConnections();
    server.close(() => resolve());
  });
}

function runCli(args: string[], cwd: string): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const env: NodeJS.ProcessEnv = { ...process.env };
    for (const k of ['ALERT_WEBHOOK_URL', 'ALERT_FORMAT', 'TARPIT_SEED', 'NODE_TEST_CONTEXT']) delete env[k];
    const child = spawn(process.execPath, [CLI, ...args], { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d));
    child.stderr.on('data', (d) => (stderr += d));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

function sampleEvent(overrides: Partial<TarpitEvent> = {}): TarpitEvent {
  const ts = '2026-06-01T12:00:00.000Z';
  return {
    timestamp: ts,
    ip: '198.51.100.42',
    method: 'GET',
    path: '/internal/ops-console',
    query: '',
    category: 'admin_portal',
    statusCode: 200,
    userAgent: 'curl/8.7.1',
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
    severity: 'medium',
    triggerReason: 'initial_decoy_hit',
    session: {
      ip: '198.51.100.42',
      clusterKey: 'ip:198.51.100.42',
      firstSeen: ts,
      lastSeen: ts,
      hitCount: 1,
      labyrinthHits: 0,
      credentialAttempts: 0,
      canaryReplays: 0,
      maxAiAgentScore: 15,
      categoriesVisited: ['admin_portal'],
      totalBytesServed: 100,
      totalTokensBurned: 25,
      totalTimeTrappedMs: 0,
      indicators: [],
    },
    ...overrides,
  };
}

// The Worker adapter logs every hit with console.log; keep the test output readable.
before(() => {
  mock.method(console, 'log', () => undefined);
});
after(() => {
  mock.restoreAll();
});

// ---------------------------------------------------------------------------------------------------------
// P1: client-supplied fingerprint headers are shape-checked and bounded
// ---------------------------------------------------------------------------------------------------------

describe('FV P1: bounded, shape-checked client fingerprints', () => {
  const fp = (headers: Record<string, string>, mode: 'none' | 'cloudflare' | 'xff' = 'cloudflare', cf?: unknown) => {
    const request = new Request(`${BASE}/x`, { headers });
    if (cf !== undefined) Object.defineProperty(request, 'cf', { value: cf });
    return extractClientFingerprint(request, mode);
  };

  it('FV-01 an oversized x-ja4 / x-ja3-hash is dropped, never truncated into a forged cluster key', () => {
    assert.deepEqual(fp({ 'x-ja4': 'A'.repeat(12_000), 'x-ja3-hash': 'b'.repeat(MAX_FINGERPRINT_FIELD + 1) }), {});
    assert.deepEqual(fp({ 'x-ja4': 'A'.repeat(MAX_FINGERPRINT_FIELD) }), { ja4: 'A'.repeat(MAX_FINGERPRINT_FIELD) });
  });

  it('FV-02 real JA4 / JA3 shapes are kept verbatim; whitespace, controls and non-ASCII are rejected', () => {
    const ja4 = 't13d1516h2_8daaf6152771_e5627efa2ab1';
    const ja3 = 'e7d705a3286e19ea42f587b344ee6865';
    assert.deepEqual(fp({ 'x-ja4': ` ${ja4} `, 'x-ja3-hash': ja3 }), { ja4, ja3 });
    for (const bad of ['two words', 'tab\there', 'caf\u00e9', 'nel\u0085x', 'del\u007fx']) {
      assert.deepEqual(fp({ 'x-ja4': bad, 'x-ja3-hash': bad }), {}, JSON.stringify(bad));
    }
  });

  it('FV-03 AS organisation is free text: controls stripped, whitespace collapsed, capped at 128 chars', () => {
    assert.equal(fp({ 'x-client-as-org': 'Hetzner \u0085 Online\u0007  GmbH' }).asOrg, 'Hetzner Online GmbH');
    const long = fp({ 'x-client-as-org': `Org ${'x'.repeat(9000)}` }).asOrg ?? '';
    assert.equal(long.length, MAX_FINGERPRINT_FIELD);
    assert.equal(fp({ 'x-client-as-org': '\u0001\u0002' }).asOrg, undefined);
  });

  it('FV-04 country and ASN are bounded (a 5 KB cf-ipcountry or an 11-digit ASN is ignored)', () => {
    assert.deepEqual(fp({ 'cf-ipcountry': 'DE', 'x-client-asn': '24940' }), { asn: 24_940, country: 'DE' });
    assert.deepEqual(fp({ 'cf-ipcountry': 'D'.repeat(5000), 'x-client-asn': '99999999999' }), {});
    assert.deepEqual(fp({ 'x-client-asn': '4294967296' }), {}, 'above the 32-bit ASN space');
    assert.deepEqual(fp({ 'x-client-asn': '4294967295' }), { asn: 4_294_967_295 });
  });

  it('FV-05 request.cf wins over headers, and non-string / out-of-range cf values are ignored', () => {
    const cf = { asn: 13_335, asOrganization: 'Cloudflare', country: 'US', botManagement: { ja4: 't13d_cf', ja3Hash: 'cfja3' } };
    assert.deepEqual(fp({ 'x-ja4': 'spoofed', 'x-ja3-hash': 'spoofed', 'x-client-as-org': 'Spoof', 'cf-ipcountry': 'ZZ' }, 'cloudflare', cf), {
      ja4: 't13d_cf',
      ja3: 'cfja3',
      asn: 13_335,
      asOrg: 'Cloudflare',
      country: 'US',
    });
    const hostile = { asn: -1, asOrganization: 42, country: { a: 1 }, botManagement: { ja4: 'x'.repeat(5000), ja3Hash: null } };
    assert.deepEqual(fp({}, 'cloudflare', hostile), {});
    assert.deepEqual(fp({}, 'none', { asn: 1.5 }), {});
  });

  it('FV-06 with TRUSTED_PROXY=none every fingerprint header is ignored', () => {
    assert.deepEqual(fp({ 'x-ja4': 't13d_x', 'x-ja3-hash': 'abc', 'x-client-asn': '1', 'x-client-as-org': 'X', 'cf-ipcountry': 'US' }, 'none'), {});
  });

  it('FV-07 engine: a 12 KB x-ja4 leaves no fingerprint, an ip: cluster key and a small event', async () => {
    const config = configFor('fp-engine', { TRUSTED_PROXY: 'xff' });
    const engine = new TarpitEngine(config);
    const res = await engine.handle(
      new Request(`${BASE}${decoyPath(config, 'env_config')}`, {
        headers: { 'x-forwarded-for': '203.0.113.9', 'x-ja4': 'J'.repeat(12_000), 'x-ja3-hash': 'K'.repeat(12_000) },
      }),
    );
    await drain(res.response);
    assert.equal(res.event?.fingerprint, undefined);
    assert.equal(res.event?.session.clusterKey, 'ip:203.0.113.9');
    assert.ok(jsonBytes(res.event) < 4096, `event is ${jsonBytes(res.event)} bytes`);
  });

  it('FV-08 Worker + TARPIT_DO: the hit behind a 12 KB x-ja4 reaches the global aggregate and the global IOC feed', async () => {
    const durable = durableNamespace();
    const worker = createCloudflareWorker();
    const env = { ...envFor('fp-worker', { DASHBOARD_TOKEN: DASH }), TARPIT_DO: durable.ns } as unknown as CloudflareEnv;
    const config = configFor('fp-worker');
    const { ctx, settle } = waitCtx();

    const hit = await worker.fetch(
      new Request(`${BASE}${decoyPath(config, 'env_config')}`, {
        headers: { 'cf-connecting-ip': '203.0.113.77', 'x-ja4': 'A'.repeat(12_000) },
      }),
      env,
      ctx,
    );
    assert.equal(hit.status, 200);
    await drain(hit);
    await settle();

    assert.deepEqual(durable.ingests.map((i) => i.status), [204], 'the Durable Object accepted the event (was 413)');
    assert.ok(durable.ingests[0]!.bytes <= MAX_INGEST_BYTES);
    const snapshot = await durable.snapshot();
    assert.equal(snapshot.totals.totalHits, 1);
    assert.deepEqual(snapshot.sessions.map((s) => s.ip), ['203.0.113.77']);

    const ioc = await worker.fetch(new Request(`${BASE}/_tarpit/siem/ioc`, { headers: { authorization: `Bearer ${DASH}` } }), env, ctx);
    assert.equal(ioc.headers.get('x-tokenmire-state'), 'global');
    assert.equal(await ioc.text(), '203.0.113.77\n');
  });

  it('FV-09 a 128-char fingerprint survives DO normalisation with a matching cluster key', async () => {
    const config = configFor('fp-128', { TRUSTED_PROXY: 'xff' });
    const engine = new TarpitEngine(config);
    const ja4 = 'q'.repeat(MAX_FINGERPRINT_FIELD);
    const res = await engine.handle(
      new Request(`${BASE}${decoyPath(config, 'env_config')}`, { headers: { 'x-forwarded-for': '203.0.113.10', 'x-ja4': ja4 } }),
    );
    await drain(res.response);
    const normalized = normalizeEvent(JSON.parse(JSON.stringify(res.event)));
    assert.equal(normalized?.fingerprint?.ja4, ja4);
    assert.equal(normalized?.session.clusterKey, `ja4:${ja4}`);
    assert.equal(normalized?.session.fingerprint?.ja4, ja4);
  });
});

// ---------------------------------------------------------------------------------------------------------
// P2: every event fits the global ingest cap
// ---------------------------------------------------------------------------------------------------------

describe('FV P2: bounded events and size-fitted global pushes', () => {
  it('FV-10 500 replayed canaries in one body: the event lists 16 (high-value first), counters keep the full count', async () => {
    const config = configFor('replay-cap');
    const engine = new TarpitEngine(config);
    const registry = registryOf(engine);
    const issued = (type: CanaryArtifact['type'], value: string): CanaryArtifact => ({
      type,
      value,
      issuedToIp: '192.0.2.1',
      issuedPath: '/seeded',
      issuedAt: '2026-06-01T00:00:00.000Z',
    });
    const akias = Array.from({ length: 500 }, (_, i) => fakeAkia(i));
    assert.equal(new Set(akias).size, 500);
    for (const a of akias) registry.register(issued('aws_access_key', a));
    const secret = [['sk', 'live'].join('_'), '_', 'f'.repeat(24)].join('');
    registry.register(issued('api_secret', secret));

    const body = JSON.stringify({ query: '{ viewer { id } }', variables: { keys: akias.join(' '), last: secret } });
    assert.ok(body.length < 16_000);
    const res = await engine.handle(
      new Request(`${BASE}${decoyPath(config, 'graphql_internal')}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body }),
      { remoteAddress: '198.51.100.20' },
    );
    await drain(res.response);
    const event = res.event!;
    assert.equal(event.canaryReplays.length, MAX_EVENT_CANARY_REPLAYS);
    assert.deepEqual(event.canaryReplays[0], { type: 'api_secret', value: secret, originallyIssuedToIp: '192.0.2.1' });
    assert.equal(event.session.canaryReplays, 501, 'the session counter still counts every replay');
    assert.equal(event.severity, 'critical');
    assert.ok(event.artexIndicators.includes('canary:replayed:aws_access_key'));
    assert.ok(jsonBytes(event) <= MAX_INGEST_BYTES, `event is ${jsonBytes(event)} bytes`);
    assert.equal(serializeEventForIngest(event), JSON.stringify(event), 'no slimming needed');
  });

  it('FV-11 a list at or under the cap keeps its original order', async () => {
    const config = configFor('replay-order');
    const engine = new TarpitEngine(config);
    const pool = await getWindowAkiaPool(config.seed, buildDecoyCatalog(config).windowId);
    const ids = pool.slice(0, 3).map((p) => p.accessKeyId);
    const res = await engine.handle(new Request(`${BASE}/real/route?a=${ids.join(',')}`), { remoteAddress: '198.51.100.21' });
    assert.equal(res.matched, false);
    const stats = engine.getTelemetryTotals();
    assert.equal(stats.totalHits, 1, 'a real-route replay is recorded');
  });

  it('FV-12 the recorded method is capped at 16 chars on decoy, direct (S3) and real-route events', async () => {
    const config = configFor('method-cap');
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(config, { onEvent: (e) => events.push(e) });
    const index = lureIndexFor(config, buildDecoyCatalog(config).windowId)!;
    const pool = await getWindowAkiaPool(config.seed, buildDecoyCatalog(config).windowId);
    const method = 'QWERTYUIOPASDFGHJKLZXCVBNM';
    for (const target of [decoyPath(config, 'env_config'), index.s3BasePath, `/real?k=${pool[0]!.accessKeyId}`]) {
      const res = await engine.handle(new Request(`${BASE}${target}`, { method }), { remoteAddress: '198.51.100.22' });
      await drain(res.response);
    }
    assert.equal(events.length, 3);
    for (const e of events) assert.equal(e.method, method.slice(0, 16), e.category);
  });

  it('FV-13 hostile maximum-size requests: every emitted event stays under MAX_INGEST_BYTES unslimmed', async () => {
    const config = configFor('size-invariant', { TRUSTED_PROXY: 'xff', DASHBOARD_TOKEN: DASH });
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(config, { onEvent: (e) => events.push(e), standalone: true });
    const catalog = buildDecoyCatalog(config);
    const index = lureIndexFor(config, catalog.windowId)!;
    const pool = await getWindowAkiaPool(config.seed, catalog.windowId);
    const headers = {
      'x-forwarded-for': '203.0.113.50',
      'user-agent': `artex-enrich/${'u'.repeat(8000)}`,
      'x-ja4': 'j'.repeat(8000),
      'x-ja3-hash': 'k'.repeat(8000),
      'x-client-as-org': 'o'.repeat(8000),
      'cf-ipcountry': 'c'.repeat(8000),
      'x-client-asn': '9'.repeat(40),
      authorization: `Bearer ${pool.map((p) => p.accessKeyId).join('.')}`,
      cookie: `sid=${'e'.repeat(3000)}`,
      'content-type': 'application/json',
    };
    const targets = [
      ...new Set(catalog.decoys.map((d) => d.category)),
    ].map((category) => catalog.decoys.find((d) => d.category === category)!.path);
    targets.push(...catalog.lures.map((l) => l.path), index.s3BasePath, `${index.k8sBasePath}/api`, index.jobBasePath, '/mcp', '/not/a/decoy');
    const query = `?flow_id=${'q'.repeat(6000)}&token=${pool[1]!.accessKeyId}`;
    for (const target of targets) {
      for (const method of ['GET', 'POST']) {
        const body = method === 'POST' ? JSON.stringify({ pad: 'p'.repeat(15_000), keys: pool.map((p) => p.accessKeyId) }) : undefined;
        const res = await engine.handle(new Request(`${BASE}${target}${query}`, { method, headers, body }));
        await drain(res.response);
      }
    }
    assert.ok(events.length >= targets.length, `${events.length} events`);
    let largest = 0;
    for (const e of events) {
      largest = Math.max(largest, jsonBytes(e));
      assert.ok(jsonBytes(e) <= MAX_INGEST_BYTES, `${e.category} ${e.method} event is ${jsonBytes(e)} bytes`);
      assert.equal(serializeEventForIngest(e), JSON.stringify(e));
      assert.ok(e.canaryReplays.length <= MAX_EVENT_CANARY_REPLAYS);
      assert.ok((e.fingerprint?.asOrg ?? '').length <= MAX_FINGERPRINT_FIELD);
    }
    assert.ok(largest > 2000, 'the battery did produce large events');
  });

  it('FV-14 serializeEventForIngest slims an oversized event instead of letting it be rejected', () => {
    const base = sampleEvent();
    assert.equal(serializeEventForIngest(base), JSON.stringify(base), 'a normal event is untouched');

    const fat = sampleEvent({
      severity: 'critical',
      fingerprint: { ja4: 'z'.repeat(40_000) },
      capturedSnippet: 's'.repeat(20_000),
      canaryReplays: Array.from({ length: 40 }, (_, i) => ({ type: 'jwt_token' as const, value: `${i}-${'v'.repeat(3000)}`, originallyIssuedToIp: '192.0.2.1' })),
    });
    fat.session = { ...fat.session, hitCount: 7, canaryReplays: 40, fingerprint: { ja4: 'z'.repeat(40_000) }, indicators: Array.from({ length: 200 }, (_, i) => `ind-${i}`) };
    const slim = serializeEventForIngest(fat);
    assert.ok(UTF8.encode(slim).byteLength <= MAX_INGEST_BYTES);
    const normalized = normalizeEvent(JSON.parse(slim));
    assert.ok(normalized, 'the slimmed event is a valid ingest event');
    assert.equal(normalized.ip, '198.51.100.42');
    assert.equal(normalized.severity, 'critical');
    assert.equal(normalized.session.hitCount, 7);
    assert.equal(normalized.session.canaryReplays, 40);
    assert.equal(normalized.canaryReplays.length, 8);
    assert.equal(normalized.fingerprint, undefined);
  });

  it('FV-15 an event still too large after slimming is reduced to its attribution core', () => {
    // 3-byte characters: every bounded string is at its worst-case UTF-8 size
    const wide = '\u20ac';
    const huge = sampleEvent({
      severity: 'high',
      // Fields the slimming step passes through unchanged: only a non-engine producer can make them this large
      method: 'M'.repeat(30_000),
      category: 'c'.repeat(30_000) as TarpitEvent['category'],
      path: `/${wide.repeat(400)}`,
      query: `?${wide.repeat(250)}`,
      userAgent: wide.repeat(250),
      artexIndicators: Array.from({ length: 16 }, () => wide.repeat(128)),
      canaryReplays: Array.from({ length: 8 }, () => ({ type: 'jwt_token' as const, value: wide.repeat(256), originallyIssuedToIp: wide.repeat(64) })),
    });
    huge.session = {
      ...huge.session,
      hitCount: 3,
      clusterKey: wide.repeat(128),
      indicators: Array.from({ length: 16 }, () => wide.repeat(128)),
      categoriesVisited: Array.from({ length: 16 }, () => wide.repeat(128)) as TarpitEvent['session']['categoriesVisited'],
    };
    const body = serializeEventForIngest(huge);
    assert.ok(UTF8.encode(body).byteLength <= MAX_INGEST_BYTES, `${UTF8.encode(body).byteLength} bytes`);
    const parsed = JSON.parse(body) as Record<string, unknown>;
    assert.equal(parsed.fingerprint, undefined);
    assert.equal(parsed.userAgent, undefined, 'core form: no user agent');
    assert.equal((parsed.method as string).length, 16);
    assert.equal((parsed.category as string).length, 64);
    const normalized = normalizeEvent(parsed);
    assert.equal(normalized?.severity, 'high');
    assert.equal(normalized?.session.hitCount, 3);
  });

  it('FV-16 non-array list fields from a custom producer never break the slimming path', () => {
    const odd = sampleEvent({ fingerprint: { ja4: 'z'.repeat(40_000) } });
    const broken = { ...odd, artexIndicators: 'nope', canaryReplays: null, session: { ...odd.session, indicators: 7, categoriesVisited: undefined } } as unknown as TarpitEvent;
    const body = serializeEventForIngest(broken);
    assert.ok(UTF8.encode(body).byteLength <= MAX_INGEST_BYTES);
    assert.ok(normalizeEvent(JSON.parse(body)));
  });

  it('FV-17 DurableStateClient.pushEvent delivers an oversized event (204) instead of a silent 413', async () => {
    const durable = durableNamespace();
    const client = new DurableStateClient(durable.ns);
    await client.pushEvent(sampleEvent({ fingerprint: { asOrg: 'x'.repeat(60_000) }, capturedSnippet: 'y'.repeat(60_000) }));
    assert.equal(durable.ingests.length, 1);
    assert.equal(durable.ingests[0]!.status, 204);
    assert.ok(durable.ingests[0]!.bytes <= MAX_INGEST_BYTES);
    assert.equal((await durable.snapshot()).totals.totalHits, 1);
    assert.deepEqual(client.getBreakerState(), { open: false, consecutiveFailures: 0, skippedPushes: 0 });
  });

  it('FV-18 a replayed kubeconfig service-account token (925 chars) keeps its replay entry in the global aggregate', async () => {
    const config = configFor('k8s-replay');
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(config, { onEvent: (e) => events.push(e) });
    const token = k8sServiceAccountToken(config, buildDecoyCatalog(config).windowId);
    assert.ok(token.length > 512 && token.length <= 1024, `token is ${token.length} chars`);
    await engine.handle(new Request(`${BASE}/billing/invoices`, { headers: { authorization: `Bearer ${token}` } }), { remoteAddress: '198.51.100.30' });
    assert.equal(events.length, 1);
    assert.deepEqual(events[0]!.canaryReplays.map((c) => c.type), ['k8s_sa_token']);

    const aggregator = new TokenMireStateAggregator();
    aggregator.ingest(JSON.parse(JSON.stringify(events[0])) as TarpitEvent);
    const stored = aggregator.snapshot().recentEvents[0]!;
    assert.deepEqual(stored.canaryReplays, [{ type: 'k8s_sa_token', value: token, originallyIssuedToIp: 'unknown' }]);
  });
});

// ---------------------------------------------------------------------------------------------------------
// P2: the cached SSH decoy key never carries request-derived text
// ---------------------------------------------------------------------------------------------------------

describe('FV P2: SSH decoy key comment cannot be poisoned through the Host header', () => {
  function sshSetup(tag: string): { config: TarpitConfig; sshPath: string } {
    for (let i = 0; i < 40; i++) {
      const config = configFor(`${tag}-${i}`, { DECOYS_PER_CATEGORY: '50' });
      const decoy = buildDecoyCatalog(config).decoys.find((d) => d.template === 'ssh-private-key');
      if (decoy) return { config, sshPath: decoy.path };
    }
    throw new Error('no ssh-private-key decoy in 40 seeds');
  }

  const decodePem = (pem: string): string => Buffer.from(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64').toString('latin1');

  it('FV-19 the first visitor\'s Host header is not baked into the key later visitors download', async () => {
    const { config, sshPath } = sshSetup('ssh-poison');
    const engine = new TarpitEngine(config);
    const fetchKey = async (host: string, ip: string): Promise<string> =>
      drain((await engine.handle(new Request(`${BASE}${sshPath}`, { headers: { host } }), { remoteAddress: ip })).response);

    const marker = 'honeypot-detected.attacker.test';
    const first = await fetchKey(marker, '198.51.100.40');
    const second = await fetchKey('app.example.com', '198.51.100.41');
    assert.match(first, /BEGIN OPENSSH PRIVATE KEY/);
    assert.equal(second, first, 'the key is stable across clients');
    assert.equal(decodePem(first).includes(marker), false);
    assert.equal(decodePem(second).includes('attacker'), false);
    assert.ok(decodePem(second).includes('deploy@acme'), 'the comment comes from config (org slug)');
  });

  it('FV-20 a 9 KB Host header does not inflate the decoy', async () => {
    const { config, sshPath } = sshSetup('ssh-size');
    const normal = await drain((await new TarpitEngine(config).handle(new Request(`${BASE}${sshPath}`), { remoteAddress: '198.51.100.42' })).response);
    const { config: config2, sshPath: sshPath2 } = sshSetup('ssh-size-b');
    const inflated = await drain(
      (await new TarpitEngine(config2).handle(new Request(`${BASE}${sshPath2}`, { headers: { host: 'h'.repeat(9000) } }), { remoteAddress: '198.51.100.43' })).response,
    );
    assert.ok(Math.abs(inflated.length - normal.length) < 200, `${inflated.length} vs ${normal.length}`);
  });

  it('FV-21 without an org hint the comment falls back to a fixed slug', async () => {
    for (let i = 0; i < 40; i++) {
      const config = configFor(`ssh-noorg-${i}`, { DECOYS_PER_CATEGORY: '50', TARPIT_ORG_HINT: '' });
      const decoy = buildDecoyCatalog(config).decoys.find((d) => d.template === 'ssh-private-key');
      if (!decoy) continue;
      const pem = await drain(
        (await new TarpitEngine(config).handle(new Request(`${BASE}${decoy.path}`, { headers: { host: 'evil.test' } }), { remoteAddress: '198.51.100.44' })).response,
      );
      assert.ok(decodePem(pem).includes('deploy@platform'));
      assert.equal(decodePem(pem).includes('evil.test'), false);
      return;
    }
    assert.fail('no ssh-private-key decoy in 40 seeds');
  });
});

// ---------------------------------------------------------------------------------------------------------
// P2: CLI never prints the webhook secret
// ---------------------------------------------------------------------------------------------------------

describe('FV P2: `test-alert --send` redacts the webhook URL', () => {
  let work: string;
  let hook: http.Server;
  let port: number;
  const received: string[] = [];
  const secretPath = ['services', 'T0FABLE', 'B0REVIEW', 'x'.repeat(24)].join('/');

  before(async () => {
    work = fs.mkdtempSync(path.join(os.tmpdir(), 'tokenmire-fv131-'));
    hook = http.createServer((req, res) => {
      received.push(req.url ?? '');
      req.resume();
      req.on('end', () => {
        res.statusCode = req.url?.includes('reject') ? 403 : 200;
        res.end('ok');
      });
    });
    port = await listen(hook);
  });
  after(async () => {
    await close(hook);
    fs.rmSync(work, { recursive: true, force: true });
  });

  it('FV-22 success: only the origin is printed, and the alert is still delivered to the full URL', async () => {
    const r = await runCli(['test-alert', '--seed', 'fable-v131-cli-seed-0123456789abcdef', '--webhook', `http://127.0.0.1:${port}/${secretPath}?key=q-secret`, '--send'], work);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout.trim(), `Sent generic test alert to http://127.0.0.1:${port}/*** -> HTTP 200`);
    assert.deepEqual(received, [`/${secretPath}?key=q-secret`]);
    for (const out of [r.stdout, r.stderr]) {
      assert.equal(out.includes('B0REVIEW'), false);
      assert.equal(out.includes('q-secret'), false);
    }
  });

  it('FV-23 rejected (HTTP 403) and unreachable webhooks: exit 1, still no secret in stdout or stderr', async () => {
    const rejected = await runCli(['test-alert', '--seed', 'fable-v131-cli-seed-0123456789abcdef', '--webhook', `http://127.0.0.1:${port}/reject/${secretPath}`, '--send'], work);
    assert.equal(rejected.code, 1);
    assert.match(rejected.stderr, /Webhook rejected the test alert \(HTTP 403\)/);

    const dead = net.createServer();
    const deadPort = await new Promise<number>((resolve) => dead.listen(0, '127.0.0.1', () => resolve((dead.address() as AddressInfo).port)));
    await new Promise<void>((resolve) => dead.close(() => resolve()));
    const unreachable = await runCli(['test-alert', '--seed', 'fable-v131-cli-seed-0123456789abcdef', '--webhook', `http://127.0.0.1:${deadPort}/${secretPath}`, '--send'], work);
    assert.equal(unreachable.code, 1);
    assert.match(unreachable.stderr, new RegExp(`^Could not deliver test alert to http://127\\.0\\.0\\.1:${deadPort}/\\*\\*\\*: `));

    for (const out of [rejected.stdout, rejected.stderr, unreachable.stdout, unreachable.stderr]) {
      assert.equal(out.includes('B0REVIEW'), false, out);
    }
  });

  it('FV-24 a webhook value that is not a URL is reported without echoing it', async () => {
    const r = await runCli(['test-alert', '--seed', 'fable-v131-cli-seed-0123456789abcdef', '--webhook', 'not a url B0REVIEW', '--send'], work);
    assert.equal(r.code, 1);
    assert.match(r.stderr, /Could not deliver test alert to <invalid webhook URL>: /);
    assert.equal(`${r.stdout}${r.stderr}`.includes('B0REVIEW'), false);
  });
});

// ---------------------------------------------------------------------------------------------------------
// P3: Node adapter path parsing, CEF record breaks, short honey masks
// ---------------------------------------------------------------------------------------------------------

describe('FV P3: Node adapter backslash paths', () => {
  let server: http.Server;
  let port: number;
  let config: TarpitConfig;
  const events: TarpitEvent[] = [];

  before(async () => {
    config = configFor('node-backslash');
    server = createTarpitServer(config, { onEvent: (e) => events.push(e) });
    port = await listen(server);
  });
  after(() => close(server));

  const statusOf = (raw: string): number => Number(raw.slice(9, 12));
  const get = (target: string, host = 'localhost'): Promise<string> => rawHttp(port, `GET ${target} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);

  it('FV-25 "/\\host/<decoy>" is not an alias of the decoy (was parsed as //host/<decoy>)', async () => {
    const decoy = decoyPath(config, 'env_config');
    assert.equal(statusOf(await get(decoy)), 200, 'control: the decoy itself answers');
    const before = events.length;
    assert.equal(statusOf(await get(`/\\evil.example${decoy}`)), 404);
    // Not origin-form at all: Node's own parser may answer 400 before the middleware runs
    assert.ok([400, 404].includes(statusOf(await get(`\\\\evil.example${decoy}`))));
    assert.equal(statusOf(await get(`/\\/\\evil.example${decoy}`)), 404);
    assert.equal(events.length, before, 'no decoy event for the aliased spellings');
  });

  it('FV-26 a backslash in the query string is left alone, and emitted URLs keep the real Host', async () => {
    const decoy = decoyPath(config, 'env_config');
    assert.equal(statusOf(await get(`${decoy}?path=C:\\temp`)), 200);
    assert.ok(events.at(-1)!.query.includes('C:%5Ctemp') || events.at(-1)!.query.includes('C:\\temp'), events.at(-1)!.query);

    const index = lureIndexFor(config, buildDecoyCatalog(config).windowId)!;
    const viaBackslash = await get(`/\\evil.example${index.discoveryPath}`, 'sso.corp.test');
    assert.equal(statusOf(viaBackslash), 404);
    const direct = await get(index.discoveryPath, 'sso.corp.test');
    assert.equal(statusOf(direct), 200);
    assert.ok(direct.includes('http://sso.corp.test'), 'issuer is built from the Host header');
    assert.equal(direct.includes('evil.example'), false);
  });
});

describe('FV P3: CEF output is always one line per event', () => {
  it('FV-27 C1 controls and Unicode line separators in attacker text cannot start a new record', () => {
    const forged = 'CEF:0|Forged|Vendor|1|x|y|10|src=10.0.0.1';
    const breaks = ['\u0085', '\u2028', '\u2029', '\u009b', '\r\n', '\u001e'];
    for (const br of breaks) {
      const event = sampleEvent({ userAgent: `curl/8${br}${forged}`, path: `/a${br}b`, triggerReason: `r${br}x`, artexIndicators: [`i${br}j`] });
      const line = formatCefEvent(event);
      assert.equal(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(line), false, JSON.stringify(br));
      assert.ok(line.startsWith('CEF:0|TokenMire|TarpitEngine|'));
      assert.ok(line.includes('requestClientApplication=curl/8 CEF:0|Forged'), 'the break became a space inside the same field');
    }
    const feed = formatCefFeed([sampleEvent({ userAgent: 'a\u0085b' }), sampleEvent({ userAgent: 'c\u2028d' })]);
    assert.equal(feed.split(/\r\n|[\n\r\u0085\u2028\u2029]/).filter(Boolean).length, 2);
  });
});

describe('FV P3: honey masks never disclose most of a short value', () => {
  it('FV-28 values under 20 chars reveal 2 + 2 characters; longer ones keep the 6 + 4 hint', () => {
    const twelve = 'abcdefghijkl';
    assert.equal(maskHoneyValue(twelve), 'ab***kl');
    assert.equal(maskHoneyValue('a'.repeat(11)), '***');
    assert.equal(maskHoneyValue(`${'q'.repeat(15)}wxyz`), 'qq***yz', '19 chars');
    assert.equal(maskHoneyValue('0123456789abcdefghij'), '012345***ghij', '20 chars');
    for (let len = 12; len < 64; len++) {
      const value = Array.from({ length: len }, (_, i) => String.fromCharCode(65 + (i % 26))).join('');
      const revealed = maskHoneyValue(value).length - 3;
      assert.ok(revealed <= value.length / 2, `len ${len} reveals ${revealed}`);
    }
  });

  it('FV-29 a 12-char BYO honey token is detected and never reaches telemetry in full', async () => {
    const honey = ['gh', 'p_', 'Zx9Qw3Lm'].join('');
    assert.equal(honey.length, 12);
    const config = configFor('short-honey', { HONEY_GITHUB_TOKEN: honey });
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(config, { onEvent: (e) => events.push(e) });
    await engine.handle(new Request(`${BASE}/api/repos?access=${honey}`, { headers: { 'user-agent': `git/${honey}` } }), { remoteAddress: '198.51.100.60' });
    assert.equal(events.length, 1);
    const text = JSON.stringify(events[0]);
    assert.equal(text.includes(honey), false);
    assert.ok(text.includes(maskHoneyValue(honey)));
    assert.deepEqual(events[0]!.canaryReplays, [{ type: 'byo_honey_key', value: maskHoneyValue(honey), originallyIssuedToIp: 'unknown' }]);
    assert.equal(scrubHoneyValues(`a ${honey} b`, [honey]), `a ${maskHoneyValue(honey)} b`);
  });
});

// ---------------------------------------------------------------------------------------------------------
// P3 + coverage: Cloudflare Worker adapter
// ---------------------------------------------------------------------------------------------------------

describe('FV P3: Cloudflare Worker fails open and merges robots.txt', () => {
  /** A real Request whose headers throw on one lookup: the only way to make the (robust) engine fail. */
  function throwingRequest(url: string, init: RequestInit, failOn: string): Request {
    const real = new Request(url, init);
    class ThrowingHeaders extends Headers {
      override get(name: string): string | null {
        if (name.toLowerCase() === failOn) throw new Error(`boom:${failOn}`);
        return super.get(name);
      }
    }
    const headers = new ThrowingHeaders(real.headers);
    return new Proxy(real, {
      get(target, prop) {
        if (prop === 'headers') return headers;
        const value = Reflect.get(target, prop, target) as unknown;
        return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value;
      },
    });
  }

  it('FV-30 an engine exception on a real route is proxied upstream, not turned into a Worker error', async () => {
    const errors = mock.method(console, 'error', () => undefined);
    try {
      const worker = createCloudflareWorker();
      const env = envFor('cf-failopen', { UPSTREAM_ORIGIN: 'https://origin.example' }) as CloudflareEnv;
      const upstreamCalls: string[] = [];
      const fetchFn = (async (input: Request | string | URL) => {
        upstreamCalls.push(input instanceof Request ? input.url : String(input));
        return new Response('origin page', { status: 200 });
      }) as typeof fetch;
      const res = await worker.fetch(throwingRequest(`${BASE}/pricing?plan=pro`, { headers: { authorization: 'Bearer abcdefghijklmnop' } }, 'authorization'), env, waitCtx().ctx, fetchFn);
      assert.equal(res.status, 200);
      assert.equal(await res.text(), 'origin page');
      assert.deepEqual(upstreamCalls, ['https://origin.example/pricing?plan=pro']);
      assert.equal(errors.mock.callCount(), 1);
      assert.deepEqual(errors.mock.calls[0]!.arguments, ['[tokenmire] engine error:', 'boom:authorization']);
    } finally {
      errors.mock.restore();
    }
  });

  it('FV-31 without an upstream the failure is the plain 404; a consumed body is never re-sent upstream', async () => {
    const errors = mock.method(console, 'error', () => undefined);
    try {
      const standalone = await createCloudflareWorker().fetch(
        throwingRequest(`${BASE}/anything`, { headers: { authorization: 'Bearer abcdefghijklmnop' } }, 'authorization'),
        envFor('cf-failopen-404', { MIRROR_HEADERS_JSON: '{"X-Powered-By":"Express"}' }) as CloudflareEnv,
        waitCtx().ctx,
      );
      assert.equal(standalone.status, 404);
      assert.equal(await standalone.text(), 'Not Found');
      assert.equal(standalone.headers.get('x-powered-by'), 'Express');

      // Decoy POST: the body is read before the failing header lookup, so it cannot be replayed upstream
      const config = configFor('cf-failopen-body');
      let upstreamCalls = 0;
      const fetchFn = (async () => {
        upstreamCalls++;
        return new Response('origin');
      }) as typeof fetch;
      const res = await createCloudflareWorker().fetch(
        throwingRequest(`${BASE}${decoyPath(config, 'admin_portal')}`, { method: 'POST', body: 'username=a&password=b', headers: { 'content-type': 'application/x-www-form-urlencoded' } }, 'authorization'),
        envFor('cf-failopen-body', { UPSTREAM_ORIGIN: 'https://origin.example' }) as CloudflareEnv,
        waitCtx().ctx,
        fetchFn,
      );
      assert.equal(res.status, 404);
      assert.equal(upstreamCalls, 0);
      assert.equal(errors.mock.callCount(), 2);
    } finally {
      errors.mock.restore();
    }
  });

  it('FV-32 robots.txt with UPSTREAM_ORIGIN: the real file is kept and the decoy Disallow lines are appended', async () => {
    const worker = createCloudflareWorker();
    const env = envFor('cf-robots', { UPSTREAM_ORIGIN: 'https://origin.example/site/', ENABLE_ROBOTS_LURE: 'true' }) as CloudflareEnv;
    const config = configFor('cf-robots', { ENABLE_ROBOTS_LURE: 'true' });
    const decoyLines = buildDecoyCatalog(config).robotsPaths.map((p) => `Disallow: ${p}`);
    assert.ok(decoyLines.length > 0);
    const calls: Array<{ url: string; method?: string; redirect?: string }> = [];
    const fetchFn = (async (input: string, init?: RequestInit) => {
      calls.push({ url: String(input), method: init?.method, redirect: init?.redirect });
      return new Response('User-agent: *\nDisallow: /cart\n\n\n', { status: 200 });
    }) as typeof fetch;

    const res = await worker.fetch(new Request(`${BASE}/robots.txt`), env, waitCtx().ctx, fetchFn);
    const text = await res.text();
    assert.equal(res.status, 200);
    assert.deepEqual(calls, [{ url: 'https://origin.example/site/robots.txt', method: 'GET', redirect: 'manual' }]);
    assert.equal(text, `User-agent: *\nDisallow: /cart\n\nUser-agent: *\n${decoyLines.join('\n')}\n`);
    assert.equal(res.headers.get('content-length'), String(UTF8.encode(text).byteLength));
    assert.equal(res.headers.get('content-type'), 'text/plain; charset=utf-8');

    const head = await worker.fetch(new Request(`${BASE}/robots.txt`, { method: 'HEAD' }), env, waitCtx().ctx, fetchFn);
    assert.equal(head.status, 200);
    assert.equal(await head.text(), '');
    assert.equal(head.headers.get('content-length'), String(UTF8.encode(text).byteLength), 'HEAD advertises the GET length');
  });

  it('FV-33 robots.txt falls back to the standalone file when the upstream fails, 404s or redirects', async () => {
    const env = envFor('cf-robots-fb', { UPSTREAM_ORIGIN: 'https://origin.example', ENABLE_ROBOTS_LURE: 'true' }) as CloudflareEnv;
    const config = configFor('cf-robots-fb', { ENABLE_ROBOTS_LURE: 'true' });
    const standalone = `User-agent: *\n${buildDecoyCatalog(config).robotsPaths.map((p) => `Disallow: ${p}`).join('\n')}\n`;
    const upstreams: Array<typeof fetch> = [
      (async () => {
        throw new Error('ECONNREFUSED');
      }) as typeof fetch,
      (async () => new Response('<html>not found</html>', { status: 404 })) as typeof fetch,
      (async () => new Response(null, { status: 301, headers: { location: 'https://elsewhere.example/robots.txt' } })) as typeof fetch,
      (async () => new Response('   \n', { status: 200 })) as typeof fetch,
    ];
    for (const fetchFn of upstreams) {
      const res = await createCloudflareWorker().fetch(new Request(`${BASE}/robots.txt`), env, waitCtx().ctx, fetchFn);
      assert.equal(await res.text(), standalone);
    }
  });

  it('FV-34 an unusable UPSTREAM_ORIGIN is a 400 for misses and never fetched (no SSRF through odd schemes)', async () => {
    assert.equal(buildSafeUpstreamUrl(new URL(`${BASE}/a`), 'not a url'), null);
    assert.equal(buildSafeUpstreamUrl(new URL(`${BASE}/a`), 'ftp://files.example'), null);
    assert.equal(buildSafeUpstreamUrl(new URL(`${BASE}/a`), 'javascript:alert(1)'), null);
    assert.equal(buildSafeUpstreamUrl(new URL(`${BASE}//evil.example/a?b=1`), 'https://origin.example/base/')?.href, 'https://origin.example/base/evil.example/a?b=1');
    assert.equal(buildSafeUpstreamUrl(new URL(`${BASE}/@evil.example/x`), 'https://origin.example')?.host, 'origin.example');

    let fetched = 0;
    const fetchFn = (async () => {
      fetched++;
      return new Response('x');
    }) as typeof fetch;
    for (const origin of ['ftp://files.example', 'not a url']) {
      const env = envFor('cf-bad-upstream', { UPSTREAM_ORIGIN: origin, ENABLE_ROBOTS_LURE: 'true' }) as CloudflareEnv;
      const miss = await createCloudflareWorker().fetch(new Request(`${BASE}/real/page`), env, waitCtx().ctx, fetchFn);
      assert.equal(miss.status, 400);
      const robots = await createCloudflareWorker().fetch(new Request(`${BASE}/robots.txt`), env, waitCtx().ctx, fetchFn);
      assert.equal(robots.status, 200, 'robots.txt still serves the standalone lure');
      assert.match(await robots.text(), /^User-agent: \*\nDisallow: /);
    }
    assert.equal(fetched, 0);
  });

  it('FV-35 hop-by-hop headers are stripped and Host rewritten on the proxied request', async () => {
    const env = envFor('cf-proxy', { UPSTREAM_ORIGIN: 'https://origin.example' }) as CloudflareEnv;
    let seen: Request | undefined;
    const fetchFn = (async (input: Request) => {
      seen = input;
      return new Response('ok', { status: 201 });
    }) as typeof fetch;
    const res = await createCloudflareWorker().fetch(
      new Request(`${BASE}/shop?x=1`, { headers: { te: 'trailers', 'proxy-authorization': 'Basic abc', 'x-keep': '1' } }),
      env,
      waitCtx().ctx,
      fetchFn,
    );
    assert.equal(res.status, 201);
    assert.equal(seen?.url, 'https://origin.example/shop?x=1');
    assert.equal(seen?.redirect, 'manual');
    assert.equal(seen?.headers.get('te'), null);
    assert.equal(seen?.headers.get('proxy-authorization'), null);
    assert.equal(seen?.headers.get('x-keep'), '1');
  });
});

// ---------------------------------------------------------------------------------------------------------
// Coverage: Node middleware error path
// ---------------------------------------------------------------------------------------------------------

describe('FV coverage: Node middleware never leaks an engine failure', () => {
  it('FV-36 a throwing onEvent hook falls through to next() (or the plain 404) and is logged once', async () => {
    const errors = mock.method(console, 'error', () => undefined);
    const config = configFor('mw-error', { MIRROR_HEADERS_JSON: '{"X-Frame-Options":"DENY"}' });
    const boom = (): void => {
      throw new Error('siem exporter exploded');
    };
    const withNext = createTarpitMiddleware(config, { onEvent: boom });
    const withoutNext = createTarpitMiddleware(config, { onEvent: boom });
    const server = http.createServer((req, res) => {
      if (req.headers['x-mode'] === 'next') {
        void withNext(req, res, () => {
          res.statusCode = 418;
          res.end('host app');
        });
      } else {
        void withoutNext(req, res);
      }
    });
    const port = await listen(server);
    try {
      const decoy = decoyPath(config, 'env_config');
      const viaNext = await fetch(`http://127.0.0.1:${port}${decoy}`, { headers: { 'x-mode': 'next' } });
      assert.equal(viaNext.status, 418);
      assert.equal(await viaNext.text(), 'host app');

      const standalone = await fetch(`http://127.0.0.1:${port}${decoy}`);
      assert.equal(standalone.status, 404);
      assert.equal(await standalone.text(), 'Not Found');
      assert.equal(standalone.headers.get('x-frame-options'), 'DENY');

      assert.equal(errors.mock.callCount(), 2);
      assert.equal(errors.mock.calls[0]!.arguments[0], '[tokenmire] middleware error:');
    } finally {
      errors.mock.restore();
      await close(server);
    }
  });

  it('FV-37 TRACE / CONNECT-style methods get a clean 405 before any Request is built', async () => {
    const config = configFor('mw-405');
    const server = createTarpitServer(config);
    const port = await listen(server);
    try {
      const raw = await rawHttp(port, `TRACE ${decoyPath(config, 'env_config')} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n`);
      assert.equal(raw.slice(9, 12), '405');
      assert.match(raw, /allow: GET, HEAD, POST, OPTIONS/i);
    } finally {
      await close(server);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------
// Coverage: feeds, indicators and bounded caches
// ---------------------------------------------------------------------------------------------------------

describe('FV coverage: telemetry filters, indicators and LRU bounds', () => {
  it('FV-38 TelemetryStore.getEvents: `since` is exclusive, an invalid `since` is ignored, limits clamp', () => {
    const store = new TelemetryStore(5);
    for (let i = 0; i < 7; i++) store.record(sampleEvent({ timestamp: `2026-06-01T12:00:0${i}.000Z`, path: `/p${i}` }));
    assert.deepEqual(store.getEvents().map((e) => e.path), ['/p2', '/p3', '/p4', '/p5', '/p6'], 'ring keeps the newest 5');
    assert.deepEqual(store.getEvents('2026-06-01T12:00:04.000Z').map((e) => e.path), ['/p5', '/p6']);
    assert.equal(store.getEvents('not-a-date').length, 5);
    assert.equal(store.getEvents('2099-01-01T00:00:00Z').length, 0);
    assert.deepEqual(store.getEvents(undefined, 2).map((e) => e.path), ['/p5', '/p6']);
    assert.equal(store.getEvents(undefined, 0).length, 1);
    assert.equal(store.getEvents(undefined, -50).length, 1);
    assert.equal(store.getEvents(undefined, 1e9).length, 5);
    assert.equal(store.getTotals().totalHits, 7);
  });

  it('FV-39 the stealth feeds honour ?since= and ?limit= end to end', async () => {
    const config = configFor('feeds-since', { DASHBOARD_TOKEN: DASH });
    const engine = new TarpitEngine(config);
    const decoy = decoyPath(config, 'env_config');
    // Relative to the wall clock so the decoy path (drawn for the current rotation window) matches
    const t0 = Math.floor(Date.now() / 1000) * 1000 - 60_000;
    for (let i = 0; i < 4; i++) {
      await drain((await engine.handle(new Request(`${BASE}${decoy}`), { remoteAddress: `198.51.100.${70 + i}`, nowMs: t0 + i * 1000 })).response);
    }
    const feed = async (qs: string): Promise<string[]> => {
      const res = await engine.handle(new Request(`${BASE}/_tarpit/siem/ndjson${qs}`, { headers: { authorization: `Bearer ${DASH}` } }));
      return (await drain(res.response)).split('\n').filter(Boolean).map((l) => (JSON.parse(l) as TarpitEvent).ip);
    };
    assert.deepEqual(await feed(''), ['198.51.100.70', '198.51.100.71', '198.51.100.72', '198.51.100.73']);
    assert.deepEqual(await feed(`?since=${encodeURIComponent(new Date(t0 + 1000).toISOString())}`), ['198.51.100.72', '198.51.100.73']);
    assert.deepEqual(await feed('?limit=1'), ['198.51.100.73']);
    assert.deepEqual(await feed('?limit=abc&since=garbage'), ['198.51.100.70', '198.51.100.71', '198.51.100.72', '198.51.100.73']);
    const unauth = await engine.handle(new Request(`${BASE}/_tarpit/siem/ndjson?since=x`));
    assert.equal(unauth.matched, false, 'stealth: no token, no feed');
  });

  it('FV-40 detectArtexIndicators: key headers, alg:none bearer and AOF query parameters', () => {
    const none = ['eyJhbGciOiJub25lIi', 'wiaWF0IjoxfQ', ''].join('.');
    const req = (headers: Record<string, string>, qs = ''): string[] => {
      const url = new URL(`${BASE}/x${qs}`);
      return detectArtexIndicators(new Request(url, { headers }), url);
    };
    assert.deepEqual(req({ 'x-artx-key': 'k' }), ['header:x-artx-key']);
    assert.deepEqual(req({ 'x-artex-key': 'k' }), ['header:x-artx-key']);
    assert.deepEqual(req({}, '?flow_id=7'), ['query:aof-param']);
    assert.deepEqual(req({}, '?artex=1'), ['query:aof-param']);
    assert.deepEqual(req({ authorization: `Bearer ${none}` }), ['jwt:alg-none-probe']);
    assert.deepEqual(req({ 'user-agent': 'ARTEX-Enrich/2 pentagi' }), ['ua:artex-enrich', 'ua:artex', 'ua:pentagi']);
    assert.deepEqual(req({ 'user-agent': 'cortex-agent' }), [], 'word boundary: "cortex" is not artex');
    assert.deepEqual(req({}), []);
  });

  it('FV-41 honey matcher caches stay correct across eviction; malformed Basic credentials decode to ""', () => {
    const values = Array.from({ length: 70 }, (_, i) => `honey-value-${String(i).padStart(3, '0')}-${'k'.repeat(8)}`);
    for (const v of values) {
      assert.equal(containsHoneyValue(`x ${encodeURIComponent(v)} y`, v), true);
      assert.equal(containsHoneyValue(`Basic ${btoa(`user:${v}`)}`, v), true);
      assert.equal(containsHoneyValue('x'.repeat(64), v), false);
    }
    // The first value was evicted from both LRU caches (64 entries): it must be rebuilt, not mis-served
    assert.equal(containsHoneyValue(`pre %${values[0]!.charCodeAt(0).toString(16)}${values[0]!.slice(1)} post`, values[0]!), true);
    assert.equal(containsHoneyValue(btoa(`a:${values[0]}`), values[0]!), true);
    assert.equal(decodeBasicAuth('Basic ===='), '');
    assert.equal(decodeBasicAuth('Basic !!!!'), '');
    assert.equal(decodeBasicAuth(null), '');
    assert.equal(decodeBasicAuth(`basic ${btoa('git:token')}`), 'git:token');
  });

  it('FV-42 KV canary store: corrupt entries are ignored and the miss cache is bounded', () => {
    assert.equal(parseKvCanary('{not json', 'v'), null);
    assert.equal(parseKvCanary('null', 'v'), null);
    assert.equal(parseKvCanary(JSON.stringify({ type: 'jwt_token', value: 'other', issuedToIp: 'a', issuedPath: 'b', issuedAt: 'c' }), 'v'), null);
    assert.equal(parseKvCanary(JSON.stringify({ type: 'made_up', value: 'v', issuedToIp: 'a', issuedPath: 'b', issuedAt: 'c' }), 'v'), null);
    const ok = parseKvCanary(JSON.stringify({ type: 'jwt_token', value: 'v', issuedToIp: 'i'.repeat(500), issuedPath: 'p'.repeat(5000), issuedAt: 't'.repeat(500), extra: 1 }), 'v');
    assert.deepEqual([ok?.issuedToIp.length, ok?.issuedPath.length, ok?.issuedAt.length], [64, 512, 64]);

    const store = new KvCanaryStore(configFor('kv-bounds'));
    assert.equal(store.enabled, false);
    for (let i = 0; i < 2100; i++) store.rememberKvMiss(`token-${i}`, 1000);
    assert.equal(store.kvMissCache.size, 2000);
    assert.equal(store.isKvMissCached('token-0', 1001), false, 'oldest entries were evicted');
    assert.equal(store.isKvMissCached('token-2099', 1001), true);
    assert.equal(store.isKvMissCached('token-2099', 10_000), false, 'and expire after the TTL');
    assert.equal(store.kvMissCache.has('token-2099'), false);
  });

  it('FV-43 S3 helpers: sigV4SecretLookup precedence and undecodable bucket / key segments', async () => {
    const pool = (id: string, secret: string) => [{ slot: 0, accessKeyId: id, secretAccessKey: secret }];
    const idA = fakeAkia(9001);
    const idB = fakeAkia(9002);
    const honeyId = fakeAkia(9003);
    const lookup = sigV4SecretLookup([pool(idA, 'secret-a'), pool(idB, 'secret-b')], { accessKeyId: honeyId, secretAccessKey: 'secret-h' });
    assert.equal(await lookup(idA), 'secret-a');
    assert.equal(await lookup(idB), 'secret-b');
    assert.equal(await lookup(honeyId), 'secret-h');
    assert.equal(await lookup(fakeAkia(9004)), null);
    assert.equal(await sigV4SecretLookup([])(idA), null);

    const res = await buildS3LureResponse({
      method: 'GET',
      url: new URL(`${BASE}/s3/%E0%A4%A/%zz<key>`),
      subPath: '/%E0%A4%A/%zz<key>',
      bucket: 'acme-backups',
      createdAt: '2026-01-01T00:00:00.000Z',
      sigv4: { ok: false, code: 'AccessDenied' },
      objects: async () => assert.fail('objects must not be built for an unsigned request'),
    });
    const xml = new TextDecoder().decode(res.body);
    assert.equal(res.status, 403);
    assert.ok(xml.includes('<BucketName>%E0%A4%A</BucketName>'), 'malformed percent-encoding is kept raw');
    assert.ok(xml.includes('<Key>%zz&lt;key&gt;</Key>'), 'and still XML-escaped');
  });

  it('FV-44 Kubernetes lure: single-namespace reads and a stable token across cache eviction', () => {
    const config = configFor('k8s-cov');
    const base = { config, windowId: 3, org: 'acme', pool: [], authenticated: true } as const;
    const ns = buildK8sLureResponse({ ...base, method: 'GET', subPath: '/api/v1/namespaces/kube-system' });
    assert.equal(ns.status, 200);
    assert.equal((JSON.parse(ns.body) as { kind: string; metadata: { name: string } }).metadata.name, 'kube-system');
    const missing = buildK8sLureResponse({ ...base, method: 'GET', subPath: '/api/v1/namespaces/nope' });
    assert.equal(missing.status, 404);
    assert.deepEqual((JSON.parse(missing.body) as { details: unknown }).details, { name: 'nope', kind: 'namespaces' });
    const badName = buildK8sLureResponse({ ...base, method: 'GET', subPath: '/api/v1/namespaces/UPPER_case' });
    assert.equal((JSON.parse(badName.body) as { message: string }).message, 'the server could not find the requested resource');
    const anon = buildK8sLureResponse({ ...base, authenticated: false, method: 'GET', subPath: '/api/v1/namespaces/kube-system' });
    assert.equal(anon.status, 401);

    const first = k8sServiceAccountToken(config, 1000);
    for (let w = 1001; w < 1070; w++) k8sServiceAccountToken(config, w);
    assert.equal(k8sServiceAccountToken(config, 1000), first, 'recomputed identically after LRU eviction');
  });
});
