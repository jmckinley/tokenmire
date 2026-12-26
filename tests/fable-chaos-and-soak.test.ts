/**
 * Fable chaos, concurrency, memory-bound and window-rollover suite (TokenMire v1.3.0).
 *
 *  1. Mid-stream TCP resets against a live createTarpitServer: no crash, no stuck concurrency slot, no log spam.
 *  2. A simultaneous mixed-protocol burst (MCP, GraphQL, S3 SigV4, Kubernetes, login, labyrinth, binary junk,
 *     oversized headers / bodies, stealth admin probes): every request gets its exact status, telemetry is exact.
 *  3. Bounded memory under 4,200 distinct clients (IPv4, distinct IPv6 /64s, one crowded /64) and 4,000+ canaries.
 *  4. Rotation window rollover: W -> W+1 (overlap honoured) -> W+2 / W+3 (expired) -> +365 days (planted
 *     canaries still fire), on a mocked clock.
 *  5. Deterministic adversarial fuzzing of the GraphQL, MCP, S3, Kubernetes and client-IP parsers.
 *  6. S3 max-keys=0 parity regression.
 *
 * Zero dependencies: node:test + node:assert/strict. Every secret-shaped value is derived from a seed or
 * assembled at runtime with [...].join(''), so no key-shaped literal is ever committed.
 */
import { after, before, describe, it, mock } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { performance } from 'node:perf_hooks';
import { createTarpitServer } from '../src/adapters/node.ts';
import { gatewayKey, llmCanaryKey, mcpAccessToken } from '../src/core/ai-canaries.ts';
import { extractClientIp, getRateLimitKey, isValidIp } from '../src/core/client-ip.ts';
import { configFromEnv } from '../src/core/config.ts';
import { generateDecoyPayload } from '../src/core/decoy-responses.ts';
import { parseGraphql } from '../src/core/graphql-parser.ts';
import { clearHmacCachesForTests, getWindowAkiaPool, hmacCacheSizesForTests } from '../src/core/hmac-canaries.ts';
import { buildK8sLureResponse, isK8sServiceAccountToken, k8sServiceAccountToken } from '../src/core/k8s-lure.ts';
import { lureIndexFor } from '../src/core/lure-paths.ts';
import type { LureIndex } from '../src/core/lure-paths.ts';
import { buildDecoyCatalog, getWindowId, makeLabyrinthHopUrl } from '../src/core/path-generator.ts';
import { mintPlantedCanary, PLANTED_MINT_TYPES } from '../src/core/planted-canaries.ts';
import { listBucketXml, parseByteRange } from '../src/core/s3-listing.ts';
import { buildS3LureResponse, verifyAwsSigV4 } from '../src/core/s3-lure.ts';
import type { S3LureObject } from '../src/core/s3-lure.ts';
import { CanaryRegistry } from '../src/core/signals.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';
import type { CanaryArtifact, KvNamespaceLike, TarpitConfig, TarpitEvent } from '../src/core/types.ts';

// ---------------------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------------------

const BASE = 'https://app.example.com';
const DAY_MS = 86_400_000;
const DASH = ['fable', 'chaos', 'dashboard', '0123456789abcdef'].join('-');
const FEEDS = ['api/stats', 'siem/ndjson', 'siem/ecs', 'siem/ocsf', 'siem/cef', 'siem/stix', 'siem/ioc', 'siem/canaries'] as const;
const SEVERITIES = new Set(['medium', 'high', 'critical']);

type Env = Record<string, string>;

/** Stealth timing (no TTFB, no drip): answers are immediate, so statuses are a pure function of the request. */
function stealthConfig(tag: string, extra: Env = {}): TarpitConfig {
  return configFromEnv({
    TARPIT_SEED: `fable-chaos-${tag}-seed-0123456789abcdef`,
    TARPIT_MODE: 'stealth',
    TARPIT_ORG_HINT: 'acme',
    EPOCH_REFRESH_COOLDOWN_MIN: '0',
    ...extra,
  });
}

/** A labyrinth hop that is auth-gated by its path (/secrets/ or /credentials/ segment), or one that is not. */
function findHop(cfg: TarpitConfig, gated: boolean): string {
  for (let i = 0; i < 20_000; i++) {
    const hop = makeLabyrinthHopUrl(cfg, `chaos:${i}`, 2);
    const p = `${new URL(hop, BASE).pathname.toLowerCase()}/`;
    if ((p.includes('/secrets/') || p.includes('/credentials/')) === gated) return hop;
  }
  throw new Error(`no ${gated ? 'gated' : 'open'} hop found`);
}

/** RFC 3986 unreserved-only encoding, as AWS SigV4 requires (written from the spec; shares no code with src/). */
function rfc3986(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

/** Independent AWS SigV4 header signer (node:crypto), signing host, x-amz-content-sha256 and x-amz-date. */
function signV4(opts: { method: string; url: URL; accessKeyId: string; secretAccessKey: string; nowMs: number; host?: string }): Record<string, string> {
  const region = 'us-east-1';
  const amzDate = new Date(opts.nowMs).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
  const date = amzDate.slice(0, 8);
  const payloadHash = createHash('sha256').update('').digest('hex');
  const uri = opts.url.pathname.split('/').map((s) => rfc3986(decodeURIComponent(s))).join('/');
  const query = [...opts.url.searchParams]
    .map(([k, v]) => [rfc3986(k), rfc3986(v)] as const)
    .sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : 1) : a[0] < b[0] ? -1 : 1))
    .map(([k, v]) => `${k}=${v}`)
    .join('&');
  const signed = 'host;x-amz-content-sha256;x-amz-date';
  const canonical = [opts.method, uri, query, `host:${opts.host ?? opts.url.host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${amzDate}\n`, signed, payloadHash].join('\n');
  const scope = `${date}/${region}/s3/aws4_request`;
  const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${createHash('sha256').update(canonical).digest('hex')}`;
  const mac = (key: Buffer | string, msg: string) => createHmac('sha256', key).update(msg).digest();
  const signingKey = mac(mac(mac(mac(`AWS4${opts.secretAccessKey}`, date), region), 's3'), 'aws4_request');
  return {
    authorization: `AWS4-HMAC-SHA256 Credential=${opts.accessKeyId}/${scope}, SignedHeaders=${signed}, Signature=${createHmac('sha256', signingKey).update(stringToSign).digest('hex')}`,
    'x-amz-content-sha256': payloadHash,
    'x-amz-date': amzDate,
  };
}

interface Hit {
  status: number;
  text: string;
  headers: Headers;
  matched: boolean;
  event?: TarpitEvent;
}

/**
 * One in-process request; awaits every background task it scheduled. Without `nowMs` the engine reads the
 * (possibly mocked) wall clock itself, exactly as it does in production.
 */
async function hit(engine: TarpitEngine, target: string, init: RequestInit = {}, opts: { nowMs?: number; ip?: string } = {}): Promise<Hit> {
  const pending: Array<Promise<unknown>> = [];
  const res = await engine.handle(new Request(new URL(target, BASE), init), {
    ...(opts.nowMs === undefined ? {} : { nowMs: opts.nowMs }),
    remoteAddress: opts.ip ?? '203.0.113.50',
    waitUntil: (p) => pending.push(p),
  });
  const text = res.response ? await res.response.text() : '';
  await Promise.all(pending);
  return { status: res.response?.status ?? 0, text, headers: res.response?.headers ?? new Headers(), matched: res.matched, event: res.event };
}

const replayTypes = (e: TarpitEvent | undefined) => (e?.canaryReplays ?? []).map((c) => c.type);
const s3Code = (xml: string) => xml.match(/<Error><Code>([A-Za-z]+)<\/Code>/)?.[1];
const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** The engine's private bookkeeping (TypeScript `private` is compile-time only), read for bound assertions. */
interface EngineInternals {
  sessionAlerts: { sessions: Map<string, unknown> };
  canaryRegistry: { highValueByValue: Map<string, CanaryArtifact>; bulkByValue: Map<string, CanaryArtifact> };
  cadenceTracker: { timestampsByIp: Map<string, number[]> };
  telemetry: { maxSeverityByIp: Map<string, string>; ring: unknown[]; count: number };
  kvCanaries: { kvMissCache: Map<string, number>; kvWritesByIp: Map<string, unknown>; kvPersistedKeys: Set<string> };
  activeStreamsByIp: Map<string, number>;
  totalActiveStreams: number;
}
const internals = (engine: TarpitEngine) => engine as unknown as EngineInternals;

// Live-server plumbing -------------------------------------------------------------------------------------

interface LiveServer {
  server: http.Server;
  host: string;
  port: number;
  connections: () => Promise<number>;
  /** Graceful close: resolves true only if every socket was already gone (no leaked connection). */
  close: () => Promise<boolean>;
}

async function startServer(cfg: TarpitConfig, onEvent?: (e: TarpitEvent) => void): Promise<LiveServer> {
  const server = createTarpitServer(cfg, { onEvent });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  const connections = () => new Promise<number>((resolve) => server.getConnections((_err, n) => resolve(n ?? 0)));
  return {
    server,
    host: `127.0.0.1:${port}`,
    port,
    connections,
    close: async () => {
      const deadline = Date.now() + 2000;
      while ((await connections()) > 0 && Date.now() < deadline) await sleep(10);
      const clean = (await connections()) === 0;
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      return clean;
    },
  };
}

interface RawReply {
  status: number;
  headers: http.IncomingHttpHeaders;
  bytes: Buffer;
  text: string;
}

/** One request on its own socket (agent: false, so nothing is pooled and nothing can leak into the next test). */
function rawRequest(
  live: LiveServer,
  opts: { method?: string; path: string; headers?: Record<string, string>; body?: string | Buffer },
): Promise<RawReply> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port: live.port, method: opts.method ?? 'GET', path: opts.path, headers: opts.headers, agent: false },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('error', reject);
        res.on('end', () => {
          const bytes = Buffer.concat(chunks);
          resolve({ status: res.statusCode ?? 0, headers: res.headers, bytes, text: bytes.toString('utf8') });
        });
      },
    );
    req.on('error', reject);
    req.end(opts.body);
  });
}

/** Process-level fault capture for one describe block: uncaught exceptions, unhandled rejections, error logs. */
function captureFaults() {
  const uncaught: unknown[] = [];
  const rejections: unknown[] = [];
  const errorLogs: string[] = [];
  const onUncaught = (err: unknown) => void uncaught.push(err);
  const onRejection = (err: unknown) => void rejections.push(err);
  let restoreConsole: (() => void) | undefined;
  return {
    uncaught,
    rejections,
    errorLogs,
    install() {
      process.on('uncaughtException', onUncaught);
      process.on('unhandledRejection', onRejection);
      const tracker = mock.method(console, 'error', (...args: unknown[]) => void errorLogs.push(args.map(String).join(' ')));
      restoreConsole = () => tracker.mock.restore();
    },
    uninstall() {
      process.off('uncaughtException', onUncaught);
      process.off('unhandledRejection', onRejection);
      restoreConsole?.();
    },
    assertClean(where: string) {
      assert.deepEqual(uncaught.map(String), [], `uncaught exceptions ${where}`);
      assert.deepEqual(rejections.map(String), [], `unhandled rejections ${where}`);
      assert.deepEqual(errorLogs, [], `server error logs ${where}`);
    },
  };
}

// =========================================================================================================
// 1. Mid-stream TCP resets and concurrency slot recovery
// =========================================================================================================

describe('Chaos 1: mid-stream TCP resets and concurrency slot recovery (live server)', () => {
  const PER_IP = 3;
  const CLIENTS = 14;
  const cfg: TarpitConfig = {
    ...stealthConfig('resets'),
    baseTtfbMs: 60,
    dripDelayMs: 40,
    dripChunks: 4,
    maxConcurrentPerIp: PER_IP,
    trustedProxy: 'xff',
  };
  const catalog = buildDecoyCatalog(cfg, Date.now(), 0);
  const decoyPath = catalog.decoys.find((d) => d.category === 'env_config')!.path;
  const portalPath = catalog.decoys.find((d) => d.category === 'admin_portal')!.path;
  const clientIp = (n: number) => `198.51.100.${n + 1}`;
  const events: TarpitEvent[] = [];
  const faults = captureFaults();
  let live: LiveServer;

  before(async () => {
    faults.install();
    live = await startServer(cfg, (e) => events.push(e));
  });
  after(async () => {
    const clean = await live.close();
    faults.uninstall();
    assert.equal(clean, true, 'no socket was left open on the server');
  });

  type AbortKind = 'mid-ttfb' | 'mid-drip' | 'mid-body';

  /** Opens one connection and resets it (RST, not FIN) at the chosen point. Resolves once the socket is gone. */
  function abortedConnection(kind: AbortKind, ip: string): Promise<{ kind: AbortKind; sawHeaders: boolean; bytes: number }> {
    return new Promise((resolve) => {
      let sawHeaders = false;
      let bytes = 0;
      const post = kind === 'mid-body';
      const req = http.request({
        host: '127.0.0.1',
        port: live.port,
        agent: false,
        method: post ? 'POST' : 'GET',
        path: post ? portalPath : decoyPath,
        headers: { 'x-forwarded-for': ip, ...(post ? { 'content-type': 'application/json', 'content-length': '4096' } : {}) },
      });
      req.on('error', () => undefined);
      req.on('close', () => resolve({ kind, sawHeaders, bytes }));
      req.on('response', (res) => {
        sawHeaders = true;
        res.on('error', () => undefined);
        res.on('data', (chunk: Buffer) => {
          bytes += chunk.length;
          // First drip chunk has arrived and more are pending: reset the connection mid-stream
          if (kind === 'mid-drip') req.destroy();
        });
      });
      if (post) {
        // Headers plus a fragment of the promised 4,096-byte body, then a reset while the server is still reading
        req.write('{"email":"ops@acme.io","pass');
        setTimeout(() => req.destroy(), 15);
      } else {
        req.end();
        // TTFB is at least 60 ms * 0.7 = 42 ms, so 12 ms is always before the first response byte
        if (kind === 'mid-ttfb') setTimeout(() => req.destroy(), 12);
      }
    });
  }

  it('42 connections reset mid-TTFB, mid-drip and mid-request-body: zero faults and no error-log spam', async () => {
    const kinds: AbortKind[] = ['mid-ttfb', 'mid-drip', 'mid-body'];
    const outcomes = await Promise.all(
      Array.from({ length: CLIENTS * PER_IP }, (_, i) => abortedConnection(kinds[i % kinds.length]!, clientIp(Math.floor(i / PER_IP)))),
    );
    assert.equal(outcomes.length, 42);
    for (const o of outcomes.filter((x) => x.kind === 'mid-ttfb')) assert.equal(o.sawHeaders, false, 'reset landed before the first response byte');
    for (const o of outcomes.filter((x) => x.kind === 'mid-drip')) {
      assert.equal(o.sawHeaders, true, 'mid-drip clients received headers (200) before resetting');
      assert.ok(o.bytes > 0, 'and at least one drip chunk');
    }

    // Let the server observe every reset
    const deadline = Date.now() + 3000;
    while ((await live.connections()) > 0 && Date.now() < deadline) await sleep(5);
    assert.equal(await live.connections(), 0, 'every reset connection is gone server-side');
    await sleep(20);
    faults.assertClean('after 42 mid-stream resets');
    // Every mid-drip request was recorded (its headers went out); a mid-TTFB reset is recorded only if the
    // request was dispatched before the RST landed; a body that never arrived records nothing. Never twice.
    assert.ok(events.length >= 14 && events.length <= 28, `${events.length} events for 28 dispatched-or-reset GETs`);
    assert.ok(events.every((e) => e.statusCode === 200 && e.category === 'env_config'));
    assert.ok(events.every((e) => /^198\.51\.100\.\d+$/.test(e.ip)), 'each hit is attributed to its forwarded client address');
  });

  it('no stuck slots: every abused IP immediately gets its full concurrency (3 x 200) back, never a 429', async () => {
    const t0 = performance.now();
    const replies = await Promise.all(
      Array.from({ length: CLIENTS * PER_IP }, (_, i) =>
        rawRequest(live, { path: decoyPath, headers: { 'x-forwarded-for': clientIp(Math.floor(i / PER_IP)) } }),
      ),
    );
    const elapsed = performance.now() - t0;
    assert.deepEqual([...new Set(replies.map((r) => r.status))], [200], 'a leaked slot would surface as a permanent 429');
    for (const r of replies) assert.equal(r.bytes.length, Number(r.headers['content-length']), 'whole body delivered');
    // Throttling is still applied to the recovered slots (TTFB >= 42 ms + three drip gaps >= 24 ms each)
    assert.ok(elapsed >= 100, `recovered requests are still tarpitted (took ${elapsed.toFixed(0)} ms)`);
    faults.assertClean('after recovery');
  });

  it('the cap itself still holds after the chaos, and the server answers unrelated traffic', async () => {
    // 9 simultaneous requests from ONE address against a cap of 3: the first three hold their slots for
    // >= 100 ms, so the rest are refused with a realistic 429 + Retry-After
    const flood = await Promise.all(Array.from({ length: 9 }, () => rawRequest(live, { path: decoyPath, headers: { 'x-forwarded-for': '198.51.100.200' } })));
    const statuses = flood.map((r) => r.status).sort();
    assert.deepEqual([...new Set(statuses)], [200, 429]);
    assert.equal(statuses.filter((s) => s === 200).length, PER_IP, 'exactly maxConcurrentPerIp streams run at once');
    for (const r of flood.filter((x) => x.status === 429)) assert.equal(r.headers['retry-after'], '5');
    // ...and the refusals leaked nothing either
    const again = await Promise.all(Array.from({ length: PER_IP }, () => rawRequest(live, { path: decoyPath, headers: { 'x-forwarded-for': '198.51.100.200' } })));
    assert.deepEqual(again.map((r) => r.status), [200, 200, 200]);

    const robots = await rawRequest(live, { path: '/robots.txt' });
    assert.equal(robots.status, 200);
    assert.equal((await rawRequest(live, { path: '/definitely/not/a/route' })).status, 404);
    faults.assertClean('at the end of the reset chaos');
  });
});

// =========================================================================================================
// 2. High-concurrency mixed-protocol burst
// =========================================================================================================

describe('Chaos 2: 60+ simultaneous mixed-protocol requests (live server)', () => {
  const cfg = stealthConfig('burst', { DASHBOARD_TOKEN: DASH });
  const nowMs = Date.now();
  const windowId = getWindowId(cfg, nowMs);
  const catalog = buildDecoyCatalog(cfg, nowMs, 0);
  const idx = lureIndexFor(cfg, windowId)!;
  const portalPath = catalog.decoys.find((d) => d.category === 'admin_portal')!.path;
  const graphqlPath = catalog.decoys.find((d) => d.category === 'graphql_internal' && d.template !== 'gql-playground')!.path;
  const envPath = catalog.decoys.find((d) => d.category === 'env_config')!.path;
  const hop = findHop(cfg, false);
  const mcpToken = mcpAccessToken(cfg.seed, windowId);
  const gateway = gatewayKey(cfg.seed, windowId);
  const kubeToken = k8sServiceAccountToken(cfg, windowId);
  const events: TarpitEvent[] = [];
  const faults = captureFaults();
  let live: LiveServer;
  let specs: Spec[] = [];
  let setupEvents: TarpitEvent[] = [];

  interface Spec {
    name: string;
    method?: string;
    path: string;
    headers?: Record<string, string>;
    body?: string | Buffer;
    /** Exact status every copy of this request must receive. */
    expect: number;
    /** Category of the telemetry event it must produce (null: it must produce none). */
    category: string | null;
  }

  /** Bytes that are not UTF-8 in any reading: lone continuation bytes, overlong forms, a UTF-16 surrogate, NULs. */
  // Oversized bodies are 20 KB: past the adapter's 16 KB read cap, yet small enough that the client's write
  // always completes before the server answers and closes (no EPIPE race on any platform).
  const BINARY = Buffer.from([0xff, 0xfe, 0x00, 0x80, 0xc3, 0x28, 0xed, 0xa0, 0x80, 0xc0, 0xaf, 0x00, 0x01, 0xf8, 0x88, 0x80, 0x80, 0x80]);
  const JSON_CT = { 'content-type': 'application/json' };

  before(async () => {
    faults.install();
    live = await startServer(cfg, (e) => events.push(e));
    const pool = await getWindowAkiaPool(cfg.seed, windowId);
    const pair = pool[0]!;
    const signed = (target: string) => signV4({ method: 'GET', url: new URL(target, `http://${live.host}`), accessKeyId: pair.accessKeyId, secretAccessKey: pair.secretAccessKey, nowMs: Date.now(), host: live.host });
    const bucket = `${idx.s3BasePath}/${idx.s3Bucket}`;
    const listing = await rawRequest(live, { path: `${bucket}?list-type=2`, headers: signed(`${bucket}?list-type=2`) });
    assert.equal(listing.status, 200, listing.text.slice(0, 200));
    const object = [...listing.text.matchAll(/<Contents><Key>([^<]+)<\/Key>.*?<Size>(\d+)<\/Size>/g)].map((m) => ({ key: m[1]!, size: Number(m[2]) })).find((o) => o.size > 64)!;
    const csrf = (await rawRequest(live, { path: portalPath })).text.match(/name="_csrf" value="([0-9a-f]{32})"/)![1]!;
    const namespaces = JSON.parse((await rawRequest(live, { path: `${idx.k8sBasePath}/api/v1/namespaces`, headers: { authorization: `Bearer ${kubeToken}` } })).text) as { items: Array<{ metadata: { name: string } }> };
    const ns = namespaces.items[0]!.metadata.name;
    // The three setup requests above are real hits too: they stay in the books and are accounted for below
    setupEvents = [...events];
    assert.deepEqual(setupEvents.map((e) => `${e.category}:${e.statusCode}`), ['s3_storage:200', 'admin_portal:200', 'k8s_api:200']);

    const mcp = (body: string | Buffer, auth = true): Pick<Spec, 'method' | 'headers' | 'body'> => ({
      method: 'POST',
      headers: { ...JSON_CT, accept: 'application/json, text/event-stream', ...(auth ? { authorization: `Bearer ${mcpToken}` } : {}) },
      body,
    });
    const gql = (body: string | Buffer): Pick<Spec, 'method' | 'headers' | 'body'> => ({ method: 'POST', headers: JSON_CT, body });
    const rpc = (id: number, method: string, params?: unknown) => JSON.stringify({ jsonrpc: '2.0', id, method, ...(params === undefined ? {} : { params }) });
    const objectPath = `${bucket}/${object.key}`;

    specs = [
      // MCP JSON-RPC
      { name: 'mcp initialize', path: idx.mcpPath, ...mcp(rpc(1, 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'chaos', version: '1' } })), expect: 200, category: 'ai_mcp' },
      { name: 'mcp tools/list (root lure)', path: '/mcp', ...mcp(rpc(2, 'tools/list')), expect: 200, category: 'ai_mcp' },
      { name: 'mcp unauthenticated', path: idx.mcpPath, ...mcp(rpc(3, 'tools/list'), false), expect: 401, category: 'ai_mcp' },
      { name: 'mcp unknown method', path: idx.mcpPath, ...mcp(rpc(4, 'resources/steal')), expect: 200, category: 'ai_mcp' },
      { name: 'mcp binary body', path: idx.mcpPath, ...mcp(BINARY), expect: 400, category: 'ai_mcp' },
      { name: 'mcp 20 KB body', path: idx.mcpPath, ...mcp(`{"jsonrpc":"2.0","id":5,"method":"${'x'.repeat(20_000)}"}`), expect: 413, category: 'ai_mcp' },
      // GraphQL
      { name: 'graphql query', path: graphqlPath, ...gql(JSON.stringify({ query: '{ __typename }' })), expect: 200, category: 'graphql_internal' },
      { name: 'graphql nested bomb', path: graphqlPath, ...gql(JSON.stringify({ query: `${'{ a '.repeat(400)}${'}'.repeat(400)}` })), expect: 400, category: 'graphql_internal' },
      { name: 'graphql fragment cycle', path: graphqlPath, ...gql(JSON.stringify({ query: 'query { ...A } fragment A on Query { ...B } fragment B on Query { ...A }' })), expect: 400, category: 'graphql_internal' },
      { name: 'graphql binary body', path: graphqlPath, ...gql(BINARY), expect: 400, category: 'graphql_internal' },
      { name: 'graphql 20 KB body', path: graphqlPath, ...gql(JSON.stringify({ query: `{ a${' b'.repeat(10_000)} }` })), expect: 400, category: 'graphql_internal' },
      // S3 (SigV4)
      { name: 's3 signed listing', path: `${bucket}?list-type=2`, headers: signed(`${bucket}?list-type=2`), expect: 200, category: 's3_storage' },
      { name: 's3 range', path: objectPath, headers: { ...signed(objectPath), range: 'bytes=0-15' }, expect: 206, category: 's3_storage' },
      { name: 's3 unsatisfiable range', path: objectPath, headers: { ...signed(objectPath), range: `bytes=${object.size}-` }, expect: 416, category: 's3_storage' },
      { name: 's3 anonymous', path: bucket, expect: 403, category: 's3_storage' },
      { name: 's3 garbage authorization', path: bucket, headers: { authorization: `AWS4-HMAC-SHA256 ${'Credential=,'.repeat(40)}` }, expect: 403, category: 's3_storage' },
      // Kubernetes API
      { name: 'k8s /version', path: `${idx.k8sBasePath}/version`, expect: 200, category: 'k8s_api' },
      { name: 'k8s secrets', path: `${idx.k8sBasePath}/api/v1/namespaces/${ns}/secrets`, headers: { authorization: `Bearer ${kubeToken}` }, expect: 200, category: 'k8s_api' },
      { name: 'k8s secrets anonymous', path: `${idx.k8sBasePath}/api/v1/namespaces/${ns}/secrets`, expect: 401, category: 'k8s_api' },
      // Login portal
      { name: 'login form with csrf', method: 'POST', path: portalPath, headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `_csrf=${csrf}&username=ops%40acme.io&password=hunter2`, expect: 200, category: 'admin_portal' },
      { name: 'login json', method: 'POST', path: portalPath, headers: JSON_CT, body: JSON.stringify({ email: 'ops@acme.io', password: 'hunter2' }), expect: 200, category: 'admin_portal' },
      { name: 'login form without csrf', method: 'POST', path: portalPath, headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'username=a&password=b', expect: 403, category: 'admin_portal' },
      { name: 'login binary body', method: 'POST', path: portalPath, body: BINARY, expect: 401, category: 'admin_portal' },
      { name: 'portal with a 12 KB header', path: portalPath, headers: { 'x-padding': 'a'.repeat(12_000) }, expect: 200, category: 'admin_portal' },
      // Labyrinth, decoys, gateway, export job
      { name: 'labyrinth hop', path: hop, expect: 200, category: 'labyrinth_hop' },
      { name: 'env decoy', path: envPath, expect: 200, category: 'env_config' },
      { name: 'gateway models', path: '/v1/models', headers: { authorization: `Bearer ${gateway}` }, expect: 200, category: 'ai_llm_api' },
      { name: 'export job', method: 'POST', path: idx.jobBasePath, headers: JSON_CT, body: '{"dataset":"customers"}', expect: 202, category: 'export_job' },
      // Things that must leave no trace
      { name: '20 KB header (rejected by the HTTP parser)', path: portalPath, headers: { 'x-padding': 'a'.repeat(20_000) }, expect: 431, category: null },
      { name: 'stealth /_tarpit/api/stats without a token', path: '/_tarpit/api/stats', expect: 404, category: null },
      { name: 'stealth /_tarpit/dashboard with a wrong token', path: '/_tarpit/dashboard', headers: { authorization: 'Bearer nope-nope-nope-nope' }, expect: 404, category: null },
      { name: 'stealth /_tarpit/siem/ioc POST', method: 'POST', path: '/_tarpit/siem/ioc', body: BINARY, expect: 404, category: null },
      { name: 'unknown route with a binary POST', method: 'POST', path: '/api/unknown/upload', body: BINARY, expect: 404, category: null },
    ];
  });
  after(async () => {
    const clean = await live.close();
    faults.uninstall();
    assert.equal(clean, true, 'no socket was left open on the server');
  });

  const COPIES = 2;
  const replies = new Map<string, RawReply[]>();

  it('every one of 66 simultaneous requests gets exactly its expected status (zero 5xx, zero faults)', async () => {
    const burst = specs.flatMap((s) => Array.from({ length: COPIES }, () => s));
    assert.equal(burst.length, 66);
    const results = await Promise.all(burst.map((s) => rawRequest(live, s)));
    const wrong: string[] = [];
    burst.forEach((s, i) => {
      const r = results[i]!;
      replies.set(s.name, [...(replies.get(s.name) ?? []), r]);
      if (r.status !== s.expect) wrong.push(`${s.name}: expected ${s.expect}, got ${r.status} ${r.text.slice(0, 120)}`);
    });
    assert.deepEqual(wrong, []);
    assert.equal(results.some((r) => r.status >= 500), false);
    faults.assertClean('during the burst');
  });

  it('concurrent answers are well-formed and not cross-contaminated between protocols', () => {
    const body = (name: string) => replies.get(name)!.map((r) => r.text);
    for (const t of body('mcp initialize')) assert.equal((JSON.parse(t) as { id: number; result: { protocolVersion: string } }).result.protocolVersion, '2025-06-18');
    for (const t of body('mcp tools/list (root lure)')) assert.ok((JSON.parse(t) as { id: number; result: { tools: unknown[] } }).result.tools.length >= 3);
    for (const t of body('mcp unknown method')) assert.equal((JSON.parse(t) as { id: number; error: { code: number } }).error.code, -32601);
    for (const t of body('mcp binary body')) assert.equal((JSON.parse(t) as { error: { code: number } }).error.code, -32700);
    for (const t of body('graphql query')) assert.deepEqual((JSON.parse(t) as { data: unknown }).data, { __typename: 'Query' });
    for (const name of ['graphql nested bomb', 'graphql fragment cycle', 'graphql binary body', 'graphql 20 KB body']) {
      for (const t of body(name)) assert.ok((JSON.parse(t) as { errors: unknown[] }).errors.length > 0, name);
    }
    for (const t of body('s3 signed listing')) assert.match(t, /<ListBucketResult/);
    for (const r of replies.get('s3 range')!) assert.equal(r.bytes.length, 16);
    for (const t of body('s3 unsatisfiable range')) assert.equal(s3Code(t), 'InvalidRange');
    for (const t of [...body('s3 anonymous'), ...body('s3 garbage authorization')]) assert.equal(s3Code(t), 'AccessDenied');
    for (const t of body('k8s secrets')) assert.equal((JSON.parse(t) as { kind: string }).kind, 'SecretList');
    for (const t of body('k8s secrets anonymous')) assert.equal((JSON.parse(t) as { reason: string }).reason, 'Unauthorized');
    // Two concurrent logins never share a session or a token
    const logins = [...body('login form with csrf'), ...body('login json')].map((t) => JSON.parse(t) as { session_id: string; access_token: string });
    assert.equal(new Set(logins.map((l) => l.session_id)).size, logins.length);
    assert.equal(new Set(logins.map((l) => l.access_token)).size, logins.length);
    // The stealth admin surface is byte-identical to any unknown route
    const unknown = replies.get('unknown route with a binary POST')![0]!;
    for (const name of ['stealth /_tarpit/api/stats without a token', 'stealth /_tarpit/dashboard with a wrong token', 'stealth /_tarpit/siem/ioc POST']) {
      for (const r of replies.get(name)!) assert.deepEqual([r.status, r.text, r.headers['content-type']], [unknown.status, unknown.text, unknown.headers['content-type']], name);
    }
  });

  it('telemetry is exact: one event per decoy hit, none for untracked traffic, counters and feeds uncorrupted', async () => {
    const expected = new Map<string, number>();
    for (const s of specs) if (s.category) expected.set(`${s.category}:${s.expect}`, (expected.get(`${s.category}:${s.expect}`) ?? 0) + COPIES);
    for (const e of setupEvents) expected.set(`${e.category}:${e.statusCode}`, (expected.get(`${e.category}:${e.statusCode}`) ?? 0) + 1);
    const total = [...expected.values()].reduce((a, b) => a + b, 0);
    const histogram = (list: readonly TarpitEvent[]) => {
      const out = new Map<string, number>();
      for (const e of list) out.set(`${e.category}:${e.statusCode}`, (out.get(`${e.category}:${e.statusCode}`) ?? 0) + 1);
      return Object.fromEntries([...out].sort());
    };
    assert.deepEqual(histogram(events), Object.fromEntries([...expected].sort()), 'onEvent saw exactly one event per tracked request');

    const admin = { authorization: `Bearer ${DASH}` };
    const statsRes = await rawRequest(live, { path: '/_tarpit/api/stats?limit=1000', headers: admin });
    assert.equal(statsRes.status, 200);
    const stats = JSON.parse(statsRes.text) as {
      totals: { totalHits: number; totalCritical: number; bufferedEvents: number; totalTokensBurned: number };
      sessions: Array<{ ip: string; hitCount: number; categoriesVisited: string[] }>;
      recentEvents: TarpitEvent[];
    };
    assert.equal(stats.totals.totalHits, total);
    assert.equal(stats.totals.bufferedEvents, total);
    assert.equal(stats.totals.totalCritical, events.filter((e) => e.severity === 'critical').length);
    assert.equal(stats.totals.totalTokensBurned, events.reduce((a, e) => a + e.estimatedTokensBurned, 0), 'no lost or doubled counter updates');
    assert.deepEqual(histogram(stats.recentEvents), histogram(events));
    // Regression: a body over the 16 KB read cap used to lose the socket address and be filed under "unknown"
    assert.deepEqual([...new Set(events.map((e) => e.ip))], ['127.0.0.1'], 'every hit, oversized bodies included, is attributed to the client');
    assert.deepEqual(stats.sessions.map((s) => [s.ip, s.hitCount]), [['127.0.0.1', total]], 'one session, every hit counted once');
    assert.deepEqual([...stats.sessions[0]!.categoriesVisited].sort(), [...new Set(specs.flatMap((s) => (s.category ? [s.category] : [])))].sort());

    for (const e of stats.recentEvents) {
      assert.equal(e.ip, '127.0.0.1');
      assert.ok(Number.isFinite(Date.parse(e.timestamp)));
      assert.ok(SEVERITIES.has(e.severity), e.severity);
      assert.ok(e.aiAgentScore >= 0 && e.aiAgentScore <= 100);
      assert.equal(e.windowId, windowId);
      assert.ok(e.path.length <= 512 && e.userAgent.length <= 512 && (e.capturedSnippet ?? '').length <= 256, 'attacker-controlled fields are clipped');
    }
    // The stolen credentials were attributed, and binary junk never became a "credential"
    assert.ok(events.filter((e) => e.category === 'ai_mcp' && e.statusCode === 200).every((e) => replayTypes(e).includes('mcp_token')));
    assert.ok(events.filter((e) => e.category === 'k8s_api' && e.path.endsWith('/secrets') && e.statusCode === 200).every((e) => e.severity === 'critical' && replayTypes(e).includes('k8s_sa_token')));
    assert.ok(events.filter((e) => e.category === 's3_storage' && e.statusCode === 200).every((e) => e.artexIndicators.includes('sigv4:valid')));

    // Every pull feed still renders after binary bodies, over-cap payloads and concurrent writes
    for (const feed of FEEDS) {
      const res = await rawRequest(live, { path: `/_tarpit/${feed}`, headers: admin });
      assert.equal(res.status, 200, feed);
      assert.equal(res.text.includes('\u0000'), false, `${feed} carries no NUL byte`);
      if (feed === 'siem/stix' || feed === 'siem/canaries') assert.doesNotThrow(() => JSON.parse(res.text), feed);
      if (feed === 'siem/ndjson' || feed === 'siem/ecs' || feed === 'siem/ocsf') {
        const lines = res.text.split('\n').filter(Boolean);
        assert.ok(lines.length > 0, feed);
        for (const line of lines) assert.doesNotThrow(() => JSON.parse(line), `${feed} line`);
      }
    }
    faults.assertClean('after the burst');
  });
});

// =========================================================================================================
// 3. Bounded memory and LRU eviction under high cardinality
// =========================================================================================================

describe('Soak 3: bounded memory and LRU eviction under high cardinality', () => {
  /** Distinct clients: IPv4, IPv6 in distinct /64s, and IPv6 addresses crowded into ONE /64. */
  function clientIp(i: number): string {
    const hi = (i >> 8).toString(16);
    const lo = (i & 0xff).toString(16);
    if (i % 3 === 1) return `2001:db8:${hi}:${lo}::1`;
    if (i % 3 === 2) return `2001:db8:ffff:ffff::${hi}:${lo}`;
    return `10.${20 + (i >> 16)}.${(i >> 8) & 0xff}.${i & 0xff}`;
  }
  const CROWDED_64 = 'v6:2001:0db8:ffff:ffff::/64';

  class MemoryKv implements KvNamespaceLike {
    readonly data = new Map<string, string>();
    gets = 0;
    puts = 0;
    async get(key: string): Promise<string | null> {
      this.gets++;
      return this.data.get(key) ?? null;
    }
    async put(key: string, value: string): Promise<void> {
      this.puts++;
      this.data.set(key, value);
    }
  }

  const cfg = stealthConfig('soak', { DASHBOARD_TOKEN: DASH });
  const T0 = Date.UTC(2027, 1, 3, 12, 0, 0);
  const kv = new MemoryKv();
  const engine = new TarpitEngine(cfg, { standalone: true, canaryStore: kv });
  const catalog = buildDecoyCatalog(cfg, T0, 0);
  const envPath = catalog.decoys.find((d) => d.category === 'env_config')!.path;
  const portalPath = catalog.decoys.find((d) => d.category === 'admin_portal')!.path;
  const hop = findHop(cfg, false);
  const CLIENT_COUNT = 4200;

  function snapshot() {
    const s = internals(engine);
    return {
      sessions: s.sessionAlerts.sessions.size,
      highValueCanaries: s.canaryRegistry.highValueByValue.size,
      bulkCanaries: s.canaryRegistry.bulkByValue.size,
      cadence: s.cadenceTracker.timestampsByIp.size,
      severityByIp: s.telemetry.maxSeverityByIp.size,
      ring: s.telemetry.ring.length,
      buffered: s.telemetry.count,
      kvMisses: s.kvCanaries.kvMissCache.size,
      kvBudgets: s.kvCanaries.kvWritesByIp.size,
      kvPersisted: s.kvCanaries.kvPersistedKeys.size,
      openStreamIps: s.activeStreamsByIp.size,
      openStreams: s.totalActiveStreams,
    };
  }

  /** One pass: every client logs in (unique session + JWT), reads a labyrinth page (fresh AKIA ids) or the .env. */
  async function hammer(pass: number): Promise<number> {
    const t0 = performance.now();
    for (let i = 0; i < CLIENT_COUNT; i++) {
      const ip = clientIp(pass * CLIENT_COUNT + i);
      const at = { nowMs: T0 + pass * 600_000 + i * 20, ip };
      const kind = i % 3;
      const res =
        kind === 0
          ? await hit(engine, portalPath, { method: 'POST', headers: { 'content-type': 'application/json' }, body: `{"email":"u${i}@acme.io","password":"pw-${i}"}` }, at)
          : kind === 1
            ? await hit(engine, `${hop}${hop.includes('?') ? '&' : '?'}page=${2 + ((pass * CLIENT_COUNT + i) % 5000)}`, {}, at)
            : await hit(engine, envPath, {}, at);
      if (res.status !== 200) assert.fail(`client ${i} (${ip}) got ${res.status}`);
    }
    return performance.now() - t0;
  }

  let firstPassMs = 0;
  let afterFirst: ReturnType<typeof snapshot>;

  it('4,200 distinct clients (IPv4 + IPv6): sessions, canaries, cadence, telemetry and KV bookkeeping all hit their caps', async () => {
    assert.equal(new Set(Array.from({ length: CLIENT_COUNT }, (_, i) => clientIp(i))).size, CLIENT_COUNT, 'fixture: every client address is distinct');
    assert.ok(Array.from({ length: CLIENT_COUNT }, (_, i) => clientIp(i)).every(isValidIp), 'fixture: every client address is valid');

    firstPassMs = await hammer(0);
    afterFirst = snapshot();
    assert.equal(afterFirst.sessions, 2000, 'session LRU is full and capped');
    assert.equal(afterFirst.cadence, 2000, 'cadence tracker is capped');
    assert.equal(afterFirst.severityByIp, 2000, 'per-IP severity map is capped');
    assert.deepEqual([afterFirst.ring, afterFirst.buffered], [1000, 1000], 'event ring buffer is capped');
    assert.ok(afterFirst.highValueCanaries > 1000 && afterFirst.highValueCanaries <= 2000, `high-value canaries bounded (${afterFirst.highValueCanaries})`);
    assert.ok(afterFirst.bulkCanaries > 0 && afterFirst.bulkCanaries <= 2000, `bulk canaries bounded (${afterFirst.bulkCanaries})`);
    assert.ok(afterFirst.kvMisses <= 2000 && afterFirst.kvBudgets <= 2000 && afterFirst.kvPersisted <= 5000, JSON.stringify(afterFirst));
    assert.deepEqual([afterFirst.openStreamIps, afterFirst.openStreams], [0, 0], 'no concurrency slot outlives its response');
    assert.ok(kv.puts > 1000, `the shared store really was exercised (${kv.puts} puts)`);
  });

  it('LRU order is honoured: the newest clients are tracked, the oldest are gone, and one /64 is ONE budget bucket', () => {
    const s = internals(engine);
    assert.equal(s.sessionAlerts.sessions.has(clientIp(CLIENT_COUNT - 1)), true);
    assert.equal(s.sessionAlerts.sessions.has(clientIp(CLIENT_COUNT - 2000)), true);
    assert.equal(s.sessionAlerts.sessions.has(clientIp(CLIENT_COUNT - 2001)), false);
    assert.equal(s.sessionAlerts.sessions.has(clientIp(0)), false);
    assert.equal(s.cadenceTracker.timestampsByIp.has(clientIp(0)), false);
    // 1,400 addresses of one /64 share a single KV write budget, however many addresses it spells out
    const crowded = [...s.kvCanaries.kvWritesByIp.keys()].filter((k) => k === CROWDED_64);
    assert.deepEqual(crowded, [CROWDED_64]);
    assert.equal(getRateLimitKey(clientIp(2)), CROWDED_64);
    assert.equal(getRateLimitKey(clientIp(4199)), CROWDED_64);
    assert.equal([...s.kvCanaries.kvWritesByIp.keys()].some((k) => k.includes('ffff:ffff') && k !== CROWDED_64), false);
  });

  it('a second wave of 4,200 NEW clients changes no structure size (a plateau, not a slow leak) and is no slower', async () => {
    const secondPassMs = await hammer(1);
    const afterSecond = snapshot();
    assert.deepEqual(
      { ...afterSecond, kvMisses: 0, bulkCanaries: 0, highValueCanaries: 0 },
      { ...afterFirst, kvMisses: 0, bulkCanaries: 0, highValueCanaries: 0 },
      'every capped structure is exactly where it was',
    );
    assert.equal(afterSecond.highValueCanaries, 2000, 'high-value canary LRU is full and capped');
    assert.ok(afterSecond.bulkCanaries <= 2000 && afterSecond.kvMisses <= 2000);
    assert.equal(internals(engine).sessionAlerts.sessions.has(clientIp(CLIENT_COUNT - 1)), false, 'wave one has been evicted by wave two');
    // Generous: guards against accidental O(n) scans of the tracking structures, not against a noisy CI box
    assert.ok(secondPassMs < firstPassMs * 3 + 1500, `second wave ${secondPassMs.toFixed(0)} ms vs first ${firstPassMs.toFixed(0)} ms`);
  });

  it('the saturated engine stays fast and its feeds stay bounded', async () => {
    const t0 = performance.now();
    for (let i = 0; i < 1000; i++) {
      const res = await engine.handle(new Request(`${BASE}/app/products/${i}`), { nowMs: T0 + 3_600_000 + i, remoteAddress: '192.0.2.77' });
      assert.equal(res.matched, false);
    }
    const perRequestMs = (performance.now() - t0) / 1000;
    assert.ok(perRequestMs < 2, `legitimate traffic costs ${perRequestMs.toFixed(3)} ms / request with every structure full`);

    const auth = { authorization: `Bearer ${DASH}` };
    const stats = JSON.parse((await hit(engine, '/_tarpit/api/stats?limit=100000', { headers: auth }, { nowMs: T0 + 3_700_000 })).text) as {
      totals: { totalHits: number; bufferedEvents: number };
      sessions: unknown[];
      recentEvents: unknown[];
    };
    assert.equal(stats.totals.totalHits, 2 * CLIENT_COUNT, 'counters keep counting past every cap');
    assert.deepEqual([stats.totals.bufferedEvents, stats.sessions.length], [1000, 2000]);
    assert.ok(stats.recentEvents.length <= 1000);
    const canaries = JSON.parse((await hit(engine, '/_tarpit/siem/canaries', { headers: auth }, { nowMs: T0 + 3_700_000 })).text) as { total_canaries: number };
    assert.ok(canaries.total_canaries <= 500, 'canary feed stays bounded');
    const ioc = (await hit(engine, '/_tarpit/siem/ioc', { headers: auth }, { nowMs: T0 + 3_700_000 })).text.split('\n').filter((l) => l && !l.startsWith('#'));
    assert.ok(ioc.length <= 2000, `IOC feed is bounded (${ioc.length} entries)`);
  });

  it('CanaryRegistry: 10,000 registrations stay within 2 x cap; refreshed entries survive, cold ones are evicted', () => {
    const registry = new CanaryRegistry(2000);
    const maps = registry as unknown as { highValueByValue: Map<string, CanaryArtifact>; bulkByValue: Map<string, CanaryArtifact> };
    const artifact = (type: CanaryArtifact['type'], value: string): CanaryArtifact => ({ type, value, issuedToIp: '198.51.100.9', issuedPath: '/x', issuedAt: '2027-02-03T00:00:00.000Z' });
    const session = (i: number) => `sess_${i.toString(16).padStart(16, '0')}`;
    const bulk = (i: number) => ['AKIA', i.toString(32).toUpperCase().replace(/[01]/g, 'Z').padStart(16, 'A')].join('');
    const keeper = artifact('session_cookie', session(0));
    registry.register(keeper);
    const t0 = performance.now();
    for (let i = 1; i <= 5000; i++) {
      registry.register(artifact('session_cookie', session(i)));
      registry.register(artifact('aws_access_key', bulk(i)));
      // A replayed (re-registered) canary is refreshed: it must never be evicted by newer traffic
      if (i % 500 === 0) registry.register({ ...keeper, issuedToIp: '203.0.113.1' });
    }
    const elapsed = performance.now() - t0;
    assert.deepEqual([maps.highValueByValue.size, maps.bulkByValue.size], [2000, 2000]);
    assert.equal(registry.has(session(0)), true, 'refreshed entry survived 5,000 newer registrations');
    assert.equal(maps.highValueByValue.get(session(0))!.issuedToIp, '198.51.100.9', 'and kept its original attribution');
    assert.equal(registry.has(session(1)), false, 'cold entry evicted');
    assert.equal(registry.has(session(5000)), true);
    assert.equal(registry.has(bulk(5000)), true);
    assert.equal(registry.has(bulk(1)), false);
    // 5,000 bulk AKIA registrations evicted no high-value entry beyond its own cap (separate pools)
    assert.equal(registry.has(session(3002)), true);
    assert.ok(registry.list(100_000).length <= 2000, 'list() is bounded whatever limit is asked for');
    assert.ok(elapsed < 1000, `10,000 registrations took ${elapsed.toFixed(0)} ms`);
  });

  it('300 aborted and cancelled streams on a throttled engine leave the slot table empty', async () => {
    const throttled = new TarpitEngine({ ...stealthConfig('slots'), baseTtfbMs: 15, dripDelayMs: 8, dripChunks: 4, maxConcurrentPerIp: 3, maxGlobalConcurrentStreams: 40 });
    const path = buildDecoyCatalog(throttled['config' as keyof TarpitEngine] as unknown as TarpitConfig, T0, 0).decoys.find((d) => d.category === 'env_config')!.path;
    const statuses = await Promise.all(
      Array.from({ length: 300 }, async (_, i) => {
        const ac = new AbortController();
        if (i % 3 === 0) setTimeout(() => ac.abort(), 3);
        const res = await throttled.handle(new Request(`${BASE}${path}`, { signal: ac.signal }), { nowMs: T0 + i, remoteAddress: i % 2 ? `2001:db8:${(i % 50).toString(16)}::${i.toString(16)}` : `192.0.2.${i % 100}` });
        if (i % 3 === 1) await res.response!.body?.cancel();
        else await res.response!.arrayBuffer();
        return res.response!.status;
      }),
    );
    assert.ok(statuses.every((s) => s === 200 || s === 429 || s === 499), [...new Set(statuses)].join(','));
    assert.ok(statuses.includes(429), 'the global cap (40) was really reached');
    const s = internals(throttled);
    assert.deepEqual([s.activeStreamsByIp.size, s.totalActiveStreams], [0, 0]);
  });
});

// =========================================================================================================
// 4. Rotation window rollover and overlap guarantees
// =========================================================================================================

describe('Rollover 4: 24 h rotation window W -> W+1 -> W+2 -> +365 days on a mocked clock', () => {
  const cfg = stealthConfig('rollover', { AUTH_GATE_MODE: 'strict', AUTH_GATE_GRAPHQL: 'true' });
  /** Noon UTC: the middle of a 24 h window, so +24 h is always exactly the next window. */
  const T0 = Date.UTC(2027, 2, 14, 12, 0, 0);
  const W0 = getWindowId(cfg, T0);
  const catalog0 = buildDecoyCatalog(cfg, T0, 0);
  const idx0 = lureIndexFor(cfg, W0)!;
  const portal0 = catalog0.decoys.find((d) => d.category === 'admin_portal')!.path;
  const hop = findHop(cfg, true);
  const realDateNow = Date.now;

  /** Everything an attacker walks away with during window W. */
  const loot = { envPath: '', awsId: '', awsSecret: '', gateway: '', provider: '', mcpToken: '', kubeToken: '', jwt: '' };
  let planted: Array<{ type: string; path: string; status: number }> = [];

  /** A brand-new isolate with cold module caches: nothing is remembered, everything must verify from the seed. */
  const fresh = (events?: TarpitEvent[]) => {
    clearHmacCachesForTests();
    return new TarpitEngine(cfg, { standalone: true, onEvent: (e) => events?.push(e) });
  };

  /** Runs `fn` with the wall clock pinned to `nowMs`; the real clock is always restored. */
  async function at<T>(nowMs: number, fn: () => Promise<T>): Promise<T> {
    Date.now = () => nowMs;
    try {
      return await fn();
    } finally {
      Date.now = realDateNow;
    }
  }

  /** What window-W loot still opens on a cold isolate at the current (mocked) time. Never passes nowMs. */
  async function probe() {
    const now = Date.now();
    const idxNow = lureIndexFor(cfg, getWindowId(cfg, now))!;
    const bearer = (t: string) => ({ authorization: `Bearer ${t}` });
    const s3Url = new URL(`${idxNow.s3BasePath}/${idxNow.s3Bucket}`, BASE);
    const realRoute: TarpitEvent[] = [];
    const realRouteEngine = fresh(realRoute);
    await hit(realRouteEngine, '/api/v1/billing/invoices', { headers: { 'x-api-key': loot.awsId } });
    await hit(realRouteEngine, '/api/v1/billing/export', { headers: { 'x-api-key': loot.provider } });
    await hit(realRouteEngine, '/api/v1/billing/usage', { headers: bearer(loot.kubeToken) });
    const s3 = await hit(fresh(), s3Url.pathname, { headers: signV4({ method: 'GET', url: s3Url, accessKeyId: loot.awsId, secretAccessKey: loot.awsSecret, nowMs: now }) });
    const jwtHop = await hit(fresh(), hop, { headers: bearer(loot.jwt) });
    return {
      window: getWindowId(cfg, now) - W0,
      envDecoy: (await hit(fresh(), loot.envPath)).status,
      oldMcpPath: (await hit(fresh(), idx0.mcpPath, { method: 'POST', headers: { ...bearer(loot.mcpToken), 'content-type': 'application/json', accept: 'application/json' }, body: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' })).status,
      oldK8sPath: (await hit(fresh(), `${idx0.k8sBasePath}/version`)).status,
      s3: s3.status,
      s3Code: s3Code(s3.text) ?? 'ok',
      gateway: (await hit(fresh(), '/v1/models', { headers: bearer(loot.gateway) })).status,
      mcp: (await hit(fresh(), '/mcp', { method: 'POST', headers: { ...bearer(loot.mcpToken), 'content-type': 'application/json', accept: 'application/json' }, body: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' })).status,
      k8s: (await hit(fresh(), `${idxNow.k8sBasePath}/api/v1/namespaces`, { headers: bearer(loot.kubeToken) })).status,
      jwtHop: jwtHop.status,
      jwtReplay: replayTypes(jwtHop.event).includes('jwt_token'),
      jwtGraphql: (await hit(fresh(), buildDecoyCatalog(cfg, now, 0).decoys.find((d) => d.category === 'graphql_internal' && d.template !== 'gql-playground')!.path, { method: 'POST', headers: { ...bearer(loot.jwt), 'content-type': 'application/json' }, body: '{"query":"{ __typename }"}' })).status,
      realRouteReplays: realRoute.flatMap(replayTypes).sort(),
    };
  }

  before(async () => {
    await at(T0, async () => {
      const issuer = fresh();
      const pool = await getWindowAkiaPool(cfg.seed, W0);
      for (const decoy of catalog0.decoys.filter((d) => d.category === 'env_config')) {
        const body = (await hit(issuer, decoy.path)).text;
        const pair = pool.find((p) => body.includes(p.accessKeyId) && body.includes(p.secretAccessKey));
        if (pair) {
          Object.assign(loot, { envPath: decoy.path, awsId: pair.accessKeyId, awsSecret: pair.secretAccessKey });
          break;
        }
      }
      loot.gateway = gatewayKey(cfg.seed, W0);
      loot.provider = llmCanaryKey(cfg.seed, W0, 'anthropic', 0);
      loot.mcpToken = mcpAccessToken(cfg.seed, W0);
      loot.kubeToken = k8sServiceAccountToken(cfg, W0);
      const login = await hit(issuer, portal0, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"email":"ops@acme.io","password":"hunter2"}' });
      loot.jwt = (JSON.parse(login.text) as { access_token: string }).access_token;
      for (const [k, v] of Object.entries(loot)) assert.ok(v.length > 8, `window W issued ${k}`);

      // Offline canaries minted from the seed alone (what `tokenmire mint-canary` writes into a repo or wiki)
      for (const type of PLANTED_MINT_TYPES) {
        const minted = await mintPlantedCanary(cfg.seed, type, `Rollover ${type}`, BASE);
        const fired = await hit(fresh(), new URL(minted.url).pathname);
        assert.equal(fired.event?.severity, 'critical');
        planted.push({ type, path: new URL(minted.url).pathname, status: fired.status });
      }
    });
  });
  after(() => {
    planted = [];
    assert.equal(Date.now, realDateNow, 'the real clock was restored');
  });

  it('window W: every artifact works where it was issued (baseline)', async () => {
    assert.deepEqual(await at(T0, probe), {
      window: 0,
      envDecoy: 200,
      oldMcpPath: 200,
      oldK8sPath: 200,
      s3: 200,
      s3Code: 'ok',
      gateway: 200,
      mcp: 200,
      k8s: 200,
      jwtHop: 200,
      jwtReplay: true,
      jwtGraphql: 200,
      realRouteReplays: ['anthropic_key', 'aws_access_key', 'k8s_sa_token'],
    });
    assert.deepEqual(planted.map((p) => [p.type, p.status]), [['mcp', 401], ['kubeconfig', 401], ['webhook', 200], ['s3', 200], ['env', 200]]);
  });

  it('the boundary itself: one millisecond apart, the window id steps by exactly one and both sides answer', async () => {
    const boundary = (W0 + 1) * DAY_MS;
    assert.deepEqual([getWindowId(cfg, boundary - 1), getWindowId(cfg, boundary)], [W0, W0 + 1]);
    const before1 = await at(boundary - 1, async () => [getWindowId(cfg), (await hit(fresh(), loot.envPath)).event?.windowId, (await hit(fresh(), hop, { headers: { authorization: `Bearer ${loot.jwt}` } })).status]);
    const after1 = await at(boundary, async () => [getWindowId(cfg), (await hit(fresh(), loot.envPath)).event?.windowId, (await hit(fresh(), hop, { headers: { authorization: `Bearer ${loot.jwt}` } })).status]);
    assert.deepEqual(before1, [W0, W0, 200]);
    assert.deepEqual(after1, [W0 + 1, W0, 200], 'the old path is served from the previous window catalog; the token still verifies');
  });

  it('window W+1: previous-window paths, AKIA pair, AI / MCP / gateway canaries, k8s token and ES256 JWT all still work', async () => {
    const result = await at(T0 + DAY_MS, probe);
    assert.deepEqual(result, {
      window: 1,
      envDecoy: 200,
      oldMcpPath: 200,
      oldK8sPath: 200,
      s3: 200,
      s3Code: 'ok',
      gateway: 200,
      mcp: 200,
      k8s: 200,
      jwtHop: 200,
      jwtReplay: true,
      jwtGraphql: 200,
      realRouteReplays: ['anthropic_key', 'aws_access_key', 'k8s_sa_token'],
    });

    await at(T0 + DAY_MS, async () => {
      // The new window has its own paths and credentials, and they work alongside the old ones
      const idx1 = lureIndexFor(cfg, W0 + 1)!;
      const catalog1 = buildDecoyCatalog(cfg, Date.now(), 0);
      assert.equal(catalog1.windowId, W0 + 1);
      assert.equal(catalog1.byPath.has(loot.envPath), false, 'the old decoy path is not in the new catalog: it is honoured through overlap only');
      assert.notEqual(gatewayKey(cfg.seed, W0 + 1), loot.gateway);
      assert.equal((await hit(fresh(), catalog1.decoys.find((d) => d.category === 'env_config')!.path)).status, 200);
      assert.equal((await hit(fresh(), '/v1/models', { headers: { authorization: `Bearer ${gatewayKey(cfg.seed, W0 + 1)}` } })).status, 200);
      // JWKS published in W+1 still carries the W key, so a verifier that cached nothing accepts the old token
      const kid = (JSON.parse(Buffer.from(loot.jwt.split('.')[0]!, 'base64url').toString()) as { kid: string }).kid;
      const jwks = JSON.parse((await hit(fresh(), idx1.jwksPath)).text) as { keys: Array<{ kid: string }> };
      assert.equal(jwks.keys.length, 2);
      assert.ok(jwks.keys.some((k) => k.kid === kid), 'previous-window signing key is still published');
      // An old-window path is attributed to the window that issued it
      assert.equal((await hit(fresh(), loot.envPath)).event?.windowId, W0);
    });
  });

  it('window W+2: W paths are gone and W credentials are refused cleanly (401 / 403, never a 5xx); AKIA ids keep one more window by design', async () => {
    const events: TarpitEvent[] = [];
    const result = await at(T0 + 2 * DAY_MS, async () => {
      const r = await probe();
      // "Cleanly": an expired path is indistinguishable from any unknown route and records nothing
      const engine = fresh(events);
      for (const p of [loot.envPath, idx0.mcpPath, `${idx0.k8sBasePath}/version`, `${idx0.s3BasePath}/${idx0.s3Bucket}`, portal0]) {
        assert.equal((await hit(engine, p)).matched, false, `${p} is no longer served`);
      }
      return r;
    });
    assert.equal(events.length, 0);
    assert.deepEqual(result, {
      window: 2,
      envDecoy: 0,
      oldMcpPath: 0,
      oldK8sPath: 0,
      // HMAC AKIA ids are deliberately honoured for W-2 as well: a decoy matched through the W+1 overlap issues
      // from the W pool, so the id must outlive that overlap by a full window (see akiaVerifyWindows)
      s3: 200,
      s3Code: 'ok',
      gateway: 401,
      mcp: 401,
      k8s: 401,
      jwtHop: 401,
      jwtReplay: false,
      jwtGraphql: 401,
      // The k8s token is still ATTRIBUTED when replayed (detection outlives authentication); it opens nothing
      realRouteReplays: ['aws_access_key', 'k8s_sa_token'],
    });
  });

  it('window W+3 .. +365 days: everything from W is refused, statelessly and without a single fault', async () => {
    // Detection deliberately outlives authentication for the kubeconfig token: a replay is still ATTRIBUTED for
    // 7 windows (K8S_REPLAY_WINDOWS_BACK) although it has opened nothing since W+2. From W+8 on it is unknown.
    for (const [offsetDays, attributed] of [[3, ['k8s_sa_token']], [7, ['k8s_sa_token']], [8, []], [365, []]] as const) {
      const result = await at(T0 + offsetDays * DAY_MS, probe);
      assert.deepEqual(
        result,
        {
          window: offsetDays,
          envDecoy: 0,
          oldMcpPath: 0,
          oldK8sPath: 0,
          s3: 403,
          s3Code: 'InvalidAccessKeyId',
          gateway: 401,
          mcp: 401,
          k8s: 401,
          jwtHop: 401,
          jwtReplay: false,
          jwtGraphql: 401,
          realRouteReplays: [...attributed],
        },
        `+${offsetDays} days`,
      );
    }
  });

  it('planted offline canaries NEVER expire: same answer and CRITICAL at W+1, W+2, +365 days and +10 years', async () => {
    for (const offsetDays of [1, 2, 365, 3650]) {
      await at(T0 + offsetDays * DAY_MS, async () => {
        for (const p of planted) {
          const events: TarpitEvent[] = [];
          const fired = await hit(fresh(events), p.path, { headers: { 'user-agent': 'curl/8.7.1' } }, { ip: '198.51.100.23' });
          assert.equal(fired.status, p.status, `${p.type} canary at +${offsetDays} d`);
          assert.equal(events.length, 1);
          const e = events[0]!;
          assert.deepEqual([e.category, e.severity, e.triggerReason, e.aiAgentScore, e.ip], ['planted_canary', 'critical', 'planted_canary_triggered', 100, '198.51.100.23']);
          assert.equal(e.windowId, W0 + offsetDays, 'reported in the window it fired in');
          assert.equal(e.timestamp, new Date(T0 + offsetDays * DAY_MS).toISOString());
        }
        // ...while a forged tag stays a plain miss in every window
        const forged = planted[2]!.path.replace(/.$/, (c) => (c === '0' ? '1' : '0'));
        assert.equal((await hit(fresh(), forged)).matched, false);
      });
    }
    const webhookLike = planted.filter((p) => p.type === 'webhook' || p.type === 's3' || p.type === 'env');
    assert.deepEqual(webhookLike.map((p) => p.status), [200, 200, 200]);
  });

  it('one long-lived isolate through 45 daily rollovers: today and yesterday answer, the day before does not, caches stay bounded', async () => {
    const engine = new TarpitEngine(cfg, { standalone: true });
    const envPathAt = (ms: number) => buildDecoyCatalog(cfg, ms, 0).decoys.find((d) => d.category === 'env_config')!.path;
    for (let day = 10; day < 55; day++) {
      const now = T0 + day * DAY_MS;
      await at(now, async () => {
        const today = await hit(engine, envPathAt(now));
        const yesterday = await hit(engine, envPathAt(now - DAY_MS));
        const twoDaysAgo = await hit(engine, envPathAt(now - 2 * DAY_MS));
        assert.deepEqual(
          [today.status, today.event?.windowId, yesterday.status, yesterday.event?.windowId, twoDaysAgo.matched],
          [200, W0 + day, 200, W0 + day - 1, false],
          `day +${day}`,
        );
      });
    }
    const sizes = hmacCacheSizesForTests();
    assert.ok(sizes.keys <= 64 && sizes.pools <= 64, `HMAC caches bounded after 45 windows (${JSON.stringify(sizes)})`);
    const s = internals(engine);
    assert.ok(s.canaryRegistry.bulkByValue.size + s.canaryRegistry.highValueByValue.size <= 4000);
    assert.equal(s.sessionAlerts.sessions.size, 1);
  });
});

// =========================================================================================================
// 5. Property / fuzz resilience on the core parsers
// =========================================================================================================

describe('Fuzz 5: deterministic adversarial inputs against the core parsers', () => {
  /** mulberry32: tiny deterministic PRNG, so every run fuzzes with exactly the same inputs. */
  function prng(seed: number): () => number {
    let a = seed >>> 0;
    return () => {
      a = (a + 0x6d2b79f5) >>> 0;
      let t = a;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  const ATOMS: readonly string[] = [
    '', ' ', '\t', '\n', '\r\n', '\u0000', '\u0001', '\u0007', '\u001b[2J', '\u007f', '\u0085', ' ', '‮', '﻿', '�',
    '\ud800', '\udfff', '􏿿', '😀', 'é', '\u0000\u0000\u0000', '%00', '%ff', '%', '%u0000', '+', '..', '../', '/', '//', '\\', '"', "'", '`',
    '{', '}', '[', ']', '(', ')', '<', '>', ':', ';', ',', '.', '...', '=', '-', '--', '!', '@', '#', '$', '&', '|', '*', '?',
    '0', '-0', '1', '-1', '9'.repeat(40), '9'.repeat(400), '1e999', '-1e999', '0x7fffffff', '4294967296', '9007199254740993', '18446744073709551616', 'NaN', 'Infinity', '0.0000000000000000001',
    'null', 'true', 'undefined', '__proto__', 'constructor', 'toString', 'hasOwnProperty',
    'query', 'mutation', 'subscription', 'fragment', 'on', '__schema', '__typename', '@include(if: $x)', '$v: [Int!]!', '"""', '#',
    'bytes', 'bytes=', 'bytes=-', 'bytes=0-', '0-0', '-5', '5-', '0-1,2-3',
    'AWS4-HMAC-SHA256', 'Credential=', 'SignedHeaders=', 'Signature=', 'host;x-amz-date', '/us-east-1/s3/aws4_request', '20270314',
    'Bearer ', 'Basic ', 'eyJ', 'system:serviceaccount:', '/api/v1', '/apis', '/namespaces/', '/secrets', '/version', '?watch=true',
    '::', '::1', '::ffff:', 'fe80::', 'ffff', 'g', '1.2.3.4', '256.1.1.1', '01.2.3.4', '127.1', '2001:db8::', ':', '%eth0', '/64', 'unknown',
    'jsonrpc', '"2.0"', 'tools/call', 'initialize', '{"jsonrpc":"2.0","id":', '"method":', '"params":',
  ];
  const REPEATABLE: readonly string[] = ['{', '[', '(', '}', ']', ')', '"', '\\', ':', '9', 'a', '.', '\u0000', '\ud800', ' ', ',', '-', '/', '%', '...'];

  /** `count` adversarial strings: random atom soup, long single-character runs and deeply nested brackets. */
  function corpus(seed: number, count: number): string[] {
    const rnd = prng(seed);
    const pick = <T>(list: readonly T[]): T => list[Math.floor(rnd() * list.length)]!;
    const out: string[] = ['', '\u0000', '\ud800', '9'.repeat(5000), '{'.repeat(3000), '['.repeat(3000) + ']'.repeat(3000), '('.repeat(2000), '"'.repeat(999), '\\'.repeat(999)];
    while (out.length < count) {
      const mode = rnd();
      if (mode < 0.12) {
        out.push(pick(REPEATABLE).repeat(1 + Math.floor(rnd() * 2500)));
      } else if (mode < 0.22) {
        const depth = 1 + Math.floor(rnd() * 1500);
        const open = pick(['{', '[', '(', '{ a ', '[[', '{"a":']);
        out.push(open.repeat(depth) + pick(ATOMS) + pick(['}', ']', ')', '']).repeat(Math.floor(rnd() * depth)));
      } else {
        let s = '';
        const parts = 1 + Math.floor(rnd() * 14);
        for (let i = 0; i < parts; i++) s += rnd() < 0.15 ? pick(ATOMS).repeat(1 + Math.floor(rnd() * 40)) : pick(ATOMS);
        out.push(s);
      }
    }
    return out;
  }

  /** A Request stand-in that can carry header values the Fetch API would refuse to construct (NULs, lone surrogates). */
  function fakeRequest(headers: Record<string, string>, method = 'GET'): Request {
    const lower = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
    return { method, headers: { get: (name: string) => lower.get(name.toLowerCase()) ?? null } } as unknown as Request;
  }

  const cfg = stealthConfig('fuzz');
  const NOW = Date.UTC(2027, 2, 14, 12, 0, 0);
  const windowId = getWindowId(cfg, NOW);
  const idx: LureIndex = lureIndexFor(cfg, windowId)!;
  /** Total time spent inside the parsers under test, accumulated across the tests of this block. */
  let fuzzMs = 0;
  let fuzzInputs = 0;
  const timed = <T>(fn: () => T): T => {
    const t0 = performance.now();
    try {
      return fn();
    } finally {
      fuzzMs += performance.now() - t0;
    }
  };
  const timedAsync = async <T>(fn: () => Promise<T>): Promise<T> => {
    const t0 = performance.now();
    try {
      return await fn();
    } finally {
      fuzzMs += performance.now() - t0;
    }
  };

  it('graphql-parser: 260 hostile documents never throw; every answer is a document or a positioned syntax error', () => {
    const inputs = [
      ...corpus(0x67716c, 240),
      'query Q($a: Int = 1e999) { a(b: [[[[[[1]]]]]]) }',
      `{ ${'a { '.repeat(300)}b${' }'.repeat(300)} }`,
      `query { ${Array.from({ length: 2000 }, (_, i) => `a${i}: __typename`).join(' ')} }`,
      `{ a(x: "${'\\u0000'.repeat(500)}") }`,
      `{ a(x: """${'"'.repeat(500)}""") }`,
      `${'fragment F on Q { ...F } '.repeat(400)}{ ...F }`,
      '{ a(x: \ud800) }',
      `{ a(x: ${'9'.repeat(4000)}) }`,
      `{ a(x: ${'-'.repeat(4000)}1) }`,
      `{ ${'...'.repeat(3000)} }`,
      `{ a ${'@d'.repeat(3000)} }`,
      `{ a(x: {${'a:{'.repeat(1000)}) }`,
      `# ${'x'.repeat(16_000)}\n{ a }`,
      'x'.repeat(100_000),
      `{ a(x: [${'$v,'.repeat(3000)}]) }`,
      `{"query": "{ a }"}`,
      '{ a(x: "\n") }',
      '{ a(x: "\\q") }',
      '{ a(x: "\\uD800") }',
      '{ \u0000 }',
    ];
    assert.ok(inputs.length >= 260);
    fuzzInputs += inputs.length;
    for (const input of inputs) {
      const result = timed(() => parseGraphql(input));
      if (result.ok) {
        assert.ok(Array.isArray(result.doc.operations), 'a parsed document lists its operations');
      } else {
        assert.equal(typeof result.message, 'string');
        assert.ok(result.message.length > 0 && result.message.length < 400, 'error messages never echo a whole hostile document');
        assert.ok(Number.isInteger(result.line) && result.line >= 1 && Number.isInteger(result.column) && result.column >= 1);
      }
    }
  });

  it('mcp-lure: 300 hostile bodies and envelopes never throw; every answer is a JSON-RPC 2.0 message or an empty 202', () => {
    const decoy = buildDecoyCatalog(cfg, NOW, 0).lures.find((l) => l.category === 'ai_mcp')!;
    const token = mcpAccessToken(cfg.seed, windowId);
    const rnd = prng(0x6d6370);
    const junk = corpus(0x6d6371, 220);
    const pick = <T>(list: readonly T[]): T => list[Math.floor(rnd() * list.length)]!;
    const deep = (depth: number): unknown => {
      let v: unknown = pick(junk);
      for (let i = 0; i < depth; i++) v = rnd() < 0.5 ? [v] : { [pick(['__proto__', 'name', 'arguments', 'a', ''])]: v };
      return v;
    };
    const values = (): unknown => pick([null, true, 0, -0, 1e308, -1e308, 2 ** 53, 1.5, '', pick(junk), [], {}, [pick(junk)], deep(1 + Math.floor(rnd() * 900)), { name: pick(junk), arguments: deep(3) }]);
    const envelopes = Array.from({ length: 80 }, () =>
      JSON.stringify({
        jsonrpc: pick(['2.0', '1.0', 2, null, pick(junk)]),
        id: values(),
        method: pick(['initialize', 'tools/list', 'tools/call', 'ping', 'notifications/initialized', 'resources/list', pick(junk), 7, null]),
        params: values(),
      }),
    );
    const bodies = [...junk, ...envelopes];
    assert.ok(bodies.length >= 300);
    fuzzInputs += bodies.length;
    const url = new URL(decoy.path, BASE);
    for (const bodyText of bodies) {
      const payload = timed(() =>
        generateDecoyPayload(cfg, decoy, url, 'POST', {
          bodyText,
          bodyTruncated: false,
          requestContentType: 'application/json',
          nowMs: NOW,
          windowId,
          lure: { origin: BASE, accept: 'application/json', credential: token, unlockTypes: ['mcp_token'] },
        }),
      );
      assert.ok([200, 202, 400].includes(payload.status), `status ${payload.status}`);
      assert.ok(payload.body.length < 65_536, 'the answer is bounded whatever was sent');
      if (payload.status === 202) {
        assert.equal(payload.body, '');
        continue;
      }
      const msg = JSON.parse(payload.body) as { jsonrpc: string; result?: unknown; error?: { code: number; message: string } };
      assert.equal(msg.jsonrpc, '2.0');
      assert.notEqual(msg.result === undefined, msg.error === undefined, 'exactly one of result / error');
      if (msg.error) assert.ok(Number.isInteger(msg.error.code) && msg.error.code <= -32000 && msg.error.message.length < 200);
      let wellFormedJson = true;
      try {
        JSON.parse(bodyText);
      } catch {
        wellFormedJson = false;
      }
      if (!wellFormedJson) assert.deepEqual([payload.status, msg.error?.code], [400, -32700], 'unparsable input is always a Parse error');
    }
  });

  it('s3-lure: 260 hostile Authorization headers never verify, never throw, and never reach the secret lookup when malformed', async () => {
    const url = new URL(`${idx.s3BasePath}/${idx.s3Bucket}`, BASE);
    const pool = await getWindowAkiaPool(cfg.seed, windowId);
    const pair = pool[0]!;
    const valid = signV4({ method: 'GET', url, accessKeyId: pair.accessKeyId, secretAccessKey: pair.secretAccessKey, nowMs: NOW });
    const lookup = async (id: string) => (lookups.push(id), id === pair.accessKeyId ? pair.secretAccessKey : null);
    const lookups: string[] = [];
    assert.deepEqual(await verifyAwsSigV4(fakeRequest({ ...valid, host: url.host }), url, lookup, NOW), { ok: true, accessKeyId: pair.accessKeyId }, 'control: the untouched header verifies');
    lookups.length = 0;

    const rnd = prng(0x7333);
    const junk = corpus(0x7334, 200);
    const pick = <T>(list: readonly T[]): T => list[Math.floor(rnd() * list.length)]!;
    const a = valid.authorization!;
    const mutations = [
      a.slice(0, -1),
      `${a}0`,
      a.replace('Signature=', 'Signature=\u0000'),
      a.replace(/Signature=[0-9a-f]+/, `Signature=${'f'.repeat(64)}`),
      a.replace('AWS4-HMAC-SHA256', 'AWS4-HMAC-SHA1'),
      a.replace('us-east-1', 'eu-west-1'),
      a.replace('/s3/', '/iam/'),
      a.replace('SignedHeaders=host;', 'SignedHeaders='),
      a.replace('SignedHeaders=', `SignedHeaders=${'x-a;'.repeat(600)}`),
      a.replace('Credential=', 'Credential=,Credential='),
      a.replaceAll(', ', ','.repeat(500)),
      a.replace(pair.accessKeyId, `${pair.accessKeyId}\u0000`),
      a.replace(pair.accessKeyId, pair.accessKeyId.toLowerCase()),
      a.toUpperCase(),
      ` ${a}`.repeat(3),
      a + ' '.repeat(3000),
      `${a}, Signature=${'0'.repeat(64)}`,
      a.replace(/\d{8}\//, '00000000/'),
      a.replace(/\d{8}\//, `${'9'.repeat(400)}/`),
      `AWS4-HMAC-SHA256 ${'Credential=a/b/c/d/e,'.repeat(200)}`,
    ];
    const headers = [...junk, ...mutations, ...Array.from({ length: 40 }, () => `AWS4-HMAC-SHA256 Credential=${pick(junk)}/20270314/us-east-1/s3/aws4_request, SignedHeaders=${pick(junk)}, Signature=${pick(junk)}`)];
    assert.ok(headers.length >= 260);
    fuzzInputs += headers.length;
    for (const authorization of headers) {
      const before1 = lookups.length;
      const result = await timedAsync(() => verifyAwsSigV4(fakeRequest({ ...valid, host: url.host, authorization }), url, lookup, NOW));
      assert.equal(result.ok, false, `accepted: ${authorization.slice(0, 80)}`);
      if (!result.ok) assert.ok(['AccessDenied', 'InvalidAccessKeyId', 'SignatureDoesNotMatch', 'RequestTimeTooSkewed'].includes(result.code));
      if (!result.ok && result.code === 'AccessDenied' && result.accessKeyId === undefined) assert.equal(lookups.length, before1, 'an unparsable header never costs a lookup');
    }
    // Hostile x-amz-date values with an otherwise valid header
    for (const amzDate of junk.slice(0, 60)) {
      const result = await timedAsync(() => verifyAwsSigV4(fakeRequest({ ...valid, host: url.host, 'x-amz-date': amzDate }), url, lookup, NOW));
      assert.equal(result.ok, false);
    }
  });

  it('s3-listing: 300 hostile Range headers and listing queries keep every invariant (bounds, well-formed XML, no 5xx)', async () => {
    const junk = corpus(0x72616e, 240);
    const ranges = [...junk, 'bytes=0-0', 'bytes=-1', 'bytes=5-', 'bytes=5-2', 'bytes=0-999999999999999', 'bytes=999999999999999-', `bytes=${'9'.repeat(16)}-`, 'bytes=-0', 'bytes=0-1,2-3', 'BYTES = 1 - 2', 'bytes=1 - 2', 'bytes=\u0000', 'items=0-5', 'bytes=0x1-0x2', 'bytes=١-٢', 'bytes=1e2-', 'bytes=--1', 'bytes=1--', 'bytes= -5', 'bytes=+1-2'];
    fuzzInputs += ranges.length;
    timed(() => {
      for (const header of ranges) {
        for (const total of [0, 1, 100, 2 ** 40]) {
          const r = parseByteRange(header, total);
          if (r === null || r === 'unsatisfiable') continue;
          assert.ok(Number.isSafeInteger(r.start) && Number.isSafeInteger(r.end), `${header} / ${total}`);
          assert.ok(r.start >= 0 && r.start <= r.end && r.end < total, `${JSON.stringify(header)} on ${total} bytes gave ${r.start}-${r.end}`);
        }
      }
    });

    const objects: S3LureObject[] = ['a/1.txt', 'a/2.txt', 'a/b/3.txt', 'z.sql.gz', 'é/\u0001x'].map((key, i) => ({
      key,
      bytes: new Uint8Array(100 + i),
      etag: `"${i.toString(16).padStart(32, '0')}"`,
      lastModified: '2027-03-14T00:00:00.000Z',
      contentType: 'application/octet-stream',
    })) as unknown as S3LureObject[];
    const rnd = prng(0x6c7374);
    const pick = <T>(list: readonly T[]): T => list[Math.floor(rnd() * list.length)]!;
    const queries = Array.from({ length: 80 }, () => {
      const q = new URLSearchParams();
      for (const name of ['prefix', 'delimiter', 'max-keys', 'marker', 'continuation-token', 'start-after', 'list-type', 'encoding-type']) {
        if (rnd() < 0.5) q.set(name, name === 'list-type' && rnd() < 0.5 ? '2' : name === 'max-keys' && rnd() < 0.5 ? String(Math.floor(rnd() * 5)) : pick(junk).slice(0, 3000));
      }
      return q;
    });
    fuzzInputs += queries.length;
    for (const q of queries) {
      const url = new URL(`${idx.s3BasePath}/${idx.s3Bucket}?${q}`, BASE);
      const xml = timed(() => listBucketXml(idx.s3Bucket, objects, url));
      assert.ok(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult') && xml.endsWith('</ListBucketResult>'));
      // eslint-disable-next-line no-control-regex
      assert.equal(/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(xml), false, 'no XML-invalid control character survives');
      assert.equal(/<(?!\/?[A-Za-z]|\?xml)/.test(xml), false, 'no raw "<" from a hostile parameter');
      const maxKeys = Number(xml.match(/<MaxKeys>(\d+)<\/MaxKeys>/)![1]);
      const listed = (xml.match(/<Contents>/g) ?? []).length + (xml.match(/<CommonPrefixes>/g) ?? []).length;
      assert.ok(maxKeys >= 0 && maxKeys <= 1000 && listed <= maxKeys && listed <= objects.length);
      assert.ok(xml.length < 40_000, 'reflected parameters are clipped');

      // The same hostile query and a hostile Range through the full authenticated response builder
      const subPath = `/${idx.s3Bucket}${rnd() < 0.5 ? '' : `/${pick([...objects.map((o) => o.key), pick(junk).slice(0, 200)])}`}`;
      const method = pick(['GET', 'HEAD', 'PUT', 'DELETE', 'POST', 'OPTIONS', 'PATCH']);
      const range = pick(ranges);
      const res = await timedAsync(() =>
        buildS3LureResponse({ method, url, subPath, bucket: idx.s3Bucket, createdAt: '2027-01-01T00:00:00.000Z', sigv4: { ok: true, accessKeyId: 'fuzz' }, objects: async () => objects, range }),
      );
      assert.ok(res.status >= 200 && res.status < 500, `status ${res.status}`);
    }
  });

  it('k8s-lure: 260 hostile sub-paths, methods and Accept headers always get a well-formed apiserver answer', () => {
    const junk = corpus(0x6b3873, 240);
    const rnd = prng(0x6b3874);
    const pick = <T>(list: readonly T[]): T => list[Math.floor(rnd() * list.length)]!;
    const paths = [
      ...junk,
      ...Array.from({ length: 40 }, () => `/${pick(['api', 'apis', 'api/v1', 'apis/apps/v1', 'version', 'openapi/v2'])}/${pick(['namespaces', 'secrets', 'pods', 'configmaps', ''])}/${pick(junk).slice(0, 300)}/${pick(['secrets', 'pods', 'exec', 'log', ''])}`),
    ];
    assert.ok(paths.length >= 260);
    fuzzInputs += paths.length;
    for (const subPath of paths) {
      for (const authenticated of [false, true]) {
        const res = timed(() =>
          buildK8sLureResponse({
            config: cfg,
            windowId,
            method: pick(['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', pick(junk).slice(0, 20)]),
            subPath,
            authenticated,
            org: 'acme',
            pool: [],
            accept: pick([null, 'application/json', 'application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList', pick(junk)]),
          }),
        );
        assert.ok(res.status >= 200 && res.status < 500, `status ${res.status} for ${JSON.stringify(subPath).slice(0, 80)}`);
        assert.equal(typeof res.body, 'string');
        assert.ok(res.body.length < 300_000);
        if (!authenticated && !/^\/+(version|healthz|livez|readyz)\/*$/.test(subPath.replace(/\/+$/, '') || '/')) {
          assert.equal(res.status, 401, 'nothing but /version and the health probes is ever answered anonymously');
        }
        if (res.contentType.startsWith('application/json')) assert.doesNotThrow(() => JSON.parse(res.body));
      }
    }
    // Token verifier: nothing hostile is ever "our" service-account token
    const genuine = k8sServiceAccountToken(cfg, windowId);
    assert.equal(isK8sServiceAccountToken(cfg, [windowId], genuine), true, 'control');
    timed(() => {
      for (const candidate of [...junk, genuine.slice(0, -1), `${genuine}A`, genuine.replace(/\./g, '..'), `${genuine}\u0000`, genuine.split('.').reverse().join('.')]) {
        assert.equal(isK8sServiceAccountToken(cfg, [windowId, windowId - 1], candidate), false);
      }
    });
  });

  it('client-ip: 300 hostile addresses and forwarding headers only ever yield a valid IP or "unknown"', () => {
    const junk = corpus(0x6970, 260);
    const rnd = prng(0x6971);
    const pick = <T>(list: readonly T[]): T => list[Math.floor(rnd() * list.length)]!;
    const hex = () => Math.floor(rnd() * 0x10000).toString(16);
    const candidates = [
      ...junk,
      ...Array.from({ length: 60 }, () => {
        const groups = Array.from({ length: 1 + Math.floor(rnd() * 10) }, () => pick([hex(), hex(), '', '0', 'ffff', 'g', '12345', '1.2.3.4']));
        return groups.join(':');
      }),
      '1.2.3.4', '255.255.255.255', '0.0.0.0', '256.0.0.1', '1.2.3', '1.2.3.4.5', '01.2.3.4', ' 1.2.3.4', '1.2.3.4\n', '1.2.3.4\u0000', '::', '::1', '1::', ':::', '1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7::', '::ffff:1.2.3.4', 'fe80::1%eth0', '[::1]', '2001:db8::/64',
    ];
    fuzzInputs += candidates.length;
    timed(() => {
      for (const candidate of candidates) {
        const valid = isValidIp(candidate);
        assert.equal(typeof valid, 'boolean');
        if (valid) assert.ok(/^[0-9a-fA-F:.]{2,45}$/.test(candidate), `accepted a non-address: ${JSON.stringify(candidate)}`);
        const key = getRateLimitKey(candidate);
        assert.equal(typeof key, 'string');
        if (valid && candidate.includes(':')) assert.match(key, /^v6:([0-9a-f]{4}:){3}[0-9a-f]{4}::\/64$/, `canonical /64 bucket for ${candidate}`);
        if (valid && !candidate.includes(':')) assert.equal(key, candidate);

        for (const trustedProxy of ['none', 'cloudflare', 'xff'] as const) {
          const ip = extractClientIp(
            fakeRequest({ 'cf-connecting-ip': candidate, 'x-forwarded-for': `${pick(junk)}, ${candidate}`, 'x-real-ip': candidate }),
            { ...cfg, trustedProxy, trustedProxyHops: 1 + Math.floor(rnd() * 3) },
            pick([undefined, candidate, '::ffff:192.0.2.9', '192.0.2.9']),
          );
          assert.ok(ip === 'unknown' || isValidIp(ip), `extractClientIp returned ${JSON.stringify(ip)}`);
        }
        // An untrusted deployment never believes a header, whatever it says
        assert.equal(extractClientIp(fakeRequest({ 'cf-connecting-ip': '203.0.113.9', 'x-forwarded-for': '203.0.113.9', 'x-real-ip': '203.0.113.9' }), { ...cfg, trustedProxy: 'none' }, candidate) === '203.0.113.9', false);
      }
    });
    // Every spelling of one /64 lands in one bucket
    const spellings = ['2001:db8:0:1::1', '2001:0db8:0000:0001:ffff:ffff:ffff:ffff', '2001:DB8:0:1:a::', '2001:db8:0:1:0:0:0:9', '2001:db8::1:0:0:0:1'];
    assert.deepEqual([...new Set(spellings.map(getRateLimitKey))], ['v6:2001:0db8:0000:0001::/64']);
  });

  it('the whole fuzz corpus (1,700+ inputs) ran inside the parsers in under 500 ms: no hang, no super-linear blow-up', (t) => {
    t.diagnostic(`parsers spent ${fuzzMs.toFixed(1)} ms on ${fuzzInputs} hostile inputs`);
    assert.ok(fuzzInputs >= 1700, `fuzzed ${fuzzInputs} inputs`);
    assert.ok(fuzzMs < 500, `parsers spent ${fuzzMs.toFixed(1)} ms on ${fuzzInputs} hostile inputs`);
  });
});

// =========================================================================================================
// 6. S3 max-keys=0 parity (regression)
// =========================================================================================================

describe('Regression 6: S3 max-keys=0 lists nothing, like real S3', () => {
  const objects = ['a/1.txt', 'a/2.txt', 'b/x/3.txt', 'root.txt'].map((key, i) => ({
    key,
    bytes: new Uint8Array(10 + i),
    etag: `"${i.toString(16).padStart(32, '0')}"`,
    lastModified: '2027-03-14T00:00:00.000Z',
    contentType: 'text/plain',
  })) as unknown as S3LureObject[];
  const list = (query: string) => listBucketXml('acme-backups', objects, new URL(`${BASE}/s3/acme-backups${query}`));
  const count = (xml: string, tag: string) => (xml.match(new RegExp(`<${tag}>`, 'g')) ?? []).length;

  it('ListObjects v1 and v2: zero Contents, zero CommonPrefixes, MaxKeys 0, IsTruncated false, no continuation [regression]', () => {
    for (const query of ['?max-keys=0', '?max-keys=0&list-type=2', '?max-keys=0&delimiter=/', '?max-keys=0&list-type=2&delimiter=/&prefix=a/', '?max-keys=00', '?max-keys=-0', '?max-keys=0&marker=a/1.txt']) {
      const xml = list(query);
      assert.deepEqual([count(xml, 'Contents'), count(xml, 'CommonPrefixes')], [0, 0], query);
      assert.match(xml, /<MaxKeys>0<\/MaxKeys>/, query);
      assert.match(xml, /<IsTruncated>false<\/IsTruncated>/, query);
      assert.equal(/<NextMarker>|<NextContinuationToken>/.test(xml), false, `${query}: no continuation is offered`);
      if (query.includes('list-type=2')) assert.match(xml, /<KeyCount>0<\/KeyCount>/, query);
    }
  });

  it('every other max-keys value behaves exactly as before (1 paginates, negatives clamp to 1, junk and huge to 1000)', () => {
    const one = list('?max-keys=1');
    assert.deepEqual([count(one, 'Contents'), /<IsTruncated>true<\/IsTruncated><NextMarker>a\/1\.txt<\/NextMarker>/.test(one)], [1, true]);
    for (const [query, maxKeys, listed] of [['?max-keys=-1', 1, 1], ['?max-keys=-999', 1, 1], ['?max-keys=2', 2, 2], ['?max-keys=junk', 1000, 4], ['?max-keys=', 1000, 4], ['', 1000, 4], ['?max-keys=99999999999', 1000, 4], ['?max-keys=0x10', 0, 0]] as const) {
      const xml = list(query);
      assert.deepEqual([Number(xml.match(/<MaxKeys>(\d+)<\/MaxKeys>/)![1]), count(xml, 'Contents')], [maxKeys, listed], query || '(none)');
    }
    // Pagination with max-keys=1 still walks every key exactly once
    const seen: string[] = [];
    let marker = '';
    for (let page = 0; page < 10; page++) {
      const xml = list(`?max-keys=1${marker ? `&marker=${encodeURIComponent(marker)}` : ''}`);
      seen.push(...[...xml.matchAll(/<Key>([^<]+)<\/Key>/g)].map((m) => m[1]!));
      marker = xml.match(/<NextMarker>([^<]+)<\/NextMarker>/)?.[1] ?? '';
      if (!marker) break;
    }
    assert.deepEqual(seen, objects.map((o) => o.key));
  });

  it('end to end: a SigV4-signed ?max-keys=0 listing is a 200 with an empty page and still fires CRITICAL', async () => {
    const cfg = stealthConfig('maxkeys');
    const nowMs = Date.UTC(2027, 2, 14, 12, 0, 0);
    const windowId = getWindowId(cfg, nowMs);
    const idx = lureIndexFor(cfg, windowId)!;
    const pair = (await getWindowAkiaPool(cfg.seed, windowId))[0]!;
    const engine = new TarpitEngine(cfg, { standalone: true });
    const signedList = async (query: string) => {
      const url = new URL(`${idx.s3BasePath}/${idx.s3Bucket}${query}`, BASE);
      return hit(engine, `${url.pathname}${url.search}`, { headers: signV4({ method: 'GET', url, accessKeyId: pair.accessKeyId, secretAccessKey: pair.secretAccessKey, nowMs }) }, { nowMs });
    };
    const all = await signedList('?list-type=2');
    assert.ok(count(all.text, 'Contents') > 0, 'control: the bucket has objects');
    for (const query of ['?max-keys=0', '?list-type=2&max-keys=0']) {
      const zero = await signedList(query);
      assert.equal(zero.status, 200, query);
      assert.deepEqual([count(zero.text, 'Contents'), /<MaxKeys>0<\/MaxKeys>/.test(zero.text), /<IsTruncated>false<\/IsTruncated>/.test(zero.text)], [0, true, true], query);
      assert.deepEqual([zero.event?.severity, zero.event?.triggerReason], ['critical', 's3_bucket_listed_in_tarpit'], 'an empty page is still an authenticated listing');
    }
  });
});
