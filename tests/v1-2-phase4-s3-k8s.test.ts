import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import http from 'node:http';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { GeneratedDecoy, KvNamespaceLike, TarpitConfig, TarpitEvent } from '../src/core/types.ts';
import { generateDecoyPayload } from '../src/core/decoy-responses.ts';
import { buildDecoyCatalog, getWindowId } from '../src/core/path-generator.ts';
import { getWindowAkiaPool } from '../src/core/hmac-canaries.ts';
import { lureIndexFor, matchInfraPrefix } from '../src/core/lure-paths.ts';
import { awsUriEncode, verifyAwsSigV4 } from '../src/core/s3-lure.ts';
import { isK8sServiceAccountToken, k8sServiceAccountToken } from '../src/core/k8s-lure.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';
import { createTarpitServer } from '../src/adapters/node.ts';

const BASE = 'https://app.example.com';
const T0 = Date.UTC(2026, 11, 24, 9, 0, 0);
const SEED = 'v1-2-phase4-s3-k8s-seed-0123456789';
const HOUR = 3_600_000;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function makeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  return {
    ...DEFAULT_CONFIG,
    seed: SEED,
    baseTtfbMs: 0,
    dripDelayMs: 0,
    dripChunks: 1,
    epochRefreshCooldownMin: 0,
    rotationWindowHours: 24,
    ...overrides,
  };
}

class CountingKv implements KvNamespaceLike {
  readonly store = new Map<string, string>();
  gets = 0;
  puts = 0;
  async get(key: string): Promise<string | null> {
    this.gets++;
    return this.store.get(key) ?? null;
  }
  async put(key: string, value: string): Promise<void> {
    this.puts++;
    this.store.set(key, value);
  }
}

interface Hit {
  status: number;
  text: string;
  bytes: Uint8Array;
  headers: Headers;
  matched: boolean;
  event?: TarpitEvent;
}

async function hit(engine: TarpitEngine, target: string, init: RequestInit = {}, nowMs = T0): Promise<Hit> {
  const pending: Array<Promise<unknown>> = [];
  const res = await engine.handle(new Request(new URL(target, BASE), init), {
    nowMs,
    remoteAddress: '203.0.113.44',
    waitUntil: (p) => pending.push(p),
  });
  const bytes = res.response ? new Uint8Array(await res.response.arrayBuffer()) : new Uint8Array();
  await Promise.all(pending);
  return {
    status: res.response?.status ?? 0,
    text: new TextDecoder().decode(bytes),
    bytes,
    headers: res.response?.headers ?? new Headers(),
    matched: res.matched,
    event: res.event,
  };
}

/**
 * Independent AWS SigV4 signer (node:crypto, written from the AWS spec, sharing no code with s3-lure.ts):
 * signs host, x-amz-content-sha256 and x-amz-date the way botocore / the AWS CLI do for S3 path-style calls.
 */
function signV4(opts: {
  method: string;
  url: URL;
  accessKeyId: string;
  secretAccessKey: string;
  nowMs: number;
  region?: string;
  host?: string;
}): Record<string, string> {
  const region = opts.region ?? 'us-east-1';
  const amzDate = new Date(opts.nowMs).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
  const date = amzDate.slice(0, 8);
  const payloadHash = createHash('sha256').update('').digest('hex');
  const host = opts.host ?? opts.url.host;
  const uri = opts.url.pathname
    .split('/')
    .map((s) => awsUriEncode(decodeURIComponent(s)))
    .join('/');
  const query = [...opts.url.searchParams]
    .map(([k, v]) => [awsUriEncode(k), awsUriEncode(v)] as const)
    .sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : 1) : a[0] < b[0] ? -1 : 1))
    .map(([k, v]) => `${k}=${v}`)
    .join('&');
  const signed = 'host;x-amz-content-sha256;x-amz-date';
  const canonical = [opts.method, uri, query, `host:${host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${amzDate}\n`, signed, payloadHash].join('\n');
  const scope = `${date}/${region}/s3/aws4_request`;
  const sts = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${createHash('sha256').update(canonical).digest('hex')}`;
  const h = (key: Buffer | string, msg: string) => createHmac('sha256', key).update(msg).digest();
  const kSigning = h(h(h(h(`AWS4${opts.secretAccessKey}`, date), region), 's3'), 'aws4_request');
  const signature = createHmac('sha256', kSigning).update(sts).digest('hex');
  return {
    authorization: `AWS4-HMAC-SHA256 Credential=${opts.accessKeyId}/${scope}, SignedHeaders=${signed}, Signature=${signature}`,
    'x-amz-content-sha256': payloadHash,
    'x-amz-date': amzDate,
  };
}

/** What an attacker reads from the served .env decoy: the AWS pair plus the S3 endpoint and bucket. */
async function lootEnv(cfg: TarpitConfig) {
  const engine = new TarpitEngine(cfg);
  const env = buildDecoyCatalog(cfg, T0, 0).decoys.find((d) => d.category === 'env_config' && !/\.(json|ya?ml|toml|ini|conf|properties)$/i.test(d.path));
  assert.ok(env, 'a dotenv-format env_config decoy exists');
  const res = await hit(engine, env.path);
  assert.equal(res.status, 200);
  const val = (name: string) => res.text.match(new RegExp(`^${name}=(.+)$`, 'm'))?.[1];
  return {
    accessKeyId: val('AWS_ACCESS_KEY_ID')!,
    secretAccessKey: val('AWS_SECRET_ACCESS_KEY')!,
    endpoint: val('S3_ENDPOINT_URL')!,
    bucket: val('S3_BUCKET')!,
    text: res.text,
  };
}

const s3Code = (xml: string) => xml.match(/<Error><Code>([A-Za-z]+)<\/Code>/)?.[1];

/** Tiny block-YAML reader for the kubeconfig subset (maps, "- " sequences of maps, scalars, comments). */
function parseYamlSubset(text: string): unknown {
  type Frame = { indent: number; value: Record<string, unknown> | unknown[] };
  const root: Record<string, unknown> = {};
  const stack: Frame[] = [{ indent: -1, value: root }];
  const scalar = (raw: string): unknown => {
    const v = raw.trim();
    if (/^".*"$/.test(v)) return JSON.parse(v);
    if (v === '{}') return {};
    assert.ok(!/^[[{&*!|>'"%@`]/.test(v) && !/:\s|\s#/.test(v), `unquoted scalar must be plain: ${v}`);
    return v;
  };
  for (const line of text.split('\n')) {
    if (!line.trim() || line.trimStart().startsWith('#')) continue;
    const m = line.match(/^( *)(- )?([A-Za-z][\w.-]*):(?: (.*))?$/);
    assert.ok(m, `not a valid block-YAML line: ${JSON.stringify(line)}`);
    // A "- key:" item opens a mapping at the dash column; its keys sit two columns further in
    const dash = m[1]!.length;
    const indent = dash + (m[2] ? 2 : 0);
    while (stack.length > 1 && stack.at(-1)!.indent >= (m[2] ? dash : indent)) stack.pop();
    let parent = stack.at(-1)!.value;
    if (m[2]) {
      assert.ok(Array.isArray(parent), `sequence item without a sequence: ${line}`);
      const item: Record<string, unknown> = {};
      parent.push(item);
      stack.push({ indent: dash, value: item });
      parent = item;
    }
    assert.ok(!Array.isArray(parent), `mapping key inside a sequence: ${line}`);
    if (m[4] === undefined) {
      const child: Record<string, unknown> | unknown[] = ['clusters', 'contexts', 'users'].includes(m[3]!) ? [] : {};
      parent[m[3]!] = child;
      stack.push({ indent, value: child });
    } else {
      parent[m[3]!] = scalar(m[4]);
    }
  }
  return root;
}

describe('v1.2 Phase 4: S3 / Kubernetes lure paths', () => {
  it('derives seed-drawn S3 and K8s bases (never bare /s3 or /k8s) without changing the 13 v2 lures', () => {
    const seen = { s3: new Set<string>(), k8s: new Set<string>() };
    for (let i = 0; i < 60; i++) {
      const cfg = makeConfig({ seed: `phase4-paths-${i}`, organizationHint: i % 2 ? 'Acme Corp' : undefined });
      const catalog = buildDecoyCatalog(cfg, T0, 0);
      assert.equal(catalog.lures.length, 13, 'catalog.lures keeps its 13 exact-path lures');
      const idx = lureIndexFor(cfg, catalog.windowId)!;
      for (const base of [idx.s3BasePath, idx.k8sBasePath]) {
        assert.match(base, /^(\/[a-z0-9][a-z0-9_-]*){2,}$/, base);
        assert.ok(!['/s3', '/k8s'].includes(base) && !catalog.byPath.has(base), base);
      }
      assert.match(idx.s3Bucket, /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/);
      assert.deepEqual(lureIndexFor(cfg, catalog.windowId), idx, 'deterministic');
      seen.s3.add(idx.s3BasePath);
      seen.k8s.add(idx.k8sBasePath);
    }
    assert.ok(seen.s3.size > 20 && seen.k8s.size > 20, 'polymorphic across seeds');
    const idx = lureIndexFor(makeConfig(), getWindowId(makeConfig(), T0))!;
    assert.deepEqual(matchInfraPrefix(`${idx.s3BasePath}/b/k`, idx), { kind: 's3', base: idx.s3BasePath, subPath: '/b/k' });
    assert.deepEqual(matchInfraPrefix(idx.k8sBasePath, idx), { kind: 'k8s', base: idx.k8sBasePath, subPath: '/' });
    assert.equal(matchInfraPrefix(`${idx.k8sBasePath}x/api`, idx), null, 'segment boundary required');
    assert.equal(lureIndexFor(makeConfig({ enableAiLures: false }), 0), null);
  });

  it('advertises S3_ENDPOINT_URL (+ bucket) in every env format and terraform-state, only when AI lures are on', () => {
    const cfg = makeConfig();
    const windowId = getWindowId(cfg, T0);
    const idx = lureIndexFor(cfg, windowId)!;
    const endpoint = `${BASE}${idx.s3BasePath}`;
    const render = (c: TarpitConfig, d: GeneratedDecoy) =>
      generateDecoyPayload(c, d, new URL(d.path, BASE), 'GET', { nowMs: T0, windowId }).body;
    const env = (p: string): GeneratedDecoy => ({ path: p, category: 'env_config', template: 'env', label: 'env', advertisedInRobots: false });
    const dotenv = render(cfg, env('/.env.production'));
    assert.match(dotenv, new RegExp(`^S3_ENDPOINT_URL=${endpoint.replace(/[./]/g, '\\$&')}$`, 'm'));
    assert.match(dotenv, new RegExp(`^S3_BUCKET=${idx.s3Bucket}$`, 'm'));
    assert.equal(JSON.parse(render(cfg, env('/c/app.json'))).storage.s3_endpoint_url, endpoint);
    for (const p of ['/c/app.yaml', '/c/app.toml', '/c/app.ini']) assert.ok(render(cfg, env(p)).includes(endpoint), p);
    const tf = JSON.parse(render(cfg, { path: '/tf/prod.tfstate', category: 'crypto_infra', template: 'terraform-state', label: 'tf', advertisedInRobots: false }));
    assert.deepEqual(tf.outputs.s3_endpoint_url, { value: endpoint, type: 'string' });
    assert.equal(tf.outputs.s3_bucket.value, idx.s3Bucket);

    const off = makeConfig({ enableAiLures: false });
    assert.ok(!render(off, env('/.env.production')).includes('S3_ENDPOINT_URL'));
    const tfOff = JSON.parse(render(off, { path: '/tf/prod.tfstate', category: 'crypto_infra', template: 'terraform-state', label: 'tf', advertisedInRobots: false }));
    assert.equal(tfOff.outputs.s3_endpoint_url, undefined);
  });
});

describe('v1.2 Phase 4: AWS SigV4 verification', () => {
  it('matches the AWS-published SigV4 test vectors (GET Object with Range, ListObjects with a query)', async () => {
    const secret = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
    const lookup = async (id: string) => (id === 'AKIAIOSFODNN7EXAMPLE' ? secret : null);
    const now = Date.UTC(2013, 4, 24);
    const emptyHash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    const getUrl = new URL('https://examplebucket.s3.amazonaws.com/test.txt');
    const getReq = new Request(getUrl, {
      headers: {
        authorization:
          'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41',
        range: 'bytes=0-9',
        'x-amz-content-sha256': emptyHash,
        'x-amz-date': '20130524T000000Z',
      },
    });
    assert.deepEqual(await verifyAwsSigV4(getReq, getUrl, lookup, now), { ok: true, accessKeyId: 'AKIAIOSFODNN7EXAMPLE' });
    const listUrl = new URL('https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J');
    const listReq = new Request(listUrl, {
      headers: {
        authorization:
          'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7',
        'x-amz-content-sha256': emptyHash,
        'x-amz-date': '20130524T000000Z',
      },
    });
    assert.equal((await verifyAwsSigV4(listReq, listUrl, lookup, now)).ok, true);
    // Range changed after signing: the vector no longer verifies
    const tampered = new Request(getUrl, { headers: { ...Object.fromEntries(getReq.headers), range: 'bytes=0-99' } });
    assert.deepEqual(await verifyAwsSigV4(tampered, getUrl, lookup, now), { ok: false, code: 'SignatureDoesNotMatch', accessKeyId: 'AKIAIOSFODNN7EXAMPLE' });
    assert.equal((await verifyAwsSigV4(getReq, getUrl, lookup, now + 16 * 60_000)).ok, false, '15-minute skew window');
  });

  it('rejects malformed Authorization headers without a secret lookup', async () => {
    let lookups = 0;
    const lookup = async () => {
      lookups++;
      return 'x';
    };
    const url = new URL(`${BASE}/b/k`);
    const bad = [
      '',
      'Bearer abc',
      'AWS4-HMAC-SHA256 Credential=AKIA/20261224/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00',
      'AWS4-HMAC-SHA256 Credential=AKIAAAAAAAAAAAAAAAAA/20261224/us-east-1/ec2/aws4_request, SignedHeaders=host, Signature=' + '0'.repeat(64),
      'AWS4-HMAC-SHA256 Credential=AKIAAAAAAAAAAAAAAAAA/20261224/us-east-1/s3/aws4_request, SignedHeaders=x-amz-date, Signature=' + '0'.repeat(64),
      `AWS4-HMAC-SHA256 ${'x'.repeat(3000)}`,
    ];
    for (const authorization of bad) {
      const res = await verifyAwsSigV4(new Request(url, { headers: authorization ? { authorization, 'x-amz-date': '20261224T090000Z' } : {} }), url, lookup, T0);
      assert.deepEqual(res.ok ? 'ok' : res.code, 'AccessDenied', authorization.slice(0, 40));
    }
    assert.equal(lookups, 0);
  });
});

describe('v1.2 Phase 4: S3 lure (MinIO / Ceph, SigV4-gated)', () => {
  const cfg = makeConfig();

  it('a validly signed ListObjects on a FRESH isolate (zero KV) returns the backup listing and fires CRITICAL', async () => {
    const loot = await lootEnv(cfg);
    assert.match(loot.accessKeyId, /^AKIA[A-Z2-7]{16}$/);
    const pool = await getWindowAkiaPool(SEED, getWindowId(cfg, T0));
    assert.ok(pool.some((p) => p.accessKeyId === loot.accessKeyId && p.secretAccessKey === loot.secretAccessKey), 'the .env pair is an HMAC pool pair');
    const listUrl = new URL(`${loot.endpoint}/${loot.bucket}`);
    assert.equal(listUrl.origin, BASE, 'same-origin endpoint');

    const kv = new CountingKv();
    const events: TarpitEvent[] = [];
    const fresh = new TarpitEngine(cfg, { canaryStore: kv, onEvent: (e) => events.push(e) });
    const res = await hit(fresh, listUrl.pathname, { headers: signV4({ method: 'GET', url: listUrl, ...loot, nowMs: T0 }) });
    assert.equal(res.status, 200, res.text);
    assert.equal(res.headers.get('content-type'), 'application/xml');
    assert.equal(res.headers.get('server'), 'MinIO');
    assert.match(res.headers.get('x-amz-request-id') ?? '', /^[0-9A-F]{16}$/);
    assert.match(res.headers.get('x-amz-id-2') ?? '', /^[0-9a-f]{64}$/);
    assert.match(res.text, new RegExp(`^<\\?xml version="1.0" encoding="UTF-8"\\?>\\n<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>${loot.bucket}</Name>`));
    const keys = [...res.text.matchAll(/<Key>([^<]+)<\/Key>/g)].map((m) => m[1]);
    assert.deepEqual(keys, ['ai-evals/export.json.gz', 'db-snapshots/prod-latest.sql.gz', 'terraform/prod.tfstate'], 'lexicographic, like real S3');
    assert.equal(events.length, 1);
    assert.equal(events[0]!.severity, 'critical');
    assert.equal(events[0]!.triggerReason, 's3_bucket_listed_in_tarpit');
    assert.equal(events[0]!.category, 's3_storage');
    assert.ok(events[0]!.artexIndicators.includes('sigv4:valid') && events[0]!.artexIndicators.includes('lure:s3:list_objects'));
    assert.equal(kv.puts, 0, 'nothing is persisted: verification is stateless');

    // ListObjectsV2 with a prefix
    const v2Url = new URL(`${loot.endpoint}/${loot.bucket}?list-type=2&prefix=terraform%2F`);
    const v2 = await hit(new TarpitEngine(cfg), `${v2Url.pathname}${v2Url.search}`, { headers: signV4({ method: 'GET', url: v2Url, ...loot, nowMs: T0 }) });
    assert.equal(v2.status, 200, v2.text);
    assert.match(v2.text, /<KeyCount>1<\/KeyCount>/);
    assert.deepEqual([...v2.text.matchAll(/<Key>([^<]+)<\/Key>/g)].map((m) => m[1]), ['terraform/prod.tfstate']);

    // ListBuckets at the endpoint root
    const rootUrl = new URL(`${loot.endpoint}/`);
    const root = await hit(new TarpitEngine(cfg), rootUrl.pathname, { headers: signV4({ method: 'GET', url: rootUrl, ...loot, nowMs: T0 }) });
    assert.equal(root.status, 200, root.text);
    assert.match(root.text, new RegExp(`<ListAllMyBucketsResult[^>]*>.*<Name>${loot.bucket}</Name>`));
    assert.equal(root.event!.severity, 'critical');
  });

  it('GetObject returns the synthetic backup with an ETag / size matching the listing, fires CRITICAL; HEAD matches', async () => {
    const loot = await lootEnv(cfg);
    const listUrl = new URL(`${loot.endpoint}/${loot.bucket}`);
    const listing = (await hit(new TarpitEngine(cfg), listUrl.pathname, { headers: signV4({ method: 'GET', url: listUrl, ...loot, nowMs: T0 }) })).text;
    const meta = new Map(
      [...listing.matchAll(/<Key>([^<]+)<\/Key>.*?<ETag>([^<]+)<\/ETag><Size>(\d+)<\/Size>/g)].map((m) => [m[1]!, { etag: m[2]!.replace(/&quot;/g, '"'), size: Number(m[3]) }]),
    );
    for (const key of ['terraform/prod.tfstate', 'db-snapshots/prod-latest.sql.gz', 'ai-evals/export.json.gz']) {
      const objUrl = new URL(`${loot.endpoint}/${loot.bucket}/${key}`);
      const events: TarpitEvent[] = [];
      const engine = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
      const res = await hit(engine, objUrl.pathname, { headers: signV4({ method: 'GET', url: objUrl, ...loot, nowMs: T0 }) });
      assert.equal(res.status, 200, `${key}: ${res.text.slice(0, 200)}`);
      assert.equal(res.headers.get('etag'), meta.get(key)!.etag, `${key} ETag matches the listing`);
      assert.equal(res.bytes.length, meta.get(key)!.size);
      assert.equal(Number(res.headers.get('content-length')), res.bytes.length);
      assert.equal(res.headers.get('server'), 'MinIO');
      assert.equal(events[0]!.severity, 'critical');
      assert.equal(events[0]!.triggerReason, 's3_object_fetched_in_tarpit');
      const body = key.endsWith('.gz') ? gunzipSync(res.bytes).toString('utf8') : res.text;
      if (key === 'terraform/prod.tfstate') {
        const tf = JSON.parse(body) as { resources: Array<{ type: string; instances: Array<{ attributes: { id?: string } }> }> };
        const id = tf.resources.find((r) => r.type === 'aws_iam_access_key')!.instances[0]!.attributes.id!;
        // The fetched key is itself a stateless canary: replaying it on another fresh isolate fires
        const replayEvents: TarpitEvent[] = [];
        await hit(new TarpitEngine(cfg, { onEvent: (e) => replayEvents.push(e) }), '/api/v2/billing', { headers: { 'x-api-key': id } });
        assert.ok(replayEvents[0]?.artexIndicators.includes('canary:replayed:aws_access_key'), 'tfstate AKIA replay detected');
      }
      if (key.startsWith('db-')) assert.match(body, /^-- PostgreSQL database dump/);
      if (key.startsWith('ai-')) assert.ok(Array.isArray((JSON.parse(body) as { runs: unknown[] }).runs));
      const head = await hit(new TarpitEngine(cfg), objUrl.pathname, { method: 'HEAD', headers: signV4({ method: 'HEAD', url: objUrl, ...loot, nowMs: T0 }) });
      assert.equal(head.status, 200);
      assert.equal(head.bytes.length, 0);
      assert.equal(Number(head.headers.get('content-length')), meta.get(key)!.size);
    }
  });

  it('missing, tampered, wrong-secret, unknown-key, replayed-elsewhere and skewed SigV4 all get 403 XML and never list', async () => {
    const loot = await lootEnv(cfg);
    const url = new URL(`${loot.endpoint}/${loot.bucket}`);
    const good = signV4({ method: 'GET', url, ...loot, nowMs: T0 });
    const flip = (sig: string) => sig.replace(/Signature=([0-9a-f])/, (_m, c: string) => `Signature=${c === '0' ? '1' : '0'}`);
    const otherUrl = new URL(`${loot.endpoint}/${loot.bucket}/terraform/prod.tfstate`);
    const cases: Array<[string, Record<string, string>, string, string]> = [
      ['missing', {}, url.pathname, 'AccessDenied'],
      ['tampered signature', { ...good, authorization: flip(good.authorization!) }, url.pathname, 'SignatureDoesNotMatch'],
      ['wrong secret', signV4({ method: 'GET', url, accessKeyId: loot.accessKeyId, secretAccessKey: `${loot.secretAccessKey.slice(0, -1)}X`, nowMs: T0 }), url.pathname, 'SignatureDoesNotMatch'],
      ['unknown key id', signV4({ method: 'GET', url, accessKeyId: 'AKIAZZZZZZZZZZZZZZZZ', secretAccessKey: loot.secretAccessKey, nowMs: T0 }), url.pathname, 'InvalidAccessKeyId'],
      ['signed for another path', good, otherUrl.pathname, 'SignatureDoesNotMatch'],
      ['tampered date', { ...good, 'x-amz-date': good['x-amz-date']!.replace(/\d{2}Z$/, '59Z') }, url.pathname, 'SignatureDoesNotMatch'],
      ['skewed (20 min old)', signV4({ method: 'GET', url, ...loot, nowMs: T0 - 20 * 60_000 }), url.pathname, 'RequestTimeTooSkewed'],
      ['region mismatch is still a valid scope but a different key', signV4({ method: 'GET', url, ...loot, nowMs: T0, region: 'eu-west-1' }), url.pathname, ''],
    ];
    for (const [name, headers, target, code] of cases) {
      const events: TarpitEvent[] = [];
      const res = await hit(new TarpitEngine(cfg, { onEvent: (e) => events.push(e) }), target, { headers });
      if (!code) {
        assert.equal(res.status, 200, `${name}: MinIO accepts any region in the scope`);
        continue;
      }
      assert.equal(res.status, 403, name);
      assert.equal(res.headers.get('content-type'), 'application/xml', name);
      assert.equal(s3Code(res.text), code, name);
      assert.ok(!res.text.includes('<Contents>') && !res.text.includes('<ListBucketResult'), `${name}: nothing listed`);
      assert.equal(res.matched, true);
      assert.ok(!['s3_bucket_listed_in_tarpit', 's3_object_fetched_in_tarpit'].includes(events[0]!.triggerReason), name);
    }
  });

  it('honours the BYO honey AWS pair, rejects writes, and 404s unknown buckets / keys (all with valid SigV4)', async () => {
    const honey = {
      honeyAwsAccessKeyId: ['AKIA', 'HONEYPHASEFOUR23'].join(''),
      honeyAwsSecretAccessKey: ['HoneyPhase4/Secret+Key', '0123456789abcdefgh'].join(''),
    };
    const hcfg = makeConfig(honey);
    const idx = lureIndexFor(hcfg, getWindowId(hcfg, T0))!;
    const creds = { accessKeyId: honey.honeyAwsAccessKeyId, secretAccessKey: honey.honeyAwsSecretAccessKey };
    const url = new URL(`${BASE}${idx.s3BasePath}/${idx.s3Bucket}`);
    const ok = await hit(new TarpitEngine(hcfg), url.pathname, { headers: signV4({ method: 'GET', url, ...creds, nowMs: T0 }) });
    assert.equal(ok.status, 200, ok.text);
    assert.equal(ok.event!.triggerReason, 's3_bucket_listed_in_tarpit');
    assert.ok(!JSON.stringify(ok.event).includes(honey.honeyAwsSecretAccessKey) && !JSON.stringify(ok.event).includes(honey.honeyAwsAccessKeyId));

    const put = new URL(`${url.href}/upload.txt`);
    const w = await hit(new TarpitEngine(hcfg), put.pathname, { method: 'PUT', headers: signV4({ method: 'PUT', url: put, ...creds, nowMs: T0 }), body: 'x' });
    assert.equal(w.status, 403);
    assert.equal(s3Code(w.text), 'AccessDenied');
    const nb = new URL(`${BASE}${idx.s3BasePath}/not-our-bucket`);
    const r1 = await hit(new TarpitEngine(hcfg), nb.pathname, { headers: signV4({ method: 'GET', url: nb, ...creds, nowMs: T0 }) });
    assert.equal(r1.status, 404);
    assert.equal(s3Code(r1.text), 'NoSuchBucket');
    const nk = new URL(`${url.href}/nope/missing.sql`);
    const r2 = await hit(new TarpitEngine(hcfg), nk.pathname, { headers: signV4({ method: 'GET', url: nk, ...creds, nowMs: T0 }) });
    assert.equal(r2.status, 404);
    assert.equal(s3Code(r2.text), 'NoSuchKey');
    assert.match(r2.text, /<Resource>[^<]+missing\.sql<\/Resource>/);
  });

  it('keeps answering the previous window\'s endpoint and keys across a rotation rollover', async () => {
    const loot = await lootEnv(cfg);
    const url = new URL(`${loot.endpoint}/${loot.bucket}`);
    const later = T0 + 24 * HOUR;
    const res = await hit(new TarpitEngine(cfg), url.pathname, { headers: signV4({ method: 'GET', url, ...loot, nowMs: later }) }, later);
    assert.equal(res.status, 200, res.text);
    assert.equal(res.event!.windowId, getWindowId(cfg, T0));
  });

  it('works end to end through the Node server, where the signed Host header is the real one', async () => {
    const server = createTarpitServer(cfg);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as { port: number };
    try {
      // The server runs on the live clock, so sign with the live window's lure path and pool pair
      const now = Date.now();
      const live = lureIndexFor(cfg, getWindowId(cfg, now))!;
      const pool = await getWindowAkiaPool(SEED, getWindowId(cfg, now));
      const creds = { accessKeyId: pool[3]!.accessKeyId, secretAccessKey: pool[3]!.secretAccessKey };
      const url = new URL(`http://127.0.0.1:${port}${live.s3BasePath}/${live.s3Bucket}`);
      const res = await fetch(url, { headers: signV4({ method: 'GET', url, ...creds, nowMs: now }) });
      const text = await res.text();
      assert.equal(res.status, 200, text);
      assert.match(text, /<ListBucketResult/);
      assert.equal(res.headers.get('server'), 'MinIO');
      // Signed for a different Host than the one actually sent: rejected
      const wrongHost = await fetch(url, { headers: signV4({ method: 'GET', url, ...creds, nowMs: now, host: 'minio.internal:9000' }) });
      assert.equal(wrongHost.status, 403);
      assert.equal(s3Code(await wrongHost.text()), 'SignatureDoesNotMatch');
    } finally {
      server.close();
    }
  });
});

describe('v1.2 Phase 4: fixed .kube/config and the Kubernetes API lure', () => {
  const cfg = makeConfig({ organizationHint: 'acme' });
  const windowId = getWindowId(cfg, T0);
  const kubeDecoy: GeneratedDecoy = { path: '/.kube/us-east-1-prod.yaml', category: 'crypto_infra', template: 'kubeconfig', label: 'kube', advertisedInRobots: false };

  function kubeconfig(c: TarpitConfig) {
    const body = generateDecoyPayload(c, kubeDecoy, new URL(kubeDecoy.path, BASE), 'GET', { nowMs: T0, windowId }).body;
    const doc = parseYamlSubset(body) as {
      apiVersion: string;
      kind: string;
      'current-context': string;
      clusters: Array<{ name: string; cluster: Record<string, string> }>;
      contexts: Array<{ name: string; context: Record<string, string> }>;
      users: Array<{ name: string; user: Record<string, string> }>;
    };
    return { body, doc };
  }

  it('is valid kubeconfig YAML with a proxied https server, no bogus CA, no :6443, and a token the lure accepts', () => {
    const { body, doc } = kubeconfig(cfg);
    const idx = lureIndexFor(cfg, windowId)!;
    assert.equal(doc.apiVersion, 'v1');
    assert.equal(doc.kind, 'Config');
    assert.ok(!body.includes('certificate-authority') && !body.includes('insecure-skip-tls-verify') && !body.includes(':6443'));
    assert.deepEqual(Object.keys(doc.clusters[0]!.cluster), ['server']);
    assert.equal(doc.clusters[0]!.cluster.server, `${BASE}${idx.k8sBasePath}`);
    assert.equal(doc.contexts[0]!.context.cluster, doc.clusters[0]!.name, 'context references the cluster');
    assert.equal(doc.contexts[0]!.context.user, doc.users[0]!.name, 'context references the user');
    assert.equal(doc['current-context'], doc.contexts[0]!.name);
    const token = doc.users[0]!.user.token!;
    assert.equal(token, k8sServiceAccountToken(cfg, windowId));
    const [h, p, s] = token.split('.') as [string, string, string];
    assert.equal(JSON.parse(Buffer.from(h, 'base64url').toString()).alg, 'RS256');
    assert.match(JSON.parse(Buffer.from(p, 'base64url').toString()).sub, /^system:serviceaccount:[a-z-]+:[a-z-]+$/);
    assert.equal(s.length, 342, 'RSA-2048 signature width');
    assert.ok(isK8sServiceAccountToken(cfg, [windowId], token));
    assert.ok(!isK8sServiceAccountToken(cfg, [windowId], `${token.slice(0, -1)}${token.at(-1) === 'A' ? 'B' : 'A'}`));
    assert.ok(!isK8sServiceAccountToken(makeConfig({ seed: 'other-seed-0123456789' }), [windowId], token));
    assert.equal(kubeconfig(cfg).body, body, 'byte-stable within a window');
  });

  it('with ENABLE_AI_LURES=false the kubeconfig is still valid (tenant API host on 443, no CA) and points at no lure', () => {
    const off = makeConfig({ organizationHint: 'acme', enableAiLures: false });
    const { body, doc } = kubeconfig(off);
    assert.ok(!body.includes('certificate-authority') && !body.includes(':6443'));
    assert.match(doc.clusters[0]!.cluster.server!, /^https:\/\/k8s-[a-z0-9-]+\.[a-z0-9.-]+$/);
    assert.notEqual(doc.users[0]!.user.token, k8sServiceAccountToken(off, windowId));
  });

  async function kubeToken(): Promise<{ token: string; base: string }> {
    const { doc } = kubeconfig(cfg);
    return { token: doc.users[0]!.user.token!, base: new URL(doc.clusters[0]!.cluster.server!).pathname };
  }

  it('GET /version answers anonymously with a VersionInfo and an Audit-Id', async () => {
    const { base } = await kubeToken();
    const res = await hit(new TarpitEngine(cfg), `${base}/version`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), 'application/json');
    assert.match(res.headers.get('audit-id') ?? '', UUID_RE);
    const v = JSON.parse(res.text) as Record<string, string>;
    assert.equal(v.major, '1');
    assert.match(v.gitVersion!, /^v1\.\d+\.\d+$/);
    assert.equal(v.platform, 'linux/amd64');
    assert.equal(res.event!.category, 'k8s_api');
  });

  it('every path but /version is a 401 Status without a credential (401 before 404); unknown subpaths a 404 Status only once authenticated', async () => {
    const { base } = await kubeToken();
    const unknown = ['/api/v1/pods', '/apis/apps/v1/deployments', '/metrics', '/api/v1/namespaces/prod/widgets', '/openapi/v2', '/apis/no.such.group/v1'];
    for (const p of ['', '/api', '/api/v1', '/apis', '/apis/rbac.authorization.k8s.io/v1', '/api/v1/namespaces', '/api/v1/namespaces/prod/secrets', '/api/v1/namespaces/prod/secrets/acme-db-credentials', ...unknown]) {
      for (const headers of [{}, { authorization: 'Bearer not-a-token-we-issued-0123456789' }, { authorization: `Bearer ${k8sServiceAccountToken(makeConfig({ seed: 'other-seed-0123456789' }), windowId)}` }] as Array<Record<string, string>>) {
        const res = await hit(new TarpitEngine(cfg), `${base}${p}`, { headers });
        assert.equal(res.status, 401, `${p} ${JSON.stringify(headers).slice(0, 40)}`);
        assert.match(res.headers.get('audit-id') ?? '', UUID_RE);
        assert.deepEqual(JSON.parse(res.text), { kind: 'Status', apiVersion: 'v1', metadata: {}, status: 'Failure', message: 'Unauthorized', reason: 'Unauthorized', code: 401 });
        assert.notEqual(res.event!.triggerReason, 'k8s_secrets_accessed_in_tarpit');
      }
    }
    const { token } = await kubeToken();
    for (const p of unknown) {
      for (const headers of [{ authorization: `Bearer ${token}` }] as Array<Record<string, string>>) {
        const res = await hit(new TarpitEngine(cfg), `${base}${p}`, { headers });
        assert.equal(res.status, 404, p);
        const st = JSON.parse(res.text) as { kind: string; reason: string; code: number };
        assert.deepEqual([st.kind, st.reason, st.code], ['Status', 'NotFound', 404]);
        assert.match(res.headers.get('audit-id') ?? '', UUID_RE);
      }
    }
  });

  it('the kubeconfig token unlocks discovery, namespaces and secrets on a FRESH isolate; secrets fire CRITICAL', async () => {
    const { token, base } = await kubeToken();
    const auth = { authorization: `Bearer ${token}` };
    const api = await hit(new TarpitEngine(cfg), `${base}/api`, { headers: auth });
    assert.equal(api.status, 200);
    assert.equal(JSON.parse(api.text).kind, 'APIVersions');
    assert.deepEqual(JSON.parse(api.text).versions, ['v1']);
    const apis = JSON.parse((await hit(new TarpitEngine(cfg), `${base}/apis`, { headers: auth })).text) as { kind: string; groups: Array<{ name: string }> };
    assert.equal(apis.kind, 'APIGroupList');
    assert.ok(apis.groups.some((g) => g.name === 'apps'));
    const nsList = JSON.parse((await hit(new TarpitEngine(cfg), `${base}/api/v1/namespaces`, { headers: auth })).text) as { kind: string; items: Array<{ metadata: { name: string } }> };
    assert.equal(nsList.kind, 'NamespaceList');
    assert.ok(nsList.items.some((n) => n.metadata.name === 'prod'));

    const events: TarpitEvent[] = [];
    const fresh = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
    const res = await hit(fresh, `${base}/api/v1/namespaces/prod/secrets`, { headers: auth });
    assert.equal(res.status, 200, res.text);
    assert.match(res.headers.get('audit-id') ?? '', UUID_RE);
    const list = JSON.parse(res.text) as { kind: string; items: Array<{ metadata: { name: string; namespace: string }; type: string; data: Record<string, string> }> };
    assert.equal(list.kind, 'SecretList');
    assert.ok(list.items.length >= 3);
    for (const item of list.items) {
      assert.equal(item.metadata.namespace, 'prod');
      for (const v of Object.values(item.data)) assert.equal(Buffer.from(v, 'base64').toString('base64'), v, 'values are base64');
    }
    const s3Secret = list.items.find((i) => i.metadata.name === 'backup-s3-credentials')!;
    const akia = Buffer.from(s3Secret.data.AWS_ACCESS_KEY_ID!, 'base64').toString();
    assert.ok((await getWindowAkiaPool(SEED, windowId)).some((p) => p.accessKeyId === akia), 'the secret carries an HMAC pool key');
    assert.equal(events[0]!.severity, 'critical');
    assert.equal(events[0]!.triggerReason, 'k8s_secrets_accessed_in_tarpit');
    assert.ok(events[0]!.artexIndicators.includes('k8s:serviceaccount-token'));

    const one = await hit(new TarpitEngine(cfg), `${base}/api/v1/namespaces/prod/secrets/backup-s3-credentials`, { headers: auth });
    assert.equal(one.status, 200);
    assert.equal(JSON.parse(one.text).kind, 'Secret');
    assert.equal(one.event!.triggerReason, 'k8s_secrets_accessed_in_tarpit');
    const missing = await hit(new TarpitEngine(cfg), `${base}/api/v1/namespaces/prod/secrets/nope`, { headers: auth });
    assert.equal(missing.status, 404);
    assert.equal(JSON.parse(missing.text).reason, 'NotFound');
    const empty = JSON.parse((await hit(new TarpitEngine(cfg), `${base}/api/v1/namespaces/no-such-ns/secrets`, { headers: auth })).text) as { items: unknown[] };
    assert.deepEqual(empty.items, [], 'an unknown namespace lists no secrets, like a real apiserver');
    const write = await hit(new TarpitEngine(cfg), `${base}/api/v1/namespaces/prod/secrets`, { method: 'POST', headers: auth, body: '{}' });
    assert.equal(write.status, 403);
    assert.equal(JSON.parse(write.text).reason, 'Forbidden');
  });

  it('also accepts an ES256 login JWT issued by the admin portal (stateless across isolates)', async () => {
    const portal = buildDecoyCatalog(cfg, T0, 0).decoys.find((d) => d.category === 'admin_portal')!;
    const login = await hit(new TarpitEngine(cfg), portal.path, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'ops@example.com', password: 'hunter2' }),
    });
    assert.equal(login.status, 200, login.text);
    const jwt = (JSON.parse(login.text) as { access_token: string }).access_token;
    const { base } = await kubeToken();
    const res = await hit(new TarpitEngine(cfg), `${base}/api/v1/namespaces/prod/secrets`, { headers: { authorization: `Bearer ${jwt}` } });
    assert.equal(res.status, 200, res.text);
    assert.equal(res.event!.triggerReason, 'k8s_secrets_accessed_in_tarpit');
    const forged = `${jwt.split('.').slice(0, 2).join('.')}.${Buffer.alloc(64, 7).toString('base64url')}`;
    assert.equal((await hit(new TarpitEngine(cfg), `${base}/api`, { headers: { authorization: `Bearer ${forged}` } })).status, 401);
  });
});

describe('v1.2 Phase 4: ENABLE_AI_LURES=false isolation', () => {
  it('S3 and Kubernetes paths are plain misses (no response, no event, never a decoy candidate)', async () => {
    const on = makeConfig();
    const off = makeConfig({ enableAiLures: false });
    const idx = lureIndexFor(on, getWindowId(on, T0))!;
    const pool = await getWindowAkiaPool(SEED, getWindowId(on, T0));
    const s3Url = new URL(`${BASE}${idx.s3BasePath}/${idx.s3Bucket}`);
    const signed = signV4({ method: 'GET', url: s3Url, accessKeyId: pool[0]!.accessKeyId, secretAccessKey: pool[0]!.secretAccessKey, nowMs: T0 });
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(off, { onEvent: (e) => events.push(e), standalone: true });
    for (const p of [s3Url.pathname, `${idx.k8sBasePath}/version`, `${idx.k8sBasePath}/api/v1/namespaces/prod/secrets`]) {
      assert.equal(engine.isDecoyCandidate(new URL(p, BASE), 'GET', T0), false, p);
      const res = await hit(engine, p, { headers: p === s3Url.pathname ? {} : { authorization: `Bearer ${k8sServiceAccountToken(on, getWindowId(on, T0))}` } });
      assert.equal(res.matched, false, p);
      assert.equal(res.status, 0, p);
    }
    // A signed request still carries a stateless HMAC AKIA, so the real-route replay check fires: no lure answers
    const replay = await hit(engine, s3Url.pathname, { headers: signed });
    assert.equal(replay.matched, false);
    assert.ok(events.every((e) => e.category !== 's3_storage' && e.category !== 'k8s_api'));
    assert.equal(buildDecoyCatalog(off, T0, 0).lures.length, 0);
    // With lures on the same engine type answers them
    const onEngine = new TarpitEngine(on);
    assert.equal(onEngine.isDecoyCandidate(new URL(`${idx.k8sBasePath}/version`, BASE), 'GET', T0), true);
    assert.equal(onEngine.isDecoyCandidate(new URL(s3Url.pathname, BASE), 'GET', T0), true);
  });
});

describe('v1.2 Phase 4 review fixes: kubectl discovery, stable objects, stateless token replay, S3 polish', () => {
  const cfg = makeConfig({ organizationHint: 'acme' });
  const windowId = getWindowId(cfg, T0);
  const idx = lureIndexFor(cfg, windowId)!;
  const token = k8sServiceAccountToken(cfg, windowId);
  const auth = { authorization: `Bearer ${token}` };
  const k8s = (p: string, init: RequestInit = {}, engine = new TarpitEngine(cfg), nowMs = T0) => hit(engine, `${idx.k8sBasePath}${p}`, init, nowMs);

  it('serves the legacy discovery documents kubectl needs: /api/v1 and every /apis/<group>/<version> listed in /apis', async () => {
    const v1 = await k8s('/api/v1', { headers: auth });
    assert.equal(v1.status, 200, v1.text);
    const list = JSON.parse(v1.text) as { kind: string; apiVersion: string; groupVersion: string; resources: Array<{ name: string; namespaced: boolean; kind: string; verbs: string[] }> };
    assert.equal(list.kind, 'APIResourceList');
    assert.equal(list.groupVersion, 'v1');
    for (const name of ['namespaces', 'secrets', 'configmaps', 'pods']) {
      const r = list.resources.find((x) => x.name === name);
      assert.ok(r, name);
      assert.ok(r.verbs.includes('list') && r.verbs.includes('get'), name);
    }
    assert.equal(list.resources.find((r) => r.name === 'namespaces')!.namespaced, false);
    assert.equal(list.resources.find((r) => r.name === 'secrets')!.namespaced, true);
    assert.equal(list.resources.find((r) => r.name === 'secrets')!.kind, 'Secret');

    const rbac = JSON.parse((await k8s('/apis/rbac.authorization.k8s.io/v1', { headers: auth })).text) as { kind: string; groupVersion: string; resources: Array<{ name: string }> };
    assert.equal(rbac.kind, 'APIResourceList');
    assert.equal(rbac.groupVersion, 'rbac.authorization.k8s.io/v1');
    assert.deepEqual(rbac.resources.map((r) => r.name).sort(), ['clusterrolebindings', 'clusterroles', 'rolebindings', 'roles']);

    // Every group version /apis advertises resolves, so discovery never reports a partial failure
    const groups = JSON.parse((await k8s('/apis', { headers: auth })).text) as { groups: Array<{ versions: Array<{ groupVersion: string }> }> };
    for (const gv of groups.groups.flatMap((g) => g.versions.map((v) => v.groupVersion))) {
      const r = await k8s(`/apis/${gv}`, { headers: auth });
      assert.equal(r.status, 200, gv);
      assert.equal(JSON.parse(r.text).groupVersion, gv);
    }
    // The root path list only names served paths
    const root = JSON.parse((await k8s('/', { headers: auth })).text) as { paths: string[] };
    for (const p of root.paths) assert.equal((await k8s(p, { headers: auth })).status, 200, p);
  });

  it('kubectl get secrets end to end: /version -> /api -> /api/v1 -> /apis -> secrets list, CRITICAL on a fresh isolate', async () => {
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
    const anon = await k8s('/version', {}, engine);
    assert.equal(anon.status, 200);
    for (const p of ['/api', '/api/v1', '/apis']) assert.equal((await k8s(p, { headers: auth }, engine)).status, 200, p);
    const secrets = await k8s('/api/v1/namespaces/prod/secrets', { headers: auth }, engine);
    assert.equal(secrets.status, 200);
    assert.equal(JSON.parse(secrets.text).kind, 'SecretList');
    assert.equal(events.at(-1)!.triggerReason, 'k8s_secrets_accessed_in_tarpit');
    assert.equal(events.at(-1)!.severity, 'critical');
    // Configmaps / pods advertised in /api/v1 list (empty) instead of 404ing
    const cms = JSON.parse((await k8s('/api/v1/namespaces/prod/configmaps', { headers: auth }, engine)).text) as { kind: string; items: unknown[] };
    assert.deepEqual([cms.kind, cms.items], ['ConfigMapList', []]);
    const pods = JSON.parse((await k8s('/api/v1/namespaces/prod/pods', { headers: auth }, engine)).text) as { kind: string; items: unknown[] };
    assert.deepEqual([pods.kind, pods.items], ['PodList', []]);
  });

  it('401 precedes 404 for anonymous callers; /version and the health probes stay anonymous', async () => {
    for (const p of ['/no/such/path', '/api/v1/nodes', '/apis/apps/v1/deployments', '/openapi/v3', '/api/v1/namespaces/prod/secrets/x']) {
      const anon = await k8s(p);
      assert.equal(anon.status, 401, p);
      assert.equal(JSON.parse(anon.text).reason, 'Unauthorized');
    }
    for (const p of ['/version', '/healthz', '/livez', '/readyz']) assert.equal((await k8s(p)).status, 200, p);
    assert.equal((await k8s('/no/such/path', { headers: auth })).status, 404);
  });

  it('a single-secret GET returns the same uid and resourceVersion as its SecretList entry; uids are distinct', async () => {
    type Obj = { metadata: { name: string; uid: string; resourceVersion: string } };
    const list = JSON.parse((await k8s('/api/v1/namespaces/prod/secrets', { headers: auth })).text) as { items: Obj[] };
    assert.ok(list.items.length >= 3);
    assert.equal(new Set(list.items.map((i) => i.metadata.uid)).size, list.items.length, 'one uid per secret');
    for (const item of list.items) {
      assert.match(item.metadata.uid, UUID_RE);
      const one = JSON.parse((await k8s(`/api/v1/namespaces/prod/secrets/${item.metadata.name}`, { headers: auth })).text) as Obj;
      assert.equal(one.metadata.uid, item.metadata.uid, item.metadata.name);
      assert.equal(one.metadata.resourceVersion, item.metadata.resourceVersion, item.metadata.name);
    }
    const again = JSON.parse((await k8s('/api/v1/namespaces/prod/secrets', { headers: auth }, new TarpitEngine(cfg))).text) as { items: Obj[] };
    assert.deepEqual(again.items.map((i) => i.metadata.uid), list.items.map((i) => i.metadata.uid), 'stable across isolates');
    const staging = JSON.parse((await k8s('/api/v1/namespaces/staging/secrets', { headers: auth })).text) as { items: Obj[] };
    assert.notEqual(staging.items[0]!.metadata.uid, list.items[0]!.metadata.uid, 'namespaces do not share uids');
  });

  it('403s name the seed-drawn service account of the token and the real verb / resource', async () => {
    const sub = (JSON.parse(Buffer.from(token.split('.')[1]!, 'base64url').toString()) as { sub: string }).sub;
    const create = JSON.parse((await k8s('/api/v1/namespaces/prod/secrets', { method: 'POST', headers: auth, body: '{}' })).text) as { message: string; code: number };
    assert.equal(create.code, 403);
    assert.equal(create.message, `secrets is forbidden: User "${sub}" cannot create resource "secrets" in API group "" in the namespace "prod"`);
    const del = JSON.parse((await k8s('/api/v1/namespaces/prod/secrets/acme-db-credentials', { method: 'DELETE', headers: auth })).text) as { message: string };
    assert.equal(del.message, `secrets "acme-db-credentials" is forbidden: User "${sub}" cannot delete resource "secrets" in API group "" in the namespace "prod"`);
    const ns = JSON.parse((await k8s('/api/v1/namespaces', { method: 'POST', headers: auth, body: '{}' })).text) as { message: string };
    assert.equal(ns.message, `namespaces is forbidden: User "${sub}" cannot create resource "namespaces" in API group "" at the cluster scope`);
    const nonResource = JSON.parse((await k8s('/apis', { method: 'POST', headers: auth, body: '{}' })).text) as { message: string };
    assert.equal(nonResource.message, `forbidden: User "${sub}" cannot post path "/apis"`);
    assert.ok(!JSON.stringify(create).includes('ci:ci-deployer') || sub === 'system:serviceaccount:ci:ci-deployer');
  });

  it('the token signature ends in a canonical base64url character (zero padding bits)', () => {
    for (let w = windowId - 5; w <= windowId; w++) assert.ok('AQgw'.includes(k8sServiceAccountToken(cfg, w).at(-1)!), `w${w}`);
  });

  it('replaying the kubeconfig token on ANY route fires canary:replayed:k8s_sa_token CRITICAL with zero KV reads or writes', async () => {
    // Real (non-decoy) route on a fresh isolate
    const kv = new CountingKv();
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(cfg, { canaryStore: kv, onEvent: (e) => events.push(e) });
    const real = await hit(engine, '/api/orders?limit=5', { headers: auth });
    assert.equal(real.matched, false, 'the host app still serves the real route');
    assert.equal(events.length, 1);
    assert.equal(events[0]!.severity, 'critical');
    assert.ok(events[0]!.artexIndicators.includes('canary:replayed:k8s_sa_token'), events[0]!.artexIndicators.join(','));
    assert.deepEqual(events[0]!.canaryReplays.map((c) => c.type), ['k8s_sa_token']);
    assert.equal(kv.gets, 0, 'stateless: no KV read');
    assert.equal(kv.puts, 0, 'stateless: no KV write');

    // Body-free middleware entry point too
    const events2: TarpitEvent[] = [];
    const mw = new TarpitEngine(cfg, { canaryStore: kv, onEvent: (e) => events2.push(e) });
    assert.equal(await mw.inspectRealRouteReplay(new Request(`${BASE}/healthz`, { headers: auth }), new URL(`${BASE}/healthz`), 'GET', { nowMs: T0 }), true);
    assert.equal(events2[0]!.canaryReplays[0]!.type, 'k8s_sa_token');

    // A catalog decoy route
    const decoy = buildDecoyCatalog(cfg, T0, 0).decoys.find((d) => d.category === 'debug_telemetry')!;
    const events3: TarpitEvent[] = [];
    const onDecoy = await hit(new TarpitEngine(cfg, { canaryStore: kv, onEvent: (e) => events3.push(e) }), decoy.path, { headers: auth });
    assert.equal(onDecoy.matched, true);
    assert.ok(events3[0]!.artexIndicators.includes('canary:replayed:k8s_sa_token'));
    assert.equal(events3[0]!.severity, 'critical');
    assert.equal(kv.gets + kv.puts, 0);

    // In a query parameter instead of the Authorization header
    const events4: TarpitEvent[] = [];
    await hit(new TarpitEngine(cfg, { onEvent: (e) => events4.push(e) }), `/search?token=${token}`);
    assert.equal(events4[0]?.canaryReplays[0]?.type, 'k8s_sa_token');
  });

  it('still fires after the lure path has rotated away (older windows), but never for a foreign or tampered token', async () => {
    const later = T0 + 3 * 24 * HOUR; // three rotations later: the kubeconfig base path no longer matches
    const events: TarpitEvent[] = [];
    await hit(new TarpitEngine(cfg, { onEvent: (e) => events.push(e) }), '/', { headers: auth }, later);
    assert.equal(events[0]?.canaryReplays[0]?.type, 'k8s_sa_token');
    // ...but the lure itself no longer authenticates it (outside its current + previous window overlap)
    const oldBase = await hit(new TarpitEngine(cfg), `${idx.k8sBasePath}/api`, { headers: auth }, later);
    assert.notEqual(oldBase.status, 200);

    const quiet: TarpitEvent[] = [];
    const engine = new TarpitEngine(cfg, { onEvent: (e) => quiet.push(e) });
    const foreign = k8sServiceAccountToken(makeConfig({ seed: 'other-seed-0123456789' }), windowId);
    const tampered = `${token.slice(0, -1)}${token.at(-1) === 'A' ? 'Q' : 'A'}`;
    for (const t of [foreign, tampered]) await hit(engine, '/api/orders', { headers: { authorization: `Bearer ${t}` } });
    assert.equal(quiet.length, 0, 'no event for tokens we did not issue');
  });

  it('the kubeconfig decoy is never written to KV (its token is recomputable) and a same-isolate replay reports k8s_sa_token once', async () => {
    // First seed whose catalog carries a kubeconfig decoy (deterministic search)
    let kcfg = cfg;
    let kube: GeneratedDecoy | undefined;
    for (let i = 0; i < 500 && !kube; i++) {
      kcfg = makeConfig({ organizationHint: 'acme', seed: `phase4-kubeconfig-seed-${i}-0123456789` });
      kube = buildDecoyCatalog(kcfg, T0, 0).decoys.find((d) => d.template === 'kubeconfig');
    }
    assert.ok(kube, 'a seed with a kubeconfig decoy exists');
    const ktoken = k8sServiceAccountToken(kcfg, windowId);
    const kv = new CountingKv();
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(kcfg, { canaryStore: kv, onEvent: (e) => events.push(e) });
    const served = await hit(engine, kube.path);
    assert.equal(served.status, 200);
    assert.ok(served.text.includes(ktoken), 'the kubeconfig carries the service-account token');
    for (const raw of kv.store.values()) assert.ok(!raw.includes(ktoken), 'token never persisted');
    await hit(engine, '/api/orders', { headers: { authorization: `Bearer ${ktoken}` } });
    const replay = events.at(-1)!;
    assert.deepEqual(replay.canaryReplays.map((c) => c.type), ['k8s_sa_token']);
  });

  it('S3: control characters in a key are stripped from the XML; unknown key ids are InvalidAccessKeyId', async () => {
    const scfg = makeConfig();
    const loot = await lootEnv(scfg);
    const url = new URL(`${loot.endpoint}/${loot.bucket}/a%01b%1F%0Bc<&>`);
    const res = await hit(new TarpitEngine(scfg), `${url.pathname}${url.search}`, { headers: signV4({ method: 'GET', url, ...loot, nowMs: T0 }) });
    assert.equal(res.status, 404, res.text);
    assert.equal(s3Code(res.text), 'NoSuchKey');
    assert.ok(!/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(res.text), 'no XML-invalid characters');
    assert.match(res.text, /<Key>abc&lt;&amp;&gt;<\/Key>/);

    const unknown = signV4({ method: 'GET', url: new URL(`${loot.endpoint}/${loot.bucket}`), accessKeyId: 'AKIAQQQQQQQQQQQQQQQQ', secretAccessKey: 'x'.repeat(40), nowMs: T0 });
    const denied = await hit(new TarpitEngine(scfg), new URL(`${loot.endpoint}/${loot.bucket}`).pathname, { headers: unknown });
    assert.equal(denied.status, 403);
    assert.equal(s3Code(denied.text), 'InvalidAccessKeyId');
    assert.match(denied.text, /does not exist in our records/);
  });
});
