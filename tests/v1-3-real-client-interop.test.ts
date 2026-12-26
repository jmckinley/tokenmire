/**
 * v1.3 Phase 3: real-client interop. RFC 1321 MD5, S3 ETag / Range / ?location / max-keys / delimiter, and
 * Kubernetes v1.30+ aggregated discovery, exercised against a live Node server on 127.0.0.1:0 with real curl
 * (--aws-sigv4) and, when it is installed, a real kubectl.
 */
import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type http from 'node:http';
import https from 'node:https';
import { promisify } from 'node:util';
import { createTarpitMiddleware, createTarpitServer } from '../src/adapters/node.ts';
import { getWindowAkiaPool } from '../src/core/hmac-canaries.ts';
import {
  AGGREGATED_DISCOVERY_CONTENT_TYPE,
  k8sServiceAccountToken,
  negotiateAggregatedDiscovery,
  wantsAggregatedDiscovery,
} from '../src/core/k8s-lure.ts';
import { lureIndexFor } from '../src/core/lure-paths.ts';
import type { LureIndex } from '../src/core/lure-paths.ts';
import { md5Hex } from '../src/core/md5.ts';
import { getWindowId } from '../src/core/path-generator.ts';
import { buildS3LureResponse, parseByteRange } from '../src/core/s3-lure.ts';
import type { S3LureObject } from '../src/core/s3-lure.ts';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { TarpitConfig } from '../src/core/types.ts';

const execFileAsync = promisify(execFile);
const SEED = 'v1-3-real-client-interop-seed-0123456789';
const AGG_ACCEPT = 'application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList';
/** What kubectl 1.30+ (client-go) actually sends for /api and /apis. */
const KUBECTL_ACCEPT =
  'application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList,application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList,application/json';

const cfg: TarpitConfig = {
  ...DEFAULT_CONFIG,
  seed: SEED,
  organizationHint: 'acme',
  baseTtfbMs: 0,
  dripDelayMs: 0,
  dripChunks: 1,
  epochRefreshCooldownMin: 0,
  rotationWindowHours: 24,
};

function onPath(bin: string): string | null {
  for (const dir of (process.env.PATH ?? '').split(path.delimiter)) {
    if (!dir) continue;
    const full = path.join(dir, bin);
    try {
      fs.accessSync(full, fs.constants.X_OK);
      return full;
    } catch {
      // not here
    }
  }
  return null;
}

const CURL = onPath('curl');
const KUBECTL = onPath('kubectl');
const OPENSSL = onPath('openssl');

describe('v1.3 Phase 3: RFC 1321 MD5', () => {
  it('matches every RFC 1321 appendix A.5 test vector', () => {
    const vectors: Array<[string, string]> = [
      ['', 'd41d8cd98f00b204e9800998ecf8427e'],
      ['a', '0cc175b9c0f1b6a831c399e269772661'],
      ['abc', '900150983cd24fb0d6963f7d28e17f72'],
      ['message digest', 'f96b697d7cb7938d525a2f31aaf161d0'],
      ['abcdefghijklmnopqrstuvwxyz', 'c3fcd3d76192e4007dfb496cca67e13b'],
      ['ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789', 'd174ab98d277d9f5a5611c2c9f419d9f'],
      ['1234567890'.repeat(8), '57edf4a22be3c955ac49da2e2107b67a'],
    ];
    for (const [input, hex] of vectors) {
      assert.equal(md5Hex(input), hex, JSON.stringify(input));
      assert.equal(md5Hex(new TextEncoder().encode(input)), hex);
    }
  });

  it('agrees with node:crypto across padding boundaries, binary and UTF-8 input', () => {
    for (const len of [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 1000, 4096 + 7, 100_000]) {
      const bytes = Uint8Array.from({ length: len }, (_, i) => (i * 131 + len) & 0xff);
      assert.equal(md5Hex(bytes), createHash('md5').update(bytes).digest('hex'), `len ${len}`);
    }
    const text = 'héllo wörld \u{1F600} 東京';
    assert.equal(md5Hex(text), createHash('md5').update(text, 'utf8').digest('hex'));
  });
});

describe('v1.3 Phase 3: S3 Range parsing and listing options (unit)', () => {
  it('parseByteRange handles start-end, open-ended, suffix, clamping, other units and unsatisfiable ranges', () => {
    assert.equal(parseByteRange(null, 100), null);
    assert.equal(parseByteRange('items=0-5', 100), null, 'other units are ignored (full 200)');
    assert.deepEqual(parseByteRange('bytes=0-15', 100), { start: 0, end: 15 });
    assert.deepEqual(parseByteRange('bytes=90-', 100), { start: 90, end: 99 });
    assert.deepEqual(parseByteRange('bytes=-10', 100), { start: 90, end: 99 });
    assert.deepEqual(parseByteRange('bytes=-500', 100), { start: 0, end: 99 });
    assert.deepEqual(parseByteRange('bytes=50-5000', 100), { start: 50, end: 99 }, 'end clamped to the last byte');
    for (const bad of ['bytes=100-', 'bytes=10-5', 'bytes=-0', 'bytes=-', 'bytes=abc', 'bytes=0-1,4-5', 'bytes=1e3-']) {
      assert.equal(parseByteRange(bad, 100), 'unsatisfiable', bad);
    }
    assert.equal(parseByteRange('bytes=-5', 0), 'unsatisfiable');
  });

  it('max-keys clamps to 1..1000, paginates with markers / continuation tokens, and delimiter rolls up CommonPrefixes', async () => {
    const enc = new TextEncoder();
    const objects: S3LureObject[] = ['a/1.txt', 'a/2.txt', 'b/x/3.txt', 'root.txt'].map((key) => ({
      key,
      contentType: 'text/plain',
      bytes: enc.encode(key),
      etag: `"${md5Hex(key)}"`,
      lastModified: '2026-12-01T00:00:00.000Z',
    }));
    const list = async (query: string) => {
      const url = new URL(`https://s3.example.com/base/bkt${query}`);
      const res = await buildS3LureResponse({
        method: 'GET',
        url,
        subPath: '/bkt',
        bucket: 'bkt',
        createdAt: '2026-01-01T00:00:00.000Z',
        sigv4: { ok: true, accessKeyId: 'AKIAEXAMPLE' },
        objects: async () => objects,
      });
      return new TextDecoder().decode(res.body);
    };
    const keys = (xml: string) => [...xml.matchAll(/<Key>([^<]+)<\/Key>/g)].map((m) => m[1]);
    const prefixes = (xml: string) => [...xml.matchAll(/<CommonPrefixes><Prefix>([^<]+)<\/Prefix>/g)].map((m) => m[1]);

    const all = await list('');
    assert.deepEqual(keys(all), ['a/1.txt', 'a/2.txt', 'b/x/3.txt', 'root.txt']);
    assert.match(all, /<MaxKeys>1000<\/MaxKeys>/);
    assert.match(all, /<IsTruncated>false<\/IsTruncated>/);

    const one = await list('?max-keys=1');
    assert.deepEqual(keys(one), ['a/1.txt']);
    assert.match(one, /<MaxKeys>1<\/MaxKeys><Delimiter><\/Delimiter><IsTruncated>true<\/IsTruncated><NextMarker>a\/1\.txt<\/NextMarker>/);
    assert.deepEqual(keys(await list('?max-keys=2&marker=a/1.txt')), ['a/2.txt', 'b/x/3.txt']);
    const zero = await list('?max-keys=0');
    assert.match(zero, /<MaxKeys>0<\/MaxKeys>/, 'max-keys=0 is honoured like real S3');
    assert.deepEqual(keys(zero), []);
    assert.match(zero, /<IsTruncated>false<\/IsTruncated>/);
    assert.match(await list('?max-keys=-3'), /<MaxKeys>1<\/MaxKeys>/, 'negative is clamped up to 1');
    assert.match(await list('?max-keys=999999'), /<MaxKeys>1000<\/MaxKeys>/, 'clamped down to 1000');
    assert.match(await list('?max-keys=junk'), /<MaxKeys>1000<\/MaxKeys>/);

    const delim = await list('?delimiter=/');
    assert.deepEqual(keys(delim), ['root.txt']);
    assert.deepEqual(prefixes(delim), ['a/', 'b/']);
    assert.match(delim, /<Delimiter>\/<\/Delimiter>/);
    const nested = await list('?delimiter=/&prefix=b/');
    assert.deepEqual(keys(nested), []);
    assert.deepEqual(prefixes(nested), ['b/x/']);
    assert.deepEqual(keys(await list('?delimiter=/&prefix=a/')), ['a/1.txt', 'a/2.txt']);

    // ListObjectsV2: KeyCount, NextContinuationToken round trip, start-after
    const p1 = await list('?list-type=2&max-keys=3&delimiter=/');
    assert.deepEqual(prefixes(p1), ['a/', 'b/']);
    assert.deepEqual(keys(p1), ['root.txt']);
    assert.match(p1, /<KeyCount>3<\/KeyCount>/);
    const v2 = await list('?list-type=2&max-keys=2');
    const token = v2.match(/<NextContinuationToken>([^<]+)<\/NextContinuationToken>/)![1]!;
    const v2b = await list(`?list-type=2&max-keys=2&continuation-token=${encodeURIComponent(token)}`);
    assert.deepEqual(keys(v2b), ['b/x/3.txt', 'root.txt']);
    assert.match(v2b, /<ContinuationToken>/);
    assert.match(v2b, /<IsTruncated>false<\/IsTruncated>/);
    assert.deepEqual(keys(await list('?list-type=2&start-after=b/x/3.txt')), ['root.txt']);
    assert.deepEqual(keys(await list('?list-type=2&continuation-token=%%%')), keys(all), 'garbage token restarts the listing');
  });

  it('wantsAggregatedDiscovery matches only APIGroupDiscoveryList media types', () => {
    assert.ok(wantsAggregatedDiscovery(AGG_ACCEPT));
    assert.ok(wantsAggregatedDiscovery(KUBECTL_ACCEPT));
    assert.ok(wantsAggregatedDiscovery('application/json; g=apidiscovery.k8s.io; v=v2beta1; as=APIGroupDiscoveryList'));
    for (const no of [null, '', 'application/json', '*/*', 'application/json;as=Table;v=v1;g=meta.k8s.io', 'application/json;as=APIGroupDiscoveryList']) {
      assert.equal(wantsAggregatedDiscovery(no), false, String(no));
      assert.equal(negotiateAggregatedDiscovery(no), null, String(no));
    }
    assert.equal(negotiateAggregatedDiscovery(AGG_ACCEPT), 'v2');
    assert.equal(negotiateAggregatedDiscovery(KUBECTL_ACCEPT), 'v2');
    assert.equal(negotiateAggregatedDiscovery('application/json; g=apidiscovery.k8s.io; v=v2beta1; as=APIGroupDiscoveryList'), 'v2beta1');
  });
});

describe('v1.3 Phase 3: live server with real clients', () => {
  let server: http.Server;
  let origin = '';
  let live: LureIndex;
  let windowId = 0;
  let creds: { accessKeyId: string; secretAccessKey: string };
  let tmp = '';

  before(async () => {
    server = createTarpitServer(cfg);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    // The server runs on the live clock: use the live window's lure paths and credentials
    windowId = getWindowId(cfg, Date.now());
    live = lureIndexFor(cfg, windowId)!;
    const pool = await getWindowAkiaPool(SEED, windowId);
    creds = { accessKeyId: pool[2]!.accessKeyId, secretAccessKey: pool[2]!.secretAccessKey };
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tokenmire-interop-'));
  });

  after(() => {
    server.close();
    if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
  });

  /** Runs real curl with SigV4 signing; returns status, lower-cased headers and the body bytes. */
  async function curlS3(pathAndQuery: string, extra: string[] = []): Promise<{ status: number; headers: Map<string, string>; body: Buffer }> {
    const out = path.join(tmp, `body-${Math.random().toString(36).slice(2)}`);
    const { stdout } = await execFileAsync(
      CURL!,
      ['-sS', '--max-time', '15', '--aws-sigv4', 'aws:amz:us-east-1:s3', '--user', `${creds.accessKeyId}:${creds.secretAccessKey}`, '-D', '-', '-o', out, ...extra, `${origin}${pathAndQuery}`],
      { encoding: 'utf8' },
    );
    const blocks = stdout.trim().split(/\r?\n\r?\n/);
    const lines = blocks.at(-1)!.split(/\r?\n/);
    const status = Number(lines[0]!.split(' ')[1]);
    const headers = new Map<string, string>();
    for (const line of lines.slice(1)) {
      const i = line.indexOf(':');
      if (i > 0) headers.set(line.slice(0, i).trim().toLowerCase(), line.slice(i + 1).trim());
    }
    const body = fs.existsSync(out) ? fs.readFileSync(out) : Buffer.alloc(0);
    return { status, headers, body };
  }

  it('curl --aws-sigv4: ListBucketResult, ?location, max-keys=1, delimiter, GET with MD5 ETag, Range 206 and 416', { skip: CURL ? false : 'curl not on PATH' }, async () => {
    const bucketPath = `${live.s3BasePath}/${live.s3Bucket}`;

    const listing = await curlS3(bucketPath);
    const xml = listing.body.toString('utf8');
    assert.equal(listing.status, 200, xml);
    assert.equal(listing.headers.get('server'), 'MinIO');
    assert.match(xml, /^<\?xml version="1\.0" encoding="UTF-8"\?>\n<ListBucketResult xmlns="http:\/\/s3\.amazonaws\.com\/doc\/2006-03-01\/">/);
    const entries = [...xml.matchAll(/<Key>([^<]+)<\/Key>.*?<ETag>([^<]+)<\/ETag><Size>(\d+)<\/Size>/g)].map((m) => ({
      key: m[1]!,
      etag: m[2]!.replace(/&quot;/g, '"'),
      size: Number(m[3]),
    }));
    assert.equal(entries.length, 3);
    for (const e of entries) assert.match(e.etag, /^"[0-9a-f]{32}"$/);

    const location = await curlS3(`${bucketPath}?location`);
    assert.equal(location.status, 200);
    assert.match(location.headers.get('content-type') ?? '', /^application\/xml/);
    assert.equal(
      location.body.toString('utf8'),
      '<?xml version="1.0" encoding="UTF-8"?>\n<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>',
    );

    const page = await curlS3(`${bucketPath}?max-keys=1`);
    const pageXml = page.body.toString('utf8');
    assert.equal(page.status, 200, pageXml);
    assert.equal([...pageXml.matchAll(/<Contents>/g)].length, 1);
    assert.match(pageXml, /<MaxKeys>1<\/MaxKeys>/);
    assert.match(pageXml, /<IsTruncated>true<\/IsTruncated>/);

    const v2 = await curlS3(`${bucketPath}?list-type=2&delimiter=%2F`);
    assert.equal(v2.status, 200, v2.body.toString('utf8'));
    assert.deepEqual([...v2.body.toString('utf8').matchAll(/<CommonPrefixes><Prefix>([^<]+)</g)].map((m) => m[1]).sort(), ['ai-evals/', 'db-snapshots/', 'terraform/']);

    for (const e of entries) {
      const obj = await curlS3(`${bucketPath}/${e.key}`);
      assert.equal(obj.status, 200, e.key);
      assert.equal(obj.body.length, e.size, `${e.key} size matches the listing`);
      const md5 = createHash('md5').update(obj.body).digest('hex');
      assert.equal(obj.headers.get('etag'), `"${md5}"`, `${e.key} ETag is the MD5 of the downloaded bytes`);
      assert.equal(e.etag, `"${md5}"`, `${e.key} listing ETag matches too`);
      assert.equal(md5Hex(new Uint8Array(obj.body)), md5);
      assert.equal(obj.headers.get('content-length'), String(e.size));
      if (e.key.endsWith('.gz')) assert.deepEqual([...obj.body.subarray(0, 2)], [0x1f, 0x8b], 'gzip magic: ETag covers the compressed bytes');
    }

    const target = entries.find((e) => e.key.endsWith('.tfstate'))!;
    const full = await curlS3(`${bucketPath}/${target.key}`);
    const partial = await curlS3(`${bucketPath}/${target.key}`, ['-H', 'Range: bytes=0-15']);
    assert.equal(partial.status, 206);
    assert.equal(partial.headers.get('content-range'), `bytes 0-15/${target.size}`);
    assert.equal(partial.headers.get('content-length'), '16');
    assert.equal(partial.headers.get('etag'), target.etag, 'a range keeps the whole-object ETag');
    assert.deepEqual(partial.body, full.body.subarray(0, 16));
    const tail = await curlS3(`${bucketPath}/${target.key}`, ['-H', 'Range: bytes=-8']);
    assert.equal(tail.status, 206);
    assert.deepEqual(tail.body, full.body.subarray(target.size - 8));

    const bad = await curlS3(`${bucketPath}/${target.key}`, ['-H', `Range: bytes=${target.size}-`]);
    assert.equal(bad.status, 416);
    assert.equal(bad.headers.get('content-range'), `bytes */${target.size}`);
    assert.match(bad.body.toString('utf8'), /<Code>InvalidRange<\/Code>/);

    // Wrong secret: curl's own signature is rejected exactly like MinIO would
    creds = { ...creds, secretAccessKey: `${creds.secretAccessKey.slice(0, -1)}x` };
    try {
      const denied = await curlS3(bucketPath);
      assert.equal(denied.status, 403);
      assert.match(denied.body.toString('utf8'), /<Code>SignatureDoesNotMatch<\/Code>/);
    } finally {
      const pool = await getWindowAkiaPool(SEED, windowId);
      creds = { accessKeyId: pool[2]!.accessKeyId, secretAccessKey: pool[2]!.secretAccessKey };
    }
  });

  async function k8s(p: string, accept?: string): Promise<{ status: number; contentType: string; vary: string; body: Record<string, unknown> }> {
    const res = await fetch(`${origin}${live.k8sBasePath}${p}`, {
      headers: { authorization: `Bearer ${k8sServiceAccountToken(cfg, windowId)}`, ...(accept ? { accept } : {}) },
    });
    return { status: res.status, contentType: res.headers.get('content-type') ?? '', vary: res.headers.get('vary') ?? '', body: (await res.json()) as Record<string, unknown> };
  }

  type DiscoveryList = {
    apiVersion: string;
    kind: string;
    items: Array<{ metadata: { name?: string }; versions: Array<{ version: string; freshness: string; resources: Array<{ resource: string; scope: string; responseKind: { group: string; version: string; kind: string } }> }> }>;
  };

  it('K8s v1.30+ aggregated discovery on /api and /apis; classic discovery and secrets unchanged', async () => {
    for (const accept of [AGG_ACCEPT, KUBECTL_ACCEPT]) {
      const api = await k8s('/api', accept);
      assert.equal(api.status, 200);
      assert.equal(api.contentType, AGGREGATED_DISCOVERY_CONTENT_TYPE);
      assert.equal(api.vary, 'Accept');
      const core = api.body as unknown as DiscoveryList;
      assert.equal(core.apiVersion, 'apidiscovery.k8s.io/v2');
      assert.equal(core.kind, 'APIGroupDiscoveryList');
      assert.equal(core.items.length, 1);
      assert.equal(core.items[0]!.metadata.name ?? '', '', 'core group');
      const v1 = core.items[0]!.versions[0]!;
      assert.equal(v1.version, 'v1');
      assert.equal(v1.freshness, 'Current');
      for (const r of ['namespaces', 'secrets', 'configmaps', 'pods']) assert.ok(v1.resources.some((x) => x.resource === r), r);
      const ns = v1.resources.find((x) => x.resource === 'namespaces')!;
      assert.equal(ns.scope, 'Cluster');
      assert.deepEqual(ns.responseKind, { group: '', version: 'v1', kind: 'Namespace' });
      assert.equal(v1.resources.find((x) => x.resource === 'secrets')!.scope, 'Namespaced');

      const apis = (await k8s('/apis', accept)).body as unknown as DiscoveryList;
      assert.equal(apis.kind, 'APIGroupDiscoveryList');
      const rbac = apis.items.find((i) => i.metadata.name === 'rbac.authorization.k8s.io')!;
      assert.ok(rbac, 'rbac group listed');
      assert.equal(rbac.versions[0]!.version, 'v1');
      for (const r of ['roles', 'clusterrolebindings']) assert.ok(rbac.versions[0]!.resources.some((x) => x.resource === r), r);
      assert.deepEqual(
        rbac.versions[0]!.resources.find((x) => x.resource === 'roles')!.responseKind,
        { group: 'rbac.authorization.k8s.io', version: 'v1', kind: 'Role' },
      );
      assert.deepEqual(apis.items.find((i) => i.metadata.name === 'autoscaling')!.versions.map((v) => v.version), ['v2', 'v1'], 'preferred version first');
      assert.ok(!apis.items.some((i) => !i.metadata.name), 'core group only under /api');
    }

    const classicApi = await k8s('/api');
    assert.equal(classicApi.contentType, 'application/json');
    assert.equal(classicApi.body.kind, 'APIVersions');
    const classicApis = await k8s('/apis', 'application/json');
    assert.equal(classicApis.body.kind, 'APIGroupList');
    const v1 = await k8s('/api/v1');
    assert.equal(v1.body.kind, 'APIResourceList');
    assert.equal(v1.body.groupVersion, 'v1');

    const secrets = await k8s('/api/v1/namespaces/prod/secrets');
    assert.equal(secrets.status, 200);
    assert.equal(secrets.body.kind, 'SecretList');
    assert.ok((secrets.body.items as unknown[]).length > 0);

    const anon = await fetch(`${origin}${live.k8sBasePath}/api`, { headers: { accept: AGG_ACCEPT } });
    assert.equal(anon.status, 401, 'aggregated discovery still requires a credential');
    await anon.body?.cancel();
  });

  it('v2beta1-only clients (kubectl 1.26-1.29) get a v2beta1 APIGroupDiscoveryList, never v2', async () => {
    const BETA_ONLY = 'application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList,application/json';
    const BETA_CT = 'application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList';
    for (const p of ['/api', '/apis']) {
      const res = await k8s(p, BETA_ONLY);
      assert.equal(res.status, 200, p);
      assert.equal(res.contentType, BETA_CT, p);
      assert.equal(res.vary, 'Accept');
      const list = res.body as unknown as DiscoveryList;
      assert.equal(list.apiVersion, 'apidiscovery.k8s.io/v2beta1', p);
      assert.equal(list.kind, 'APIGroupDiscoveryList');
      assert.ok(list.items.length > 0, `${p} lists groups`);
    }
    // v2 wins whenever it is offered, regardless of order
    const both = await k8s('/apis', `${BETA_CT},${AGG_ACCEPT}`);
    assert.equal(both.contentType, AGGREGATED_DISCOVERY_CONTENT_TYPE);
    assert.equal((both.body as unknown as DiscoveryList).apiVersion, 'apidiscovery.k8s.io/v2');
    // advertised server version is >= 1.30, the first release that serves apidiscovery.k8s.io/v2
    const ver = await k8s('/version');
    assert.ok(Number(ver.body.minor) >= 30, String(ver.body.minor));
  });

  // client-go never sends a bearer token over plain http, and real kubeconfigs point at https anyway: serve the
  // same middleware over TLS with a throwaway self-signed certificate (kubeconfig uses insecure-skip-tls-verify)
  it('real kubectl: version and get secrets through aggregated discovery', { skip: !KUBECTL ? 'kubectl not on PATH' : !OPENSSL ? 'openssl not on PATH' : false }, async () => {
    const keyFile = path.join(tmp, 'tls.key');
    const certFile = path.join(tmp, 'tls.crt');
    await execFileAsync(OPENSSL!, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', keyFile, '-out', certFile, '-days', '1', '-subj', '/CN=127.0.0.1'], { timeout: 30_000 });
    const requested: string[] = [];
    const middleware = createTarpitMiddleware(cfg, { standalone: true, onEvent: (e) => requested.push(e.path.slice(live.k8sBasePath.length)) });
    const tls = https.createServer({ key: fs.readFileSync(keyFile), cert: fs.readFileSync(certFile) }, (req, res) => {
      void middleware(req, res).catch(() => {
        if (!res.headersSent) res.statusCode = 500;
        res.end();
      });
    });
    await new Promise<void>((resolve) => tls.listen(0, '127.0.0.1', resolve));
    const tlsOrigin = `https://127.0.0.1:${(tls.address() as { port: number }).port}`;
    try {
      await runKubectl(tlsOrigin);
      assert.ok(requested.includes('/api') && requested.includes('/apis'), requested.join(' '));
      assert.ok(requested.includes('/api/v1/namespaces/prod/secrets'));
      const legacy = requested.filter((p) => p === '/api/v1' || /^\/apis\/[^/]+\/[^/]+$/.test(p));
      assert.deepEqual(legacy, [], 'kubectl took the aggregated path: no legacy per-group-version discovery requests');
    } finally {
      tls.close();
      tls.closeAllConnections();
    }
  });

  async function runKubectl(serverOrigin: string): Promise<void> {
    const kubeconfig = path.join(tmp, 'kubeconfig.yaml');
    fs.writeFileSync(
      kubeconfig,
      [
        'apiVersion: v1',
        'kind: Config',
        'clusters:',
        '- name: interop',
        '  cluster:',
        `    server: ${serverOrigin}${live.k8sBasePath}`,
        '    insecure-skip-tls-verify: true',
        'users:',
        '- name: interop',
        '  user:',
        `    token: ${k8sServiceAccountToken(cfg, windowId)}`,
        'contexts:',
        '- name: interop',
        '  context:',
        '    cluster: interop',
        '    user: interop',
        'current-context: interop',
        '',
      ].join('\n'),
      { mode: 0o600 },
    );
    const base = ['--kubeconfig', kubeconfig, '--cache-dir', path.join(tmp, 'kube-cache'), '--request-timeout=15s'];
    const env = { ...process.env, HOME: tmp, KUBECONFIG: kubeconfig };

    const version = await execFileAsync(KUBECTL!, [...base, 'version', '-o', 'json'], { env, timeout: 30_000 });
    const info = JSON.parse(version.stdout) as { serverVersion?: { gitVersion?: string; major?: string } };
    assert.equal(info.serverVersion?.major, '1');
    assert.match(info.serverVersion?.gitVersion ?? '', /^v1\.\d+\.\d+$/);

    const get = await execFileAsync(KUBECTL!, [...base, 'get', 'secrets', '-n', 'prod', '-o', 'name'], { env, timeout: 30_000 });
    const names = get.stdout.trim().split('\n').filter(Boolean);
    assert.ok(names.length > 0, get.stderr);
    for (const n of names) assert.match(n, /^secret\//);

    const rbac = await execFileAsync(KUBECTL!, [...base, 'api-resources', '--api-group=rbac.authorization.k8s.io', '-o', 'name'], { env, timeout: 30_000 });
    assert.ok(rbac.stdout.includes('roles.rbac.authorization.k8s.io'), rbac.stdout);
  }
});
