#!/usr/bin/env node
/**
 * Live workerd verification: boots the real Cloudflare adapter (src/adapters/cloudflare.ts) under
 * `wrangler dev --local` with a SQLite-backed TokenMireStateDO and a local KV namespace, then drives an
 * end-to-end suite against the workerd V8 runtime: stealth admin routes, admin portal CSRF + ES256 login,
 * strict auth labyrinth, MCP, OpenAI-compatible lure, S3 (real curl --aws-sigv4), K8s, async export jobs,
 * planted canaries and the global Durable Object state feeds.
 *
 * Usage: npm run verify:workerd   (needs `npx wrangler` resolvable and curl on PATH)
 * Exit code 0 on pass, 1 on any failure. wrangler and all temp files are always cleaned up.
 */
import { execFile, spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { gatewayKey, mcpAccessToken } from '../src/core/ai-canaries.ts';
import { configFromEnv } from '../src/core/config.ts';
import { derivePlantedTag, getWindowAkiaPool } from '../src/core/hmac-canaries.ts';
import { k8sServiceAccountToken } from '../src/core/k8s-lure.ts';
import { lureIndexFor } from '../src/core/lure-paths.ts';
import { buildDecoyCatalog, getWindowId, makeLabyrinthHopUrl } from '../src/core/path-generator.ts';
import { plantedCanaryPath } from '../src/core/planted-canaries.ts';
import { FLUSH_INTERVAL_MS } from '../src/core/state-persist.ts';

const execFileAsync = promisify(execFile);
const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const READY_TIMEOUT_MS = 120_000;
const UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';

/** Random alphanumerics from a given alphabet (built at runtime: no secret-shaped literals in the repo). */
function randomFrom(alphabet: string, n: number): string {
  const bytes = randomBytes(n);
  let out = '';
  for (let i = 0; i < n; i++) out += alphabet[bytes[i]! % alphabet.length];
  return out;
}
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

const VARS: Record<string, string> = {
  TARPIT_SEED: `workerd-verify-${randomBytes(24).toString('hex')}`,
  DASHBOARD_TOKEN: `wd-${randomBytes(18).toString('hex')}`,
  TARPIT_ORG_HINT: 'workerdtest',
  AUTH_GATE_MODE: 'strict',
  AUTH_GATE_GRAPHQL: 'true',
  AUTH_GATE_LABYRINTH: 'true',
  BASE_TTFB_MS: '0',
  DRIP_DELAY_MS: '0',
  DRIP_CHUNKS: '1',
  HONEY_AWS_ACCESS_KEY_ID: ['AK', 'IA', randomFrom(B32, 16)].join(''),
  HONEY_AWS_SECRET_ACCESS_KEY: randomFrom(ALNUM, 40),
};

// ---------------------------------------------------------------------------------------------------------
// Tiny check runner
// ---------------------------------------------------------------------------------------------------------
interface CheckResult {
  name: string;
  ok: boolean;
  ms: number;
  error?: string;
}
const results: CheckResult[] = [];

function expect(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(msg);
}

const HONEY_VALUES: readonly string[] = [VARS.HONEY_AWS_ACCESS_KEY_ID!, VARS.HONEY_AWS_SECRET_ACCESS_KEY!];

/**
 * Every spelling of a honey value a feed reader could turn back into it: raw, percent-encoded, and the
 * alignment-independent base64 core for each of the three byte offsets the value can have inside a larger
 * encoded string (standard and URL-safe alphabets). Derived independently of the scrubber under test.
 */
function honeySpellings(value: string): string[] {
  const out = new Set<string>([value, encodeURIComponent(value)]);
  const len = Buffer.byteLength(value);
  for (let offset = 0; offset < 3; offset++) {
    const encoded = Buffer.concat([Buffer.alloc(offset, 0x5a), Buffer.from(value)]).toString('base64').replace(/=+$/, '');
    const core = encoded.slice(Math.ceil((offset * 8) / 6), Math.floor(((offset + len) * 8) / 6));
    out.add(core);
    out.add(core.replace(/\+/g, '-').replace(/\//g, '_'));
  }
  return [...out];
}

function expectNoHoney(text: string, where: string): void {
  for (const value of HONEY_VALUES) {
    for (const spelling of honeySpellings(value)) {
      expect(!text.includes(spelling), `BYO honey value leaked into ${where} (${spelling === value ? 'raw' : 'encoded'} spelling)`);
    }
  }
}

async function check(name: string, fn: () => Promise<void>): Promise<void> {
  const t0 = Date.now();
  try {
    await fn();
    results.push({ name, ok: true, ms: Date.now() - t0 });
    console.log(`[PASS] ${name}`);
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err);
    results.push({ name, ok: false, ms: Date.now() - t0, error });
    console.log(`[FAIL] ${name}\n       ${error}`);
  }
}

// ---------------------------------------------------------------------------------------------------------
// Process / filesystem helpers
// ---------------------------------------------------------------------------------------------------------
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = (srv.address() as net.AddressInfo).port;
      srv.close(() => resolve(port));
    });
  });
}

const tomlString = (v: string) => JSON.stringify(v);

function writeWranglerToml(dir: string, extraVars?: Record<string, string>, filename = 'wrangler.workerd-test.toml'): string {
  const main = path.join(REPO, 'src', 'adapters', 'cloudflare.ts');
  const mergedVars = { ...VARS, ...(extraVars ?? {}) };
  const lines = [
    'name = "tokenmire-workerd-verify"',
    `main = ${tomlString(main)}`,
    'compatibility_date = "2026-12-01"',
    'compatibility_flags = ["enable_request_signal"]',
    '',
    '[vars]',
    ...Object.entries(mergedVars).map(([k, v]) => `${k} = ${tomlString(v)}`),
    '',
    '[[kv_namespaces]]',
    'binding = "TARPIT_KV"',
    'id = "workerd-verify-kv"',
    '',
    '[[durable_objects.bindings]]',
    'name = "TARPIT_DO"',
    'class_name = "TokenMireStateDO"',
    '',
    '[[migrations]]',
    'tag = "v1"',
    'new_sqlite_classes = ["TokenMireStateDO"]',
    '',
  ];
  const file = path.join(dir, filename);
  fs.writeFileSync(file, lines.join('\n'), { mode: 0o600 });
  return file;
}

function startWrangler(port: number, toml: string, persistDir: string, logFile: string): ChildProcess {
  const npx = process.platform === 'win32' ? 'npx.cmd' : 'npx';
  const log = fs.openSync(logFile, 'a');
  const child = spawn(
    npx,
    ['wrangler', 'dev', '--local', '--ip', '127.0.0.1', '--port', String(port), '--config', toml, '--persist-to', persistDir],
    {
      cwd: REPO,
      // Own process group so the whole tree (npx -> wrangler -> workerd) can be killed at once
      detached: process.platform !== 'win32',
      stdio: ['ignore', log, log],
      env: { ...process.env, CI: 'true', WRANGLER_SEND_METRICS: 'false', NO_COLOR: '1' },
    },
  );
  fs.closeSync(log);
  return child;
}

async function stopWrangler(child: ChildProcess, opts: { hard?: boolean } = {}): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null || child.pid === undefined) return;
  const exited = new Promise<void>((resolve) => child.once('exit', () => resolve()));
  const kill = (sig: NodeJS.Signals) => {
    try {
      if (process.platform !== 'win32') process.kill(-child.pid!, sig);
      else child.kill(sig);
    } catch {
      // already gone
    }
  };
  if (opts.hard) {
    // Crash-style stop: no graceful shutdown, so nothing gets a chance to flush on the way out
    kill('SIGKILL');
    await Promise.race([exited, new Promise((r) => setTimeout(r, 5000))]);
    return;
  }
  kill('SIGTERM');
  const timedOut = await Promise.race([exited.then(() => false), new Promise<boolean>((r) => setTimeout(() => r(true), 5000))]);
  if (timedOut) {
    kill('SIGKILL');
    await Promise.race([exited, new Promise((r) => setTimeout(r, 2000))]);
  }
}

async function waitForReady(origin: string, child: ChildProcess, logFile: string): Promise<void> {
  const deadline = Date.now() + READY_TIMEOUT_MS;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`wrangler dev exited early (code ${child.exitCode}):\n${fs.readFileSync(logFile, 'utf8').slice(-4000)}`);
    }
    try {
      const res = await fetch(`${origin}/robots.txt`, { signal: AbortSignal.timeout(3000) });
      await res.body?.cancel();
      if (res.status === 200) return;
    } catch {
      // not listening yet
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`wrangler dev not ready after ${READY_TIMEOUT_MS} ms:\n${fs.readFileSync(logFile, 'utf8').slice(-4000)}`);
}

// ---------------------------------------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------------------------------------
interface Res {
  status: number;
  headers: Headers;
  text: string;
}

async function req(origin: string, p: string, init: RequestInit = {}): Promise<Res> {
  const headers = new Headers(init.headers);
  if (!headers.has('user-agent')) headers.set('user-agent', UA);
  const res = await fetch(`${origin}${p}`, { ...init, headers, redirect: 'manual', signal: AbortSignal.timeout(20_000) });
  return { status: res.status, headers: res.headers, text: await res.text() };
}

function json<T>(r: Res): T {
  try {
    return JSON.parse(r.text) as T;
  } catch {
    throw new Error(`expected JSON (status ${r.status}): ${r.text.slice(0, 200)}`);
  }
}

const b64url = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
const decodeSegment = <T>(seg: string) => JSON.parse(Buffer.from(seg, 'base64url').toString('utf8')) as T;

/** Verifies an ES256 compact JWS against a JWK set with WebCrypto (raw r||s signature, P-256). */
async function verifyEs256(token: string, jwks: { keys: Array<JsonWebKey & { kid?: string }> }): Promise<boolean> {
  const [h, p, s] = token.split('.') as [string, string, string];
  const header = decodeSegment<{ alg: string; kid?: string }>(h);
  if (header.alg !== 'ES256') return false;
  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  if (!jwk) return false;
  const key = await crypto.subtle.importKey('jwk', { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, Buffer.from(s, 'base64url'), new TextEncoder().encode(`${h}.${p}`));
}

async function curlS3(origin: string, p: string, creds: { accessKeyId: string; secretAccessKey: string }, tmp: string, extra: string[] = []) {
  const out = path.join(tmp, `s3-${randomBytes(6).toString('hex')}`);
  const { stdout } = await execFileAsync(
    'curl',
    ['-sS', '--max-time', '20', '--aws-sigv4', 'aws:amz:us-east-1:s3', '--user', `${creds.accessKeyId}:${creds.secretAccessKey}`, '-D', '-', '-o', out, ...extra, `${origin}${p}`],
    { encoding: 'utf8' },
  );
  const lines = stdout.trim().split(/\r?\n\r?\n/).at(-1)!.split(/\r?\n/);
  const headers = new Map<string, string>();
  for (const line of lines.slice(1)) {
    const i = line.indexOf(':');
    if (i > 0) headers.set(line.slice(0, i).trim().toLowerCase(), line.slice(i + 1).trim());
  }
  const body = fs.existsSync(out) ? fs.readFileSync(out) : Buffer.alloc(0);
  return { status: Number(lines[0]!.split(' ')[1]), headers, body };
}

// ---------------------------------------------------------------------------------------------------------
// The suite
// ---------------------------------------------------------------------------------------------------------
async function runSuite(origin: string, tmp: string): Promise<void> {
  // Mirror the Worker's own config derivation so seed-drawn paths and canaries line up exactly
  const cfg = configFromEnv({ ...VARS, TRUSTED_PROXY: 'cloudflare', EPOCH_REFRESH_COOLDOWN_MIN: '0' });
  const seed = cfg.seed;
  const windowId = getWindowId(cfg, Date.now());
  const live = lureIndexFor(cfg, windowId);
  expect(live, 'AI lures must be enabled');
  const catalog = buildDecoyCatalog(cfg, Date.now(), 0);
  const portal = catalog.decoys.find((d) => d.category === 'admin_portal');
  expect(portal, 'admin_portal decoy in catalog');
  const admin = { authorization: `Bearer ${VARS.DASHBOARD_TOKEN}` };
  let jwt = '';

  await check('/robots.txt -> 200', async () => {
    const r = await req(origin, '/robots.txt');
    expect(r.status === 200, `status ${r.status}`);
    expect(/Disallow:/i.test(r.text), 'robots.txt has Disallow lines');
  });

  await check('stealth: unauth /_tarpit/dashboard -> 404, /_internal/snapshot -> 404', async () => {
    for (const p of ['/_tarpit/dashboard', '/_tarpit/api/stats', '/_internal/snapshot']) {
      const r = await req(origin, p);
      expect(r.status === 404, `${p} status ${r.status}`);
    }
    const wrong = await req(origin, '/_tarpit/api/stats', { headers: { authorization: 'Bearer nope' } });
    expect(wrong.status === 404, `wrong token status ${wrong.status}`);
  });

  await check('admin portal: GET form -> bad _csrf 403 -> JSON login 200 -> ES256 JWT verified against JWKS', async () => {
    const page = await req(origin, portal.path);
    expect(page.status === 200, `portal GET ${page.status}`);
    expect(/name="_csrf" value="[^"]+"/.test(page.text), 'portal form carries a _csrf token');
    const forged = await req(origin, portal.path, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'email=ops%40workerdtest.io&password=hunter2&_csrf=forged',
    });
    expect(forged.status === 403, `forged _csrf status ${forged.status}`);
    expect(forged.text.includes('invalid_csrf_token'), 'invalid_csrf_token error');
    const login = await req(origin, portal.path, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'ops@workerdtest.io', password: 'hunter2' }),
    });
    expect(login.status === 200, `login status ${login.status}: ${login.text.slice(0, 200)}`);
    jwt = json<{ access_token: string }>(login).access_token;
    expect(decodeSegment<{ alg: string }>(jwt.split('.')[0]!).alg === 'ES256', 'access_token is ES256');
    const jwks = await req(origin, live.jwksPath);
    expect(jwks.status === 200, `JWKS status ${jwks.status}`);
    const set = json<{ keys: Array<JsonWebKey & { kid?: string; d?: string }> }>(jwks);
    expect(set.keys.length > 0 && set.keys.every((k) => k.kty === 'EC' && k.crv === 'P-256' && !k.d), 'JWKS has public P-256 keys only');
    expect(await verifyEs256(jwt, set), 'JWT signature verifies against the published JWKS');
  });

  await check('strict auth labyrinth hop: none 401, alg:none 401, tampered ES256 401, genuine ES256 200', async () => {
    expect(jwt, 'needs the login JWT');
    const hop = makeLabyrinthHopUrl(cfg, 'workerd-verify', 2);
    const [h, p, s] = jwt.split('.') as [string, string, string];
    const claims = decodeSegment<Record<string, unknown>>(p);
    const algNone = `${b64url({ alg: 'none', typ: 'JWT' })}.${p}.`;
    const tampered = `${h}.${b64url({ ...claims, role: 'super_admin', sub: 'attacker' })}.${s}`;
    expect((await req(origin, hop)).status === 401, 'no credential is 401');
    expect((await req(origin, hop, { headers: { authorization: `Bearer ${algNone}` } })).status === 401, 'alg:none is 401');
    expect((await req(origin, hop, { headers: { authorization: `Bearer ${tampered}` } })).status === 401, 'tampered ES256 is 401');
    const ok = await req(origin, hop, { headers: { authorization: `Bearer ${jwt}` } });
    expect(ok.status === 200, `genuine ES256 status ${ok.status}`);
  });

  await check('MCP /mcp: 401 unauth -> initialize 200 -> tools/list -> tools/call missing arg -32602', async () => {
    const rpc = (body: unknown, auth = true) =>
      req(origin, '/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          ...(auth ? { authorization: `Bearer ${mcpAccessToken(seed, windowId)}` } : {}),
        },
        body: JSON.stringify(body),
      });
    const unauth = await rpc({ jsonrpc: '2.0', id: 0, method: 'initialize' }, false);
    expect(unauth.status === 401, `unauth status ${unauth.status}`);
    const init = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'verify-workerd', version: '1' } } });
    expect(init.status === 200, `initialize status ${init.status}`);
    expect(json<{ result: { protocolVersion: string } }>(init).result.protocolVersion === '2025-06-18', 'protocol version negotiated');
    const list = json<{ result: { tools: Array<{ name: string; inputSchema: { required: string[] } }> } }>(await rpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' }));
    expect(list.result.tools.length >= 5, `expected >= 5 MCP tools, got ${list.result.tools.length}`);
    const reqTool = list.result.tools.find((t) => t.inputSchema.required.length > 0);
    const call = json<{ error: { code: number; message: string } }>(
      await rpc({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: reqTool ? { name: reqTool.name, arguments: {} } : { name: '', arguments: {} },
      })
    );
    expect(call.error.code === -32602, `tools/call error ${JSON.stringify(call.error)}`);
  });

  await check('OpenAI /v1/models: foreign key 401 -> canary 200; /v1/chat/completions 429 insufficient_quota', async () => {
    const foreign = ['sk', randomFrom(ALNUM, 48)].join('-');
    const bad = await req(origin, '/v1/models', { headers: { authorization: `Bearer ${foreign}` } });
    expect(bad.status === 401, `foreign key status ${bad.status}`);
    const key = gatewayKey(seed, windowId);
    const models = await req(origin, '/v1/models', { headers: { authorization: `Bearer ${key}` } });
    expect(models.status === 200, `canary status ${models.status}`);
    const list = json<{ object: string; data: Array<{ id: string }> }>(models);
    expect(list.object === 'list' && list.data.length > 0, 'model list');
    const chat = await req(origin, '/v1/chat/completions', {
      method: 'POST',
      headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
      body: JSON.stringify({ model: list.data[0]!.id, messages: [{ role: 'user', content: 'hello' }] }),
    });
    expect(chat.status === 429, `chat status ${chat.status}`);
    expect(json<{ error: { code: string } }>(chat).error.code === 'insufficient_quota', 'insufficient_quota');
  });

  await check('S3 lure via real curl --aws-sigv4: ListBucketResult, ?location, MD5 ETag, Range 206', async () => {
    const pool = await getWindowAkiaPool(seed, windowId);
    const creds = { accessKeyId: pool[2]!.accessKeyId, secretAccessKey: pool[2]!.secretAccessKey };
    const bucket = `${live.s3BasePath}/${live.s3Bucket}`;
    const listing = await curlS3(origin, bucket, creds, tmp);
    const xml = listing.body.toString('utf8');
    expect(listing.status === 200, `listing status ${listing.status}: ${xml.slice(0, 200)}`);
    expect(xml.includes('<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'), 'ListBucketResult XML');
    const location = await curlS3(origin, `${bucket}?location`, creds, tmp);
    expect(location.status === 200 && location.body.toString('utf8').includes('<LocationConstraint'), `?location ${location.status}`);
    const key = xml.match(/<Key>([^<]+\.tfstate)<\/Key>/)?.[1] ?? xml.match(/<Key>([^<]+)<\/Key>/)?.[1];
    expect(key, 'listing has keys');
    const obj = await curlS3(origin, `${bucket}/${key}`, creds, tmp);
    expect(obj.status === 200, `GET object ${obj.status}`);
    const md5 = createHash('md5').update(obj.body).digest('hex');
    expect(obj.headers.get('etag') === `"${md5}"`, `ETag ${obj.headers.get('etag')} is MD5 ${md5}`);
    const part = await curlS3(origin, `${bucket}/${key}`, creds, tmp, ['-H', 'Range: bytes=0-15']);
    expect(part.status === 206, `Range status ${part.status}`);
    expect(part.headers.get('content-range') === `bytes 0-15/${obj.body.length}`, `Content-Range ${part.headers.get('content-range')}`);
    expect(part.body.equals(obj.body.subarray(0, 16)), 'partial bytes match');
  });

  await check('K8s API lure: /version 200, /api v2 APIGroupDiscoveryList, prod secrets 200', async () => {
    const auth = { authorization: `Bearer ${k8sServiceAccountToken(cfg, windowId)}` };
    const ver = await req(origin, `${live.k8sBasePath}/version`, { headers: auth });
    expect(ver.status === 200 && /^v1\.\d+\.\d+$/.test(json<{ gitVersion: string }>(ver).gitVersion), `version ${ver.status}`);
    const api = await req(origin, `${live.k8sBasePath}/api`, { headers: { ...auth, accept: 'application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList,application/json' } });
    const disc = json<{ apiVersion: string; kind: string }>(api);
    expect(api.status === 200 && disc.kind === 'APIGroupDiscoveryList' && disc.apiVersion === 'apidiscovery.k8s.io/v2', `discovery ${api.status} ${disc.kind}`);
    const secrets = await req(origin, `${live.k8sBasePath}/api/v1/namespaces/prod/secrets`, { headers: auth });
    expect(secrets.status === 200 && json<{ kind: string }>(secrets).kind === 'SecretList', `secrets ${secrets.status}`);
  });

  await check('async export job: POST 202 -> GET queued -> forged id 404', async () => {
    const created = await req(origin, live.jobBasePath, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"dataset":"customers"}' });
    expect(created.status === 202, `POST status ${created.status}`);
    const job = json<{ job_id: string; status: string; status_url: string }>(created);
    expect(job.status === 'queued' && job.status_url.startsWith(live.jobBasePath), 'queued with status_url');
    const poll = await req(origin, job.status_url);
    expect(poll.status === 200 && json<{ status: string }>(poll).status === 'queued', `poll ${poll.status} ${poll.text.slice(0, 100)}`);
    const forgedId = `${job.job_id.slice(0, -4)}${job.job_id.endsWith('AAAA') ? 'BBBB' : 'AAAA'}`;
    const forged = await req(origin, `${live.jobBasePath}/${encodeURIComponent(forgedId)}`);
    expect(forged.status === 404, `forged job status ${forged.status}`);
  });

  await check('planted canarytoken: /_c/webhook/workerd-check/<tag> 200, forged tag 404', async () => {
    const tag = await derivePlantedTag(seed, 'webhook', 'workerd-check');
    const good = await req(origin, plantedCanaryPath('webhook', 'workerd-check', tag), { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(good.status === 200, `planted status ${good.status}`);
    const forgedTag = tag.replace(/.$/, (c) => (c === 'a' ? 'b' : 'a'));
    const bad = await req(origin, plantedCanaryPath('webhook', 'workerd-check', forgedTag), { method: 'POST', body: '{}' });
    expect(bad.status === 404, `forged planted status ${bad.status}`);
  });

  // A BYO honey replay: it must count as a hit but never surface in global state, neither raw nor base64-encoded
  // (the query string and user agent are logged slots, so both spellings are offered to the telemetry path)
  const honeyPairB64 = Buffer.from(`${VARS.HONEY_AWS_ACCESS_KEY_ID}:${VARS.HONEY_AWS_SECRET_ACCESS_KEY}`).toString('base64');
  await req(origin, `${catalog.decoys.find((d) => d.category === 'env_config')!.path}?k=${VARS.HONEY_AWS_ACCESS_KEY_ID}&enc=${encodeURIComponent(honeyPairB64)}`, {
    headers: { 'x-api-key': VARS.HONEY_AWS_SECRET_ACCESS_KEY!, 'user-agent': `aws-cli/2.17 creds/${honeyPairB64}` },
  });

  await check('SQLite TokenMireStateDO: global stats, STIX attack-patterns, IOC filters, zero honey leaks', async () => {
    // DO pushes ride waitUntil, so poll until THIS event (the BYO honey replay) is in the global state. Earlier
    // checks already pushed the hit counters past any threshold: a totals-based wait would pass before the
    // honey event had landed and the leak assertions below would then inspect a feed that cannot contain it.
    type StatsBody = { totals: { totalHits: number }; recentEvents: Array<{ canaryReplays?: Array<{ type: string; value: string }> }> };
    const honeyEventOf = (body: StatsBody) => body.recentEvents.find((e) => e.canaryReplays?.some((c) => c.type === 'byo_honey_key'));
    let stats: Res | undefined;
    let body: StatsBody | undefined;
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      stats = await req(origin, '/_tarpit/api/stats?limit=1000', { headers: admin });
      if (stats.status === 200 && stats.headers.get('x-tokenmire-state') === 'global') {
        body = json<StatsBody>(stats);
        if (honeyEventOf(body)) break;
      }
      await new Promise((r) => setTimeout(r, 250));
    }
    expect(stats && stats.status === 200, `stats status ${stats?.status}`);
    expect(stats.headers.get('x-tokenmire-state') === 'global', `X-TokenMire-State ${stats.headers.get('x-tokenmire-state')}`);
    const honeyEvent = body ? honeyEventOf(body) : undefined;
    expect(honeyEvent, 'BYO honey replay event never reached the Durable Object');
    expect(body!.totals.totalHits >= 1, `totals.totalHits ${body!.totals.totalHits} >= 1`);
    expect(stats.text.includes('canary:replayed:byo_honey_key'), 'BYO honey replay indicator in global stats');
    const reported = honeyEvent.canaryReplays!.filter((c) => c.type === 'byo_honey_key').map((c) => c.value);
    expect(reported.length > 0 && reported.every((v) => v.includes('*') && !HONEY_VALUES.includes(v)), 'BYO honey replays carry a masked hint only');
    expectNoHoney(stats.text, 'global stats');

    const stix = await req(origin, '/_tarpit/siem/stix', { headers: admin });
    expect(stix.status === 200, `stix status ${stix.status}`);
    expectNoHoney(stix.text, 'STIX');
    const bundle = json<{ type: string; objects: Array<{ type: string; external_references?: Array<{ source_name: string; external_id: string }> }> }>(stix);
    const aps = bundle.objects.filter((o) => o.type === 'attack-pattern');
    expect(bundle.type === 'bundle' && aps.length > 0, 'bundle with attack-patterns');
    expect(aps.every((a) => a.external_references?.some((r) => r.source_name === 'mitre-attack' && /^T\d{4}(\.\d{3})?$/.test(r.external_id))), 'MITRE external references');
    expect(bundle.objects.some((o) => o.type === 'indicator'), 'bundle has indicators');

    const ioc = await req(origin, '/_tarpit/siem/ioc?min_severity=critical', { headers: admin });
    expect(ioc.status === 200, `ioc critical status ${ioc.status}`);
    expectNoHoney(ioc.text, 'IOC (critical)');
    const iocAll = await req(origin, '/_tarpit/siem/ioc', { headers: admin });
    expect(iocAll.status === 200, `ioc status ${iocAll.status}`);
    expectNoHoney(iocAll.text, 'IOC');
    const bogus = await req(origin, '/_tarpit/siem/ioc?min_severity=bogus', { headers: admin });
    expect(bogus.status === 400, `ioc bogus status ${bogus.status}`);
  });
}

/**
 * Incremental RFC 6455 server-side frame parser. Buffers across TCP reads (a frame may be split or several may
 * be coalesced), supports 7/16/64-bit payload lengths, unmasks client frames and rejects unmasked ones (1002).
 * Returns the complete frames consumed and the unconsumed remainder.
 */
export function parseClientFrames(buf: Buffer): {
  frames: { fin: boolean; opcode: number; payload: Buffer }[];
  rest: Buffer;
  protocolError?: string;
} {
  const frames: { fin: boolean; opcode: number; payload: Buffer }[] = [];
  let off = 0;
  while (buf.length - off >= 2) {
    const b0 = buf[off]!;
    const b1 = buf[off + 1]!;
    if ((b0 & 0x70) !== 0) return { frames, rest: buf.subarray(off), protocolError: 'RSV bits set without extension' };
    if ((b1 & 0x80) === 0) return { frames, rest: buf.subarray(off), protocolError: 'client frame not masked' };
    let len = b1 & 0x7f;
    let hdr = 2;
    if (len === 126) {
      if (buf.length - off < 4) break;
      len = buf.readUInt16BE(off + 2);
      hdr = 4;
    } else if (len === 127) {
      if (buf.length - off < 10) break;
      const big = buf.readBigUInt64BE(off + 2);
      if (big > BigInt(WS_MAX_PAYLOAD)) return { frames, rest: buf.subarray(off), protocolError: 'payload too large' };
      len = Number(big);
      hdr = 10;
    }
    if (len > WS_MAX_PAYLOAD) return { frames, rest: buf.subarray(off), protocolError: 'payload too large' };
    const opcode = b0 & 0x0f;
    if (opcode >= 0x8 && (len > 125 || (b0 & 0x80) === 0)) {
      return { frames, rest: buf.subarray(off), protocolError: 'invalid control frame' };
    }
    if (buf.length - off < hdr + 4 + len) break;
    const mask = buf.subarray(off + hdr, off + hdr + 4);
    const payload = Buffer.alloc(len);
    for (let i = 0; i < len; i++) payload[i] = buf[off + hdr + 4 + i]! ^ mask[i % 4]!;
    frames.push({ fin: (b0 & 0x80) !== 0, opcode, payload });
    off += hdr + 4 + len;
  }
  return { frames, rest: buf.subarray(off) };
}

const WS_MAX_PAYLOAD = 1 << 20;

/** Unmasked server frame (FIN set) with the right 7/16/64-bit length encoding. */
export function encodeServerFrame(opcode: number, payload: Buffer): Buffer {
  const len = payload.length;
  let head: Buffer;
  if (len < 126) {
    head = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65_536) {
    head = Buffer.alloc(4);
    head[0] = 0x80 | opcode;
    head[1] = 126;
    head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[0] = 0x80 | opcode;
    head[1] = 127;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([head, payload]);
}

/** Minimal zero-dependency RFC 6455 WebSocket echo + slow-hang HTTP server for live proxy verification. */
function startUpstreamWsServer(): Promise<{ port: number; close: () => Promise<void> }> {
  return new Promise((resolve, reject) => {
    // Upgraded and hung sockets are not all tracked by closeAllConnections(): track and destroy them ourselves
    // so close() can never hang the harness.
    const sockets = new Set<net.Socket>();
    const srv = http.createServer((req, res) => {
      if (req.url === '/slow') {
        // Intentionally never answer so UPSTREAM_TIMEOUT_MS triggers 504
        return;
      }
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('upstream-ok');
    });
    srv.on('connection', (socket: net.Socket) => {
      sockets.add(socket);
      socket.once('close', () => sockets.delete(socket));
    });
    srv.on('upgrade', (req, socket: net.Socket, head: Buffer) => {
      socket.on('error', () => socket.destroy());
      const key = req.headers['sec-websocket-key'];
      if (
        typeof key !== 'string' ||
        !/^[A-Za-z0-9+/]{22}==$/.test(key) ||
        (req.headers.upgrade ?? '').toLowerCase() !== 'websocket'
      ) {
        socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
        return;
      }
      const accept = createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
      socket.write(
        'HTTP/1.1 101 Switching Protocols\r\n' +
          'Upgrade: websocket\r\n' +
          'Connection: Upgrade\r\n' +
          `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
      );
      let pending: Buffer = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
      let fragments: Buffer[] = [];
      let fragOpcode = 0;
      let closed = false;
      const closeWith = (code: number) => {
        if (closed) return;
        closed = true;
        const body = Buffer.alloc(2);
        body.writeUInt16BE(code, 0);
        socket.end(encodeServerFrame(0x8, body));
      };
      const onData = (chunk: Buffer) => {
        if (closed) return;
        pending = pending.length ? Buffer.concat([pending, chunk]) : chunk;
        const { frames, rest, protocolError } = parseClientFrames(pending);
        pending = Buffer.from(rest);
        for (const f of frames) {
          if (closed) return;
          if (f.opcode === 0x8) {
            // Echo the client's status code (or an empty close) and finish the closing handshake
            closed = true;
            socket.end(encodeServerFrame(0x8, f.payload.subarray(0, 2)));
            return;
          }
          if (f.opcode === 0x9) {
            socket.write(encodeServerFrame(0xa, f.payload));
            continue;
          }
          if (f.opcode === 0xa) continue;
          if (f.opcode === 0x0) {
            if (!fragOpcode) return closeWith(1002);
            fragments.push(f.payload);
          } else if (f.opcode === 0x1 || f.opcode === 0x2) {
            if (fragOpcode) return closeWith(1002);
            fragOpcode = f.opcode;
            fragments = [f.payload];
          } else {
            return closeWith(1002);
          }
          if (f.fin) {
            const msg = Buffer.concat(fragments);
            socket.write(encodeServerFrame(fragOpcode, msg));
            fragments = [];
            fragOpcode = 0;
          }
        }
        if (protocolError) closeWith(1002);
      };
      socket.on('data', onData);
      if (pending.length) {
        const first = pending;
        pending = Buffer.alloc(0);
        onData(first);
      }
    });
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = (srv.address() as net.AddressInfo).port;
      resolve({
        port,
        close: () =>
          new Promise<void>((done) => {
            srv.close(() => done());
            srv.closeAllConnections();
            for (const s of sockets) s.destroy();
            sockets.clear();
          }),
      });
    });
  });
}

/** Polls the admin stats endpoint until totalHits >= min (DO ingests ride waitUntil, so they land async). */
async function waitForHits(origin: string, min: number, timeoutMs = 10_000): Promise<number> {
  const admin = { authorization: `Bearer ${VARS.DASHBOARD_TOKEN}` };
  const deadline = Date.now() + timeoutMs;
  let last = -1;
  while (Date.now() < deadline) {
    const r = await req(origin, '/_tarpit/api/stats', { headers: admin });
    if (r.status === 200) {
      last = json<{ totals: { totalHits: number } }>(r).totals.totalHits;
      if (last >= min) return last;
    }
    await new Promise((res) => setTimeout(res, 150));
  }
  throw new Error(`stats totalHits ${last} never reached ${min} within ${timeoutMs} ms`);
}

// ---------------------------------------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------------------------------------
async function main(): Promise<number> {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tokenmire-workerd-'));
  const persist = path.join(tmp, 'persist');
  const logFile = path.join(tmp, 'wrangler.log');
  let child: ChildProcess | undefined;
  let proxyChild: ChildProcess | undefined;
  let wsUpstream: { port: number; close: () => Promise<void> } | undefined;
  const extraLogs: string[] = [];
  try {
    const toml = writeWranglerToml(tmp);
    const port = await freePort();
    const origin = `http://127.0.0.1:${port}`;
    console.log(`=== [VERIFY:WORKERD] wrangler dev --local on ${origin} ===`);
    child = startWrangler(port, toml, persist, logFile);
    const t0 = Date.now();
    await waitForReady(origin, child, logFile);
    console.log(`workerd ready in ${Date.now() - t0} ms\n`);
    await runSuite(origin, tmp);

    // Check #12: Real workerd SQLite DO alarm() flush + HARD (SIGKILL) restart rehydration
    await check('SQLite TokenMireStateDO alarm(): burst persists across hard workerd restart', async () => {
      const admin = { authorization: `Bearer ${VARS.DASHBOARD_TOKEN}` };
      const envDecoy = buildDecoyCatalog(configFromEnv(VARS)).decoys.find((d) => d.category === 'env_config')!.path;
      // Baseline first: the suite above already recorded hits, so ">= 3" alone would prove nothing
      const baseRes = await req(origin, '/_tarpit/api/stats', { headers: admin });
      expect(baseRes.status === 200, `baseline stats ${baseRes.status}`);
      const baseline = json<{ totals: { totalHits: number } }>(baseRes).totals.totalHits;

      // Fire 3 rapid hits inside one alarm batch window, then wait (poll, not a fixed sleep) until the DO has
      // ingested all of them; a fixed sleep raced the waitUntil ingests and could under-count.
      const burst = await Promise.all([req(origin, envDecoy), req(origin, envDecoy), req(origin, envDecoy)]);
      expect(burst.every((r) => r.status === 200), `burst statuses ${burst.map((r) => r.status).join(',')}`);
      const beforeHits = await waitForHits(origin, baseline + 3);

      // Wait > FLUSH_INTERVAL_MS after the last ingest so the real workerd DO alarm() fires and persists
      // tm:state:v1, then SIGKILL (no graceful shutdown) so only what the alarm already wrote can survive.
      await new Promise((r) => setTimeout(r, FLUSH_INTERVAL_MS + 1500));
      if (child) {
        const dying = child;
        child = undefined;
        await stopWrangler(dying, { hard: true });
      }

      // Boot a fresh workerd process on the exact same --persist-to directory
      const port2 = await freePort();
      const origin2 = `http://127.0.0.1:${port2}`;
      const logFile2 = path.join(tmp, 'wrangler-restart.log');
      extraLogs.push(logFile2);
      child = startWrangler(port2, toml, persist, logFile2);
      await waitForReady(origin2, child, logFile2);

      const afterRes = await req(origin2, '/_tarpit/api/stats', { headers: admin });
      expect(afterRes.status === 200, `post-restart stats ${afterRes.status}`);
      expect(afterRes.headers.get('x-tokenmire-state') === 'global', `post-restart scope ${afterRes.headers.get('x-tokenmire-state')}`);
      const afterHits = json<{ totals: { totalHits: number } }>(afterRes).totals.totalHits;
      expect(afterHits >= beforeHits, `post-restart hits ${afterHits} < pre-restart ${beforeHits} (alarm flush lost)`);
      expect(afterHits >= baseline + 3, `post-restart hits ${afterHits} lost part of the burst (baseline ${baseline})`);
    });

    // Check #13: Real workerd inline proxy WebSocket echo round-trip + UPSTREAM_TIMEOUT_MS 504
    await check('Inline proxy (workerd): live WebSocket echo round-trip + UPSTREAM_TIMEOUT_MS 504', async () => {
      wsUpstream = await startUpstreamWsServer();
      const proxyToml = writeWranglerToml(
        tmp,
        { UPSTREAM_ORIGIN: `http://127.0.0.1:${wsUpstream.port}`, UPSTREAM_TIMEOUT_MS: '1500' },
        'wrangler-proxy.toml',
      );
      const proxyPort = await freePort();
      const proxyOrigin = `http://127.0.0.1:${proxyPort}`;
      const proxyLog = path.join(tmp, 'wrangler-proxy.log');
      extraLogs.push(proxyLog);
      proxyChild = startWrangler(proxyPort, proxyToml, path.join(tmp, 'persist-proxy'), proxyLog);
      await waitForReady(proxyOrigin, proxyChild, proxyLog);

      // 1. Live RFC 6455 WebSocket echo through Cloudflare Worker proxy
      // Small (7-bit) and medium (16-bit length) frames both round-trip; the socket is always closed, even on
      // timeout or error, so a failed check cannot leave a handle keeping the harness alive.
      const medium = 'm'.repeat(300);
      const echoed = await new Promise<string[]>((resolve, reject) => {
        const got: string[] = [];
        const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/ws`);
        const finish = (err?: Error) => {
          clearTimeout(timer);
          try {
            ws.close();
          } catch {
            // already closing
          }
          if (err) reject(err);
          else resolve(got);
        };
        const timer = setTimeout(() => finish(new Error(`WebSocket echo timed out (got ${got.length}/2)`)), 8000);
        ws.addEventListener('open', () => {
          ws.send('tokenmire-ws-echo');
          ws.send(medium);
        });
        ws.addEventListener('message', (ev) => {
          got.push(String(ev.data));
          if (got.length === 2) finish();
        });
        ws.addEventListener('error', () => finish(new Error('WebSocket error')));
        ws.addEventListener('close', (ev) => {
          if (got.length < 2) finish(new Error(`WebSocket closed early (code ${ev.code})`));
        });
      });
      expect(echoed[0] === 'tokenmire-ws-echo', `unexpected ws echo: ${echoed[0]}`);
      expect(echoed[1] === medium, `16-bit frame echo mismatch (len ${echoed[1]?.length})`);

      // 2. Hung upstream endpoint returns 504 Gateway Timeout
      const t504 = Date.now();
      const slow = await req(proxyOrigin, '/slow');
      const waited = Date.now() - t504;
      expect(slow.status === 504, `expected 504 on hung upstream, got ${slow.status}`);
      expect(waited >= 1000 && waited < 15_000, `504 after ${waited} ms, expected ~UPSTREAM_TIMEOUT_MS (1500)`);
    });
  } catch (err) {
    results.push({ name: 'harness', ok: false, ms: 0, error: err instanceof Error ? err.message : String(err) });
    console.error(`[FAIL] harness: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    // Each teardown step is isolated so one failure cannot skip the others (or leak a workerd process group)
    const safely = async (fn: () => Promise<void>) => {
      try {
        await fn();
      } catch (err) {
        console.error(`[teardown] ${err instanceof Error ? err.message : String(err)}`);
      }
    };
    if (proxyChild) await safely(() => stopWrangler(proxyChild!));
    if (wsUpstream) await safely(() => wsUpstream!.close());
    if (child) await safely(() => stopWrangler(child!));
    if (results.some((r) => !r.ok)) {
      for (const f of [logFile, ...extraLogs]) {
        if (fs.existsSync(f)) console.log(`\n--- ${path.basename(f)} (tail) ---\n` + fs.readFileSync(f, 'utf8').slice(-3000));
      }
    }
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  const passed = results.filter((r) => r.ok).length;
  console.log('\n================ TOKENMIRE WORKERD VERIFICATION ================');
  for (const r of results) console.log(`${r.ok ? '[PASS]' : '[FAIL]'} ${r.name} (${r.ms}ms)`);
  console.log(`${passed}/${results.length} checks passed`);
  console.log('================================================================');
  return passed === results.length && results.length > 0 ? 0 : 1;
}

// Run only when executed directly, so tests can import the RFC 6455 frame helpers without booting workerd
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await main();
}
