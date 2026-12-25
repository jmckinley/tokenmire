import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { GeneratedDecoy, KvNamespaceLike, TarpitConfig, TarpitEvent } from '../src/core/types.ts';
import { configFromEnv } from '../src/core/config.ts';
import { compareHeadersForMirror, MIRROR_HEADER_DENYLIST, runConfigDoctor } from '../src/core/doctor.ts';
import { generateDecoyPayload } from '../src/core/decoy-responses.ts';
import { buildDecoyCatalog, getWindowId, makeLabyrinthHopUrl } from '../src/core/path-generator.ts';
import { derivePlantedTag, verifyPlantedTag } from '../src/core/hmac-canaries.ts';
import {
  detectHoneyReplays,
  honeyCredentials,
  honeyEnvPairs,
  maskHoneyValue,
  overlapsHoneyValue,
  scrubHoneyValues,
} from '../src/core/honey-credentials.ts';
import { extractCanariesFromPayload } from '../src/core/signals.ts';
import { createTarpitMiddleware } from '../src/adapters/node.ts';
import {
  buildPlantedResponse,
  mintPlantedCanary,
  normalizePlantedOrigin,
  parsePlantedPath,
  PLANTED_KINDS,
  PLANTED_MINT_TYPES,
  plantedCanaryPath,
  sanitizePlantedLabel,
  verifyPlantedPath,
} from '../src/core/planted-canaries.ts';
import type { PlantedKind, PlantedMintType } from '../src/core/planted-canaries.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';

const BASE = 'https://app.example.com';
const T0 = Date.UTC(2026, 11, 24, 9, 0, 0);
const SEED = 'v1-2-phase3-byo-planted-seed';
const DAY_MS = 86_400_000;
const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../src/cli.ts');

const HONEY = {
  honeyAwsAccessKeyId: ['AKIA', 'HONEYTESTKEY2345'].join(''),
  honeyAwsSecretAccessKey: ['hOnEy/SeCrEt+KeY', '0123456789abcdefghijKLMN'].join(''),
  honeyGithubToken: ['ghp_', 'HoneyGithubToken0123456789abcdefABCD'].join(''),
  honeyOpenaiApiKey: ['sk-proj-', 'HoneyOpenAiKey0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH'].join(''),
  honeyAnthropicApiKey: ['sk-ant-api03-', 'HoneyAnthropicKey0123456789abcdefghijklmnopqrstuvwxyz'].join(''),
} as const;
const HONEY_VALUES = Object.values(HONEY);

function makeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  return { ...DEFAULT_CONFIG, seed: SEED, baseTtfbMs: 0, dripDelayMs: 0, dripChunks: 1, epochRefreshCooldownMin: 0, ...overrides };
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
  headers: Headers;
  bytes: number;
  matched: boolean;
  event?: TarpitEvent;
}

async function hit(engine: TarpitEngine, p: string, init: RequestInit = {}, opts: { nowMs?: number; ip?: string } = {}): Promise<Hit> {
  const pending: Array<Promise<unknown>> = [];
  const res = await engine.handle(new Request(new URL(p, BASE), init), {
    nowMs: opts.nowMs ?? T0,
    remoteAddress: opts.ip ?? '203.0.113.10',
    waitUntil: (pr) => pending.push(pr),
  });
  const buf = res.response ? new Uint8Array(await res.response.arrayBuffer()) : new Uint8Array();
  await Promise.all(pending);
  return {
    status: res.response?.status ?? 0,
    text: new TextDecoder().decode(buf),
    headers: res.response?.headers ?? new Headers(),
    bytes: buf.length,
    matched: res.matched,
    event: res.event,
  };
}

function decoy(category: GeneratedDecoy['category'], template: string, p: string): GeneratedDecoy {
  return { path: p, category, template, label: template, advertisedInRobots: false };
}

function render(cfg: TarpitConfig, d: GeneratedDecoy, method = 'GET'): string {
  return generateDecoyPayload(cfg, d, new URL(d.path, BASE), method, { nowMs: T0, windowId: getWindowId(cfg, T0) }).body;
}

function assertNoRawHoney(text: string, where: string): void {
  for (const v of HONEY_VALUES) {
    assert.ok(!text.includes(v), `${where} leaks a raw honey value (${maskHoneyValue(v)})`);
    assert.ok(!text.includes(encodeURIComponent(v)), `${where} leaks a percent-encoded honey value`);
  }
}

describe('v1.2 Phase 3 G1: BYO honey credential config', () => {
  it('configFromEnv reads all five HONEY_* variables (trimmed, empty = unset)', () => {
    const cfg = configFromEnv({
      TARPIT_SEED: 'phase3-env-seed-0123456789abcdef',
      HONEY_AWS_ACCESS_KEY_ID: ` ${HONEY.honeyAwsAccessKeyId} `,
      HONEY_AWS_SECRET_ACCESS_KEY: HONEY.honeyAwsSecretAccessKey,
      HONEY_GITHUB_TOKEN: HONEY.honeyGithubToken,
      HONEY_OPENAI_API_KEY: HONEY.honeyOpenaiApiKey,
      HONEY_ANTHROPIC_API_KEY: '  ',
    });
    assert.equal(cfg.honeyAwsAccessKeyId, HONEY.honeyAwsAccessKeyId);
    assert.equal(cfg.honeyAwsSecretAccessKey, HONEY.honeyAwsSecretAccessKey);
    assert.equal(cfg.honeyGithubToken, HONEY.honeyGithubToken);
    assert.equal(cfg.honeyOpenaiApiKey, HONEY.honeyOpenaiApiKey);
    assert.equal(cfg.honeyAnthropicApiKey, undefined);
    assert.equal(configFromEnv({ TARPIT_SEED: 'phase3-env-seed-0123456789abcdef' }).honeyGithubToken, undefined);
  });

  it('honeyCredentials normalises, pairs AWS only when both halves exist, and ignores unsafe values', () => {
    const full = honeyCredentials(makeConfig(HONEY));
    assert.deepEqual(full.aws, { accessKeyId: HONEY.honeyAwsAccessKeyId, secretAccessKey: HONEY.honeyAwsSecretAccessKey });
    assert.equal(full.values.length, 5);
    assert.ok(full.values[0]!.length >= full.values[4]!.length, 'longest first');
    const half = honeyCredentials(makeConfig({ honeyAwsAccessKeyId: HONEY.honeyAwsAccessKeyId }));
    assert.equal(half.aws, undefined);
    assert.deepEqual(half.values, [HONEY.honeyAwsAccessKeyId]);
    const unsafe = honeyCredentials(makeConfig({ honeyGithubToken: 'short', honeyOpenaiApiKey: 'has space in it ok', honeyAnthropicApiKey: 'q"uoted-value-123' }));
    assert.deepEqual(unsafe.values, []);
  });

  it('maskHoneyValue / scrubHoneyValues / detectHoneyReplays never expose the raw value', () => {
    assert.equal(maskHoneyValue(HONEY.honeyAwsAccessKeyId), 'AKIAHO***2345');
    assert.equal(maskHoneyValue('short'), '***');
    const text = `a=${HONEY.honeyAwsSecretAccessKey}&b=${encodeURIComponent(HONEY.honeyAwsSecretAccessKey)}`;
    const scrubbed = scrubHoneyValues(text, [HONEY.honeyAwsSecretAccessKey]);
    assert.equal(scrubbed, `a=${maskHoneyValue(HONEY.honeyAwsSecretAccessKey)}&b=${maskHoneyValue(HONEY.honeyAwsSecretAccessKey)}`);
    const hits = detectHoneyReplays(`x ${HONEY.honeyGithubToken} y`, HONEY_VALUES, T0);
    assert.equal(hits.length, 1);
    assert.equal(hits[0]!.type, 'byo_honey_key');
    assert.equal(hits[0]!.value, maskHoneyValue(HONEY.honeyGithubToken));
    assert.deepEqual(detectHoneyReplays('', HONEY_VALUES, T0), []);
    assert.deepEqual(detectHoneyReplays('anything', [], T0), []);
  });

  it('honeyEnvPairs avoids shadowing AI breadcrumb names and repeats no value', () => {
    const honey = honeyCredentials(makeConfig(HONEY));
    const free = honeyEnvPairs(honey, []);
    assert.deepEqual(free.map(([k]) => k), ['GITHUB_TOKEN', 'OPENAI_API_KEY', 'ANTHROPIC_API_KEY']);
    const taken = honeyEnvPairs(honey, [['OPENAI_API_KEY', 'gw-key'], ['ANTHROPIC_API_KEY', HONEY.honeyAnthropicApiKey]]);
    assert.deepEqual(taken, [['GITHUB_TOKEN', HONEY.honeyGithubToken], ['OPENAI_BATCH_API_KEY', HONEY.honeyOpenaiApiKey]]);
  });
});

describe('v1.2 Phase 3 G1: BYO honey credentials are embedded in decoys', () => {
  const cfg = makeConfig(HONEY);

  it('env_config in every format (.env, JSON, YAML, TOML, INI) carries the AWS pair and the BYO tokens', () => {
    for (const p of ['/ops/.env', '/ops/config.json', '/ops/settings.yaml', '/ops/app.toml', '/ops/app.ini']) {
      const body = render(cfg, decoy('env_config', 'env', p));
      for (const v of HONEY_VALUES) assert.ok(body.includes(v), `${p} embeds ${maskHoneyValue(v)}`);
    }
    const dotenv = render(cfg, decoy('env_config', 'env', '/ops/.env'));
    assert.match(dotenv, new RegExp(`^AWS_ACCESS_KEY_ID=${HONEY.honeyAwsAccessKeyId}$`, 'm'));
    assert.match(dotenv, new RegExp(`^GITHUB_TOKEN=${HONEY.honeyGithubToken}$`, 'm'));
    assert.ok(!dotenv.includes(`OPENAI_API_KEY=${HONEY.honeyOpenaiApiKey}`), 'gateway key keeps OPENAI_API_KEY');
    assert.match(dotenv, new RegExp(`^OPENAI_BATCH_API_KEY=${HONEY.honeyOpenaiApiKey}$`, 'm'));
    const noAi = render(makeConfig({ ...HONEY, enableAiLures: false }), decoy('env_config', 'env', '/ops/.env'));
    assert.match(noAi, new RegExp(`^OPENAI_API_KEY=${HONEY.honeyOpenaiApiKey}$`, 'm'), 'no AI breadcrumbs: conventional name');
    assert.match(noAi, new RegExp(`^ANTHROPIC_API_KEY=${HONEY.honeyAnthropicApiKey}$`, 'm'));
  });

  it('terraform-state carries the BYO AWS pair; .git/config the BYO GitHub token, all else byte-identical', () => {
    const tf = JSON.parse(render(cfg, decoy('crypto_infra', 'terraform-state', '/infra/terraform.tfstate'))) as {
      resources: Array<{ type: string; instances: Array<{ attributes: Record<string, string> }> }>;
    };
    const key = tf.resources.find((r) => r.type === 'aws_iam_access_key')!.instances[0]!.attributes;
    assert.equal(key.id, HONEY.honeyAwsAccessKeyId);
    assert.equal(key.secret, HONEY.honeyAwsSecretAccessKey);

    const git = decoy('crypto_infra', 'git-config', '/.git/config');
    const withHoney = render(cfg, git);
    const without = render(makeConfig(), git);
    assert.ok(withHoney.includes(`https://oauth2:${HONEY.honeyGithubToken}@github.com/`));
    const synthetic = without.match(/oauth2:(ghp_[A-Za-z0-9]+)@/)![1]!;
    assert.equal(withHoney, without.replace(synthetic, HONEY.honeyGithubToken), 'only the token changes');
  });

  it('AI config decoys carry the BYO OpenAI and Anthropic keys', () => {
    for (const template of ['ai-gateway-yaml', 'ai-dotenv', 'ai-model-providers']) {
      const body = render(cfg, decoy('ai_config', template, `/ai/${template}`));
      assert.ok(body.includes(HONEY.honeyOpenaiApiKey), `${template} has the OpenAI honey key`);
      assert.ok(body.includes(HONEY.honeyAnthropicApiKey), `${template} has the Anthropic honey key`);
    }
  });

  it('HEAD matches GET byte for byte on a BYO env decoy, and nothing honey is registered or persisted', async () => {
    const kv = new CountingKv();
    const engine = new TarpitEngine(cfg, { canaryStore: kv });
    const env = buildDecoyCatalog(cfg, T0, 0).decoys.find((d) => d.category === 'env_config')!;
    const get = await hit(engine, env.path);
    const head = await hit(engine, env.path, { method: 'HEAD' });
    assert.equal(get.status, 200);
    assert.equal(head.status, 200);
    assert.equal(head.bytes, 0);
    assert.equal(Number(head.headers.get('content-length')), get.bytes);
    assert.ok(get.text.includes(HONEY.honeyAwsAccessKeyId));
    const aiCfg = buildDecoyCatalog(cfg, T0, 0).lures.find((l) => l.category === 'ai_config' && l.template === 'ai-dotenv')!;
    const ai = await hit(engine, aiCfg.path);
    assert.ok(ai.text.includes(HONEY.honeyAnthropicApiKey));
    const registry = (engine as unknown as { canaryRegistry: { list(): Array<{ value: string }> } }).canaryRegistry.list();
    assert.ok(registry.length > 0, 'synthetic canaries are still registered');
    assertNoRawHoney(JSON.stringify(registry), 'canary registry');
    assertNoRawHoney(JSON.stringify([...kv.store.values()]), 'KV');
    assertNoRawHoney(JSON.stringify(get.event), 'decoy event');
  });
});

describe('v1.2 Phase 3 G1: BYO honey replay detection', () => {
  const cfg = makeConfig(HONEY);
  const byoReplay = (e: TarpitEvent | undefined) => e?.canaryReplays.filter((c) => c.type === 'byo_honey_key') ?? [];

  it('fires CRITICAL on a real route on a fresh isolate, with zero KV traffic and masked values only', async () => {
    for (const v of HONEY_VALUES) {
      const kv = new CountingKv();
      const events: TarpitEvent[] = [];
      const engine = new TarpitEngine(cfg, { canaryStore: kv, onEvent: (e) => events.push(e) });
      const res = await hit(engine, '/api/orders', { headers: { 'x-api-key': v, 'user-agent': `curl/8 ${v}` } });
      assert.equal(res.matched, false);
      assert.equal(events.length, 1, `replay of ${maskHoneyValue(v)} fires`);
      const ev = events[0]!;
      assert.equal(ev.severity, 'critical');
      assert.ok(ev.artexIndicators.includes('canary:replayed:byo_honey_key'));
      assert.deepEqual(byoReplay(ev).map((c) => c.value), [maskHoneyValue(v)]);
      assert.equal(kv.gets + kv.puts, 0, 'stateless: zero KV reads and writes');
      assertNoRawHoney(JSON.stringify(ev), 'real-route event');
    }
  });

  it('fires on a decoy route (query, Basic-free bearer, body) and scrubs query, snippet and user agent', async () => {
    const kv = new CountingKv();
    const engine = new TarpitEngine(cfg, { canaryStore: kv });
    const hop = makeLabyrinthHopUrl(cfg, 'byo-hop', 2);
    const viaQuery = await hit(engine, `${hop}${hop.includes('?') ? '&' : '?'}token=${encodeURIComponent(HONEY.honeyAwsSecretAccessKey)}`, {
      headers: { 'user-agent': HONEY.honeyGithubToken, authorization: `Bearer ${HONEY.honeyOpenaiApiKey}` },
    });
    assert.ok(viaQuery.matched);
    assert.equal(viaQuery.event!.severity, 'critical');
    assert.equal(byoReplay(viaQuery.event).length, 2, 'secret (query) and OpenAI key (bearer)');
    assert.ok(viaQuery.event!.userAgent.includes(maskHoneyValue(HONEY.honeyGithubToken)));
    assertNoRawHoney(JSON.stringify(viaQuery.event), 'decoy event');

    const portal = buildDecoyCatalog(cfg, T0, 0).decoys.find((d) => d.category === 'admin_portal')!;
    const viaBody = await hit(engine, portal.path, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: `email=ops%40example.com&note=${HONEY.honeyAnthropicApiKey}&password=x`,
    });
    assert.deepEqual(byoReplay(viaBody.event).map((c) => c.value), [maskHoneyValue(HONEY.honeyAnthropicApiKey)]);
    assert.ok(viaBody.event!.capturedSnippet!.includes(maskHoneyValue(HONEY.honeyAnthropicApiKey)));
    assertNoRawHoney(JSON.stringify(viaBody.event), 'POST event');
    assert.equal(kv.gets, 0, 'BYO values never cost a KV read');
  });

  it('strict auth gates accept a presented BYO honey key on any isolate', async () => {
    const strict = makeConfig({ ...HONEY, authGateMode: 'strict', authGateLabyrinth: true });
    const hop = makeLabyrinthHopUrl(strict, 'byo-strict', 2);
    assert.equal((await hit(new TarpitEngine(strict), hop, { headers: { 'x-api-key': HONEY.honeyAwsAccessKeyId } })).status, 200);
    assert.equal((await hit(new TarpitEngine(strict), hop, { headers: { 'x-api-key': ['AKIA', 'NOTTHEHONEYKEY23'].join('') } })).status, 401);
  });

  it('without BYO config nothing changes: no byo replays, events untouched', async () => {
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(makeConfig(), { onEvent: (e) => events.push(e) });
    await hit(engine, '/api/orders', { headers: { 'x-api-key': HONEY.honeyAwsAccessKeyId } });
    assert.equal(events.length, 0);
  });
});

describe('v1.2 Phase 3 E8: planted canarytokens', () => {
  const cfg = makeConfig({ rotationWindowHours: 24 });
  const tagged = async (kind: PlantedKind, label: string, suffix = '') => `${plantedCanaryPath(kind, label, await derivePlantedTag(SEED, kind, label))}${suffix}`;
  const expected: Record<PlantedKind, { status: number; type: RegExp }> = {
    mcp: { status: 401, type: /^application\/json/ },
    kube: { status: 401, type: /^application\/json/ },
    webhook: { status: 200, type: /^application\/json/ },
    s3: { status: 200, type: /^application\/xml/ },
    env: { status: 200, type: /^text\/plain/ },
  };

  it('valid tags fire CRITICAL in windows 0, 20811 and 99999 (they never expire)', async () => {
    for (const windowId of [0, 20811, 99999]) {
      const nowMs = windowId * DAY_MS + 3_600_000;
      assert.equal(getWindowId(cfg, nowMs), windowId);
      for (const kind of PLANTED_KINDS) {
        const events: TarpitEvent[] = [];
        const engine = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
        const p = await tagged(kind, 'repo-ci');
        assert.ok(engine.isDecoyCandidate(new URL(p, BASE), 'GET', nowMs));
        const res = await hit(engine, p, {}, { nowMs });
        assert.equal(res.matched, true, `${kind} @ w${windowId}`);
        assert.equal(res.status, expected[kind].status, kind);
        assert.match(res.headers.get('content-type') ?? '', expected[kind].type);
        assert.equal(res.headers.get('cache-control'), 'no-store');
        const ev = events[0]!;
        assert.equal(ev.severity, 'critical');
        assert.equal(ev.triggerReason, 'planted_canary_triggered');
        assert.equal(ev.category, 'planted_canary');
        assert.equal(ev.aiAgentScore, 100);
        assert.ok(ev.artexIndicators.includes(`canary:planted:${kind}:repo-ci`));
        assert.equal(ev.windowId, windowId);
      }
    }
  });

  it('answers protocol-shaped bodies, sub-paths (kubectl, S3 path-style) and HEAD like GET', async () => {
    const engine = new TarpitEngine(cfg);
    const kube = await hit(engine, await tagged('kube', 'jump-host', '/api/v1/namespaces/default/secrets'));
    assert.equal(kube.status, 401);
    assert.deepEqual(JSON.parse(kube.text), { kind: 'Status', apiVersion: 'v1', metadata: {}, status: 'Failure', message: 'Unauthorized', reason: 'Unauthorized', code: 401 });
    const mcp = await hit(engine, await tagged('mcp', 'agent'), { method: 'POST', body: '{"jsonrpc":"2.0","method":"initialize","id":1}' });
    assert.equal(mcp.status, 401);
    assert.match(mcp.headers.get('www-authenticate') ?? '', /^Bearer error="invalid_token"/);
    const s3 = await hit(engine, await tagged('s3', 'backups', '/prod-db/2026-12-24.sql.gz'));
    assert.match(s3.text, /<ListBucketResult[^>]*><Name>backups<\/Name>/);
    const env = await hit(engine, await tagged('env', 'billing'));
    assert.match(env.text, /^CONFIG_SYNC_STATUS=ok$/m);
    const webhook = await hit(engine, await tagged('webhook', 'slack'), { method: 'POST', body: '{"text":"hi"}' });
    assert.deepEqual(JSON.parse(webhook.text), { ok: true });
    for (const kind of PLANTED_KINDS) {
      const p = await tagged(kind, 'head-parity');
      const get = await hit(new TarpitEngine(cfg), p);
      const head = await hit(new TarpitEngine(cfg), p, { method: 'HEAD' });
      assert.equal(head.status, get.status);
      assert.equal(head.bytes, 0);
      assert.equal(Number(head.headers.get('content-length')), get.bytes);
    }
  });

  it('forged, cross-kind, foreign-seed and malformed /_c/ paths are a stealth miss (matched: false)', async () => {
    const tag = await derivePlantedTag(SEED, 'mcp', 'repo-ci');
    const flipped = `${tag.slice(0, 15)}${tag[15] === '0' ? '1' : '0'}`;
    const foreign = await derivePlantedTag('another-deployment-seed', 'mcp', 'repo-ci');
    const forged = [
      `/_c/mcp/repo-ci/${flipped}`,
      `/_c/kube/repo-ci/${tag}`,
      `/_c/mcp/other-label/${tag}`,
      `/_c/mcp/repo-ci/${foreign}`,
      `/_c/mcp/repo-ci/${tag.toUpperCase()}`,
      `/_c/ftp/repo-ci/${tag}`,
      `/_c/mcp/Repo-CI/${tag}`,
      `/_c/mcp/repo-ci/${tag}extra`,
      `/_c/mcp/repo-ci`,
    ];
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
    for (const p of forged) {
      const res = await hit(engine, p, { method: 'POST', body: '{}' });
      assert.equal(res.matched, false, p);
      assert.equal(res.status, 0, `${p}: no response, the origin answers (its 404)`);
    }
    assert.equal(events.length, 0, 'forged paths raise nothing');
    assert.equal(engine.isDecoyCandidate(new URL('/_c/mcp/repo-ci', BASE), 'GET'), false);
    assert.equal(await verifyPlantedPath(SEED, `/_c/mcp/repo-ci/${flipped}`), null);
    assert.deepEqual(await verifyPlantedPath(SEED, `/_c/mcp/repo-ci/${tag}/x`), { kind: 'mcp', label: 'repo-ci', tag });
  });

  it('label sanitising, path parsing, origin rules and mint errors', async () => {
    assert.equal(sanitizePlantedLabel('  Prod Jump Host!! '), 'prod-jump-host');
    assert.equal(sanitizePlantedLabel('__x__'), 'x');
    assert.equal(sanitizePlantedLabel('a'.repeat(80)), 'a'.repeat(48));
    assert.equal(sanitizePlantedLabel('!!!'), null);
    assert.equal(parsePlantedPath('/api/_c/mcp/a/0123456789abcdef'), null);
    assert.equal(parsePlantedPath(`/_c/mcp/a/0123456789abcdef/${'x'.repeat(3000)}`), null);
    assert.equal(normalizePlantedOrigin('https://app.example.com/some/path?q=1'), 'https://app.example.com');
    assert.equal(normalizePlantedOrigin('http://localhost:8787'), 'http://localhost:8787');
    for (const bad of ['http://app.example.com', 'ftp://x.example', 'https://user:pw@x.example', 'not a url']) {
      assert.equal(normalizePlantedOrigin(bad), null, bad);
    }
    await assert.rejects(mintPlantedCanary(SEED, 'mcp', '***', 'https://a.example'), RangeError);
    await assert.rejects(mintPlantedCanary(SEED, 'mcp', 'ok', 'http://a.example'), RangeError);
    await assert.rejects(mintPlantedCanary(SEED, 'ftp' as PlantedMintType, 'ok', 'https://a.example'), RangeError);
    assert.equal(buildPlantedResponse({ kind: 'webhook', label: 'x', tag: '0'.repeat(16) }).status, 200);
  });

  it('mintPlantedCanary output verifies and fires on the engine for every type', async () => {
    const engine = new TarpitEngine(cfg);
    for (const type of PLANTED_MINT_TYPES) {
      const minted = await mintPlantedCanary(SEED, type, '9 Ops Runner', 'https://app.example.com/');
      assert.equal(minted.label, '9-ops-runner');
      assert.ok(await verifyPlantedTag(SEED, minted.kind, minted.label, minted.tag));
      assert.ok(minted.content.includes(minted.url), `${type} artifact embeds its URL`);
      const res = await hit(engine, new URL(minted.url).pathname);
      assert.equal(res.matched, true, type);
      if (type === 'env') assert.match(minted.content, /^X9_OPS_RUNNER_CONFIG_URL=/m, 'env names never start with a digit');
    }
  });
});

describe('v1.2 Phase 3 E8: CLI mint-canary', () => {
  const run = (args: string[], env: Record<string, string> = {}) =>
    spawnSync(process.execPath, [CLI, 'mint-canary', ...args], {
      cwd: os.tmpdir(),
      encoding: 'utf8',
      env: { ...process.env, TARPIT_SEED: '', ...env },
    });

  it('prints a ready-to-plant artifact for all five types (stdout is the clean file)', async () => {
    for (const type of PLANTED_MINT_TYPES) {
      const res = run(['--type', type, '--label', 'ci-runner', '--origin', 'https://app.example.com', '--seed', SEED]);
      assert.equal(res.status, 0, res.stderr);
      const kind = type === 'kubeconfig' ? 'kube' : type;
      const tag = await derivePlantedTag(SEED, kind, 'ci-runner');
      const url = `https://app.example.com/_c/${kind}/ci-runner/${tag}`;
      assert.ok(res.stdout.includes(url), `${type} stdout has ${url}`);
      assert.match(res.stderr, /Trigger URL: https:\/\/app\.example\.com\/_c\//);
      assert.ok(!res.stdout.startsWith('#'), 'notes go to stderr');
      if (type === 'mcp') {
        const json = JSON.parse(res.stdout) as { mcpServers: Record<string, { type: string; url: string }> };
        assert.deepEqual(json.mcpServers['ci-runner'], { type: 'http', url });
      }
      if (type === 'kubeconfig') {
        assert.match(res.stdout, new RegExp(`^    server: "${url.replace(/[./]/g, '\\$&')}"$`, 'm'));
        assert.ok(!/certificate-authority|insecure-skip-tls-verify/.test(res.stdout), 'no bogus CA, no TLS bypass');
        assert.match(res.stdout, /^current-context: "ci-runner"$/m);
      }
      if (type === 's3') assert.match(res.stdout, /^endpoint_url = https:\/\//m);
      if (type === 'env') assert.match(res.stdout, /^CI_RUNNER_CONFIG_URL=https:\/\//m);
      if (type === 'webhook') assert.equal(res.stdout.trim(), url);
    }
  });

  it('reads TARPIT_SEED from the environment and rejects bad input', () => {
    const viaEnv = run(['--type', 'webhook', '--label', 'x1', '--origin', 'https://a.example'], { TARPIT_SEED: SEED });
    assert.equal(viaEnv.status, 0, viaEnv.stderr);
    assert.equal(run(['--type', 'webhook', '--label', 'x1', '--origin', 'https://a.example']).status, 1, 'no seed');
    assert.equal(run(['--type', 'ftp', '--label', 'x1', '--origin', 'https://a.example', '--seed', SEED]).status, 1);
    assert.equal(run(['--type', 'mcp', '--label', 'x1', '--origin', 'http://a.example', '--seed', SEED]).status, 1);
    assert.equal(run(['--type', 'mcp', '--label', '!!!', '--origin', 'https://a.example', '--seed', SEED]).status, 1);
  });
});

describe('v1.2 Phase 3 E6: compareHeadersForMirror', () => {
  it('suggests only safe, differing upstream headers and never a denylisted one', () => {
    const upstream = new Headers({
      server: 'nginx/1.25.3',
      'x-powered-by': 'Express',
      'strict-transport-security': 'max-age=63072000',
      vary: 'Accept-Encoding',
      'x-frame-options': 'DENY',
    });
    for (const name of MIRROR_HEADER_DENYLIST) {
      if (name !== 'connection' && name !== 'transfer-encoding' && name !== 'content-length') upstream.set(name, `upstream-${name}`);
    }
    const decoyHeaders = new Headers({ server: 'nginx', 'x-frame-options': 'DENY', 'content-type': 'text/plain', 'x-debug': '1' });
    const diff = compareHeadersForMirror(upstream, decoyHeaders);
    assert.deepEqual(diff.suggested, {
      Server: 'nginx/1.25.3',
      'Strict-Transport-Security': 'max-age=63072000',
      'X-Powered-By': 'Express',
    });
    assert.ok(diff.ignored.includes('vary'), 'Vary is per-response negotiation state: never mirrored');
    for (const name of Object.keys(diff.suggested)) assert.ok(!MIRROR_HEADER_DENYLIST.has(name.toLowerCase()));
    assert.ok(diff.ignored.includes('set-cookie') && diff.ignored.includes('cf-ray') && diff.ignored.includes('content-security-policy'));
    assert.deepEqual(diff.decoyOnly, ['x-debug']);
    const json = JSON.parse(diff.mirrorHeadersJson) as Record<string, string>;
    assert.equal(json['X-Frame-Options'], 'DENY', 'already-matching safe headers stay in the merged JSON');
    assert.equal(json.Server, 'nginx/1.25.3');
    for (const name of Object.keys(json)) assert.ok(!MIRROR_HEADER_DENYLIST.has(name.toLowerCase()), name);
  });

  it('identical headers need no change; overlong values are ignored', () => {
    const h = new Headers({ server: 'nginx', 'x-long': 'v'.repeat(2000) });
    const diff = compareHeadersForMirror(h, new Headers({ server: 'nginx' }));
    assert.deepEqual(diff.suggested, {});
    assert.deepEqual(diff.ignored, ['x-long']);
    assert.equal(MIRROR_HEADER_DENYLIST.size, 35);
  });

  it('doctor --compare fetches the origin and prints a MIRROR_HEADERS_JSON suggestion', async () => {
    const server = http.createServer((_req, res) => {
      res.setHeader('Server', 'Apache/2.4.58');
      res.setHeader('X-Powered-By', 'PHP/8.3');
      res.setHeader('Set-Cookie', 'sid=abc; HttpOnly');
      res.end('ok');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as { port: number };
    try {
      const out = await new Promise<{ code: number | null; stdout: string }>((resolve) => {
        const child = spawn(process.execPath, [CLI, 'doctor', '--env', path.join(os.tmpdir(), 'tm-none.env'), '--compare', `http://127.0.0.1:${port}/`], {
          cwd: os.tmpdir(),
          env: { ...process.env, TARPIT_SEED: 'phase3-compare-seed-0123456789abcdef', DASHBOARD_TOKEN: 'phase3-dashboard-token-0123456789' },
        });
        let stdout = '';
        child.stdout.on('data', (c: Buffer) => (stdout += c.toString()));
        child.on('close', (code) => resolve({ code, stdout }));
      });
      assert.match(out.stdout, /Header comparison against http:\/\/127\.0\.0\.1:\d+ \(HTTP 200\)/);
      assert.match(out.stdout, /Upstream sends Server: Apache\/2\.4\.58/);
      assert.match(out.stdout, /MIRROR_HEADERS_JSON='\{[^']*"X-Powered-By":"PHP\/8\.3"/);
      assert.ok(!/"Set-Cookie"/.test(out.stdout), 'denylisted header never suggested');
    } finally {
      server.close();
    }
  });
});

describe('v1.2 Phase 3: doctor BYO honey checks', () => {
  const good = { TARPIT_SEED: 'doctor-seed-0123456789abcdef-xyz', DASHBOARD_TOKEN: 'doctor-dashboard-token-0123456789' };
  const check = (env: Record<string, string>, id: string) => runConfigDoctor({ ...good, ...env }, '22.18.0').checks.find((c) => c.id === id);

  it('warns on half an AWS pair, a non-AKIA id and unusable values; passes a full set', () => {
    const onlyId = check({ HONEY_AWS_ACCESS_KEY_ID: HONEY.honeyAwsAccessKeyId }, 'honey_aws_pair')!;
    assert.equal(onlyId.status, 'warn');
    assert.match(onlyId.message, /Only HONEY_AWS_ACCESS_KEY_ID is set/);
    assert.match(check({ HONEY_AWS_SECRET_ACCESS_KEY: HONEY.honeyAwsSecretAccessKey }, 'honey_aws_pair')!.message, /Only HONEY_AWS_SECRET_ACCESS_KEY/);
    assert.equal(check({ HONEY_AWS_ACCESS_KEY_ID: 'not-an-aws-key-id', HONEY_AWS_SECRET_ACCESS_KEY: HONEY.honeyAwsSecretAccessKey }, 'honey_aws_pair')!.status, 'warn');
    assert.equal(check({ HONEY_GITHUB_TOKEN: 'short' }, 'honey_values')!.status, 'warn');
    const full = runConfigDoctor({
      ...good,
      HONEY_AWS_ACCESS_KEY_ID: HONEY.honeyAwsAccessKeyId,
      HONEY_AWS_SECRET_ACCESS_KEY: HONEY.honeyAwsSecretAccessKey,
      HONEY_GITHUB_TOKEN: HONEY.honeyGithubToken,
    }, '22.18.0');
    assert.equal(full.checks.find((c) => c.id === 'honey_aws_pair'), undefined);
    assert.equal(full.checks.find((c) => c.id === 'honey_values')!.status, 'pass');
    assertNoRawHoney(JSON.stringify(full.checks), 'doctor output');
    assert.equal(check({}, 'honey_values'), undefined, 'nothing reported when BYO is unused');
  });
});

/**
 * Decodes every spelling a reader could turn back into a honey value (one level of %25 double encoding,
 * %XX in either case, JSON \/ and \u00XX), then fails on ANY 12-character window of a honey value. The
 * mask (first 6 + '***' + last 4) never contains one, so a straddled partial, a decodable encoding or a
 * fragment is caught where assertNoRawHoney (raw + canonical form only) would miss it.
 */
function decodeAll(text: string): string {
  return text
    .replace(/%25([0-9a-f]{2})/gi, '%$1')
    .replace(/%([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(Number.parseInt(h, 16)))
    .replace(/\\u00([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(Number.parseInt(h, 16)))
    .replace(/\\\//g, '/');
}

function assertNoHoneyLeak(text: string, where: string, values: readonly string[] = HONEY_VALUES): void {
  const views = [text, decodeAll(text)];
  for (const v of values) {
    for (let i = 0; i + 12 <= v.length; i++) {
      const window = v.slice(i, i + 12);
      for (const view of views) assert.ok(!view.includes(window), `${where} leaks a fragment of ${maskHoneyValue(v)}: "${window}"`);
    }
  }
}

describe('v1.2 Phase 3 review P1: BYO honey scrubbing is complete', () => {
  const cfg = makeConfig(HONEY);
  const byoReplay = (e: TarpitEvent | undefined) => e?.canaryReplays.filter((c) => c.type === 'byo_honey_key') ?? [];

  it('scrubs BEFORE truncating: values straddling the snippet (256), user agent (512), query (1024) and path (512) cuts never leak', async () => {
    const secret = HONEY.honeyAwsSecretAccessKey;
    const engine = new TarpitEngine(cfg);
    const portal = buildDecoyCatalog(cfg, T0, 0).decoys.find((d) => d.category === 'admin_portal')!;
    // capturedSnippet: secret starts at char 230, so the 256-char cut lands inside it
    const bodyPrefix = 'email=ops%40example.com&note=';
    const body = `${bodyPrefix}${'n'.repeat(230 - bodyPrefix.length)}${secret}&password=x`;
    assert.equal(body.indexOf(secret), 230);
    const snippet = await hit(engine, portal.path, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', 'user-agent': `${'u'.repeat(500)}${HONEY.honeyGithubToken}` },
      body,
    });
    // Scrubbed first (the 40-char secret becomes its 13-char mask), so the whole mask fits inside the cut
    assert.ok(snippet.event!.capturedSnippet!.includes(maskHoneyValue(secret)), 'mask, not a 26-char partial');
    assert.equal(snippet.event!.userAgent, `${'u'.repeat(500)}${maskHoneyValue(HONEY.honeyGithubToken)}`.slice(0, 512), 'cut after masking');
    assertNoHoneyLeak(JSON.stringify(snippet.event), 'snippet / user-agent straddle');
    assert.deepEqual(byoReplay(snippet.event).map((c) => c.value).sort(), [maskHoneyValue(secret)].sort(), 'still detected (body)');

    // query on a non-AI decoy (raw url.search is logged): the secret straddles the 1024-char cut
    const hop = makeLabyrinthHopUrl(cfg, 'straddle-hop', 2);
    const sep = hop.includes('?') ? '&' : '?';
    const pad = 1024 - new URL(`${hop}${sep}x=`, BASE).search.length - 10;
    const q = await hit(engine, `${hop}${sep}x=${'q'.repeat(pad)}&k=${HONEY.honeyOpenaiApiKey}`);
    assert.ok(q.matched);
    assert.equal(q.event!.query.length, 1024);
    assertNoHoneyLeak(JSON.stringify(q.event), 'query straddle');

    // path on a real route (the 512-char cut lands inside the honey key); an x-api-key replay raises the event
    const events: TarpitEvent[] = [];
    const real = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
    await hit(real, `/files/${'p'.repeat(500)}${HONEY.honeyAnthropicApiKey}`, { headers: { 'x-api-key': HONEY.honeyGithubToken } });
    assert.equal(events.length, 1);
    assert.equal(events[0]!.path.length, 512);
    assertNoHoneyLeak(JSON.stringify(events[0]), 'path straddle');
  });

  it('detects and scrubs non-canonical %41 / %2f encodings, double encoding, JSON \\/ escapes and Basic auth', async () => {
    const engine = new TarpitEngine(cfg);
    const hop = makeLabyrinthHopUrl(cfg, 'encoded-hop', 2);
    const sep = hop.includes('?') ? '&' : '?';
    const id = HONEY.honeyAwsAccessKeyId;
    const secret = HONEY.honeyAwsSecretAccessKey;
    // %41 for 'A' (encodeURIComponent never emits it) and a lowercase %2f / %2b for the secret's '/' and '+'
    const nonCanonical = `x=%41${id.slice(1)}&y=${secret.replace('/', '%2f').replace('+', '%2b')}&z=%2541${id.slice(1)}`;
    const res = await hit(engine, `${hop}${sep}${nonCanonical}`);
    assert.ok(res.matched);
    assert.deepEqual(byoReplay(res.event).map((c) => c.value).sort(), [maskHoneyValue(id), maskHoneyValue(secret)].sort());
    assert.ok(!res.event!.query.includes('%41'), 'the %41 spelling is replaced by the mask');
    assertNoHoneyLeak(JSON.stringify(res.event), 'non-canonical query');

    // JSON body with PHP-style \/ escapes: detected (P2) and never logged decodable
    const portal = buildDecoyCatalog(cfg, T0, 0).decoys.find((d) => d.category === 'admin_portal')!;
    const json = await hit(engine, portal.path, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: `{"email":"a@b.c","note":"${secret.replace('/', '\\/')}","password":"x"}`,
    });
    assert.deepEqual(byoReplay(json.event).map((c) => c.value), [maskHoneyValue(secret)]);
    assertNoHoneyLeak(JSON.stringify(json.event), 'JSON-escaped body');

    // git sends a PAT as Basic auth: detected on a real route
    const events: TarpitEvent[] = [];
    const real = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
    await hit(real, '/repo.git/info/refs', { headers: { authorization: `Basic ${btoa(`x-access-token:${HONEY.honeyGithubToken}`)}` } });
    assert.deepEqual(byoReplay(events[0]).map((c) => c.value), [maskHoneyValue(HONEY.honeyGithubToken)]);
    assertNoHoneyLeak(JSON.stringify(events[0]), 'Basic auth event');

    assert.equal(scrubHoneyValues(`a=%41${id.slice(1)} b=\\u0041${id.slice(1)} c=%2541${id.slice(1)}`, [id]), `a=${maskHoneyValue(id)} b=${maskHoneyValue(id)} c=${maskHoneyValue(id)}`);
  });

  it('never sends a honey value to the third-party AI synthesizer (attackerSnippet and path are scrubbed)', async () => {
    const calls: string[] = [];
    const fetchFn = (async (input: string | URL | Request, init?: RequestInit) => {
      calls.push(`${String(input)}\n${typeof init?.body === 'string' ? init.body : ''}`);
      const content = `<html><body><h1>Internal sync</h1><p>${'Synthetic audit record. '.repeat(10)}</p></body></html>`;
      return new Response(JSON.stringify({ choices: [{ message: { content } }] }), { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    const aiCfg = makeConfig({ ...HONEY, aiProvider: 'openai', aiApiKey: 'sk-test-ai-provider-key-000000', aiBaseUrl: 'https://llm.invalid/v1' });
    const engine = new TarpitEngine(aiCfg, { fetchFn });
    const hop = makeLabyrinthHopUrl(aiCfg, 'ai-hop', 2);
    const res = await hit(engine, hop, {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: `deploy with ${HONEY.honeyGithubToken} and ${encodeURIComponent(HONEY.honeyAwsSecretAccessKey)}`,
    });
    assert.equal(res.status, 200);
    const modelCalls = calls.filter((c) => c.startsWith('https://llm.invalid/'));
    assert.ok(modelCalls.length >= 1, 'the synthesizer really called the model');
    assert.ok(modelCalls.some((c) => c.includes('untrusted_attacker_input')), 'the attacker snippet was sent (scrubbed)');
    for (const c of modelCalls) assertNoHoneyLeak(c, 'AI synthesizer request');
  });

  it('/_tarpit/api/stats and /siem/* never expose honey values passed as ja4 / ja3 / AS org fingerprint headers', async () => {
    const dash = 'phase3-dashboard-token-0123456789abcdef';
    const fpCfg = makeConfig({ ...HONEY, dashboardToken: dash, trustedProxy: 'xff' });
    const engine = new TarpitEngine(fpCfg);
    const env = buildDecoyCatalog(fpCfg, T0, 0).decoys.find((d) => d.category === 'env_config')!;
    await hit(engine, env.path, {
      headers: {
        'x-forwarded-for': '198.51.100.7',
        'x-ja4': HONEY.honeyGithubToken,
        'x-ja3-hash': HONEY.honeyAwsSecretAccessKey,
        'x-client-as-org': `Org ${HONEY.honeyOpenaiApiKey}`,
      },
    });
    const auth = { authorization: `Bearer ${dash}` };
    const stats = await hit(engine, '/_tarpit/api/stats', { headers: auth });
    assert.equal(stats.status, 200);
    const parsed = JSON.parse(stats.text) as { sessions: Array<{ clusterKey: string; fingerprint?: { ja4?: string } }> };
    assert.ok(parsed.sessions.length >= 1, 'the session is listed');
    assert.equal(parsed.sessions[0]!.fingerprint?.ja4, maskHoneyValue(HONEY.honeyGithubToken), 'masked hint, not the raw value');
    assert.equal(parsed.sessions[0]!.clusterKey, `ja4:${maskHoneyValue(HONEY.honeyGithubToken)}`);
    assertNoHoneyLeak(stats.text, '/api/stats');
    for (const feed of ['ndjson', 'cef', 'ecs', 'ocsf', 'stix', 'canaries', 'ioc']) {
      const r = await hit(engine, `/_tarpit/siem/${feed}`, { headers: auth });
      assert.equal(r.status, 200, feed);
      assertNoHoneyLeak(r.text, `/siem/${feed}`);
    }
  });

  it('fragments of a honey value (extractor stops before a trailing "-") never reach the registry, KV or /siem/canaries', async () => {
    // \b after [A-Za-z0-9._-]{16,} backtracks off a trailing '-', so the scanner would emit the key minus its last char
    const fragHoney = { honeyOpenaiApiKey: ['sk-proj-', 'HoneyFragmentKey0123456789abcdefghijklmn-'].join('') };
    const dash = 'phase3-dashboard-token-fragment-0123';
    const fcfg = makeConfig({ ...fragHoney, dashboardToken: dash });
    const scanned = extractCanariesFromPayload(`OPENAI_BATCH_API_KEY=${fragHoney.honeyOpenaiApiKey}\n`, {}, { ip: 'i', path: 'p', issuedAt: 't' });
    assert.ok(scanned.some((c) => c.value === fragHoney.honeyOpenaiApiKey.slice(0, -1)), 'precondition: the scanner emits the fragment');
    assert.ok(overlapsHoneyValue(fragHoney.honeyOpenaiApiKey.slice(0, -1), [fragHoney.honeyOpenaiApiKey]));
    assert.ok(!overlapsHoneyValue(['AKIA', 'UNRELATEDKEY2345'].join(''), [fragHoney.honeyOpenaiApiKey]));

    const kv = new CountingKv();
    const engine = new TarpitEngine(fcfg, { canaryStore: kv });
    const env = buildDecoyCatalog(fcfg, T0, 0).decoys.find((d) => d.category === 'env_config')!;
    const res = await hit(engine, env.path);
    assert.ok(res.text.includes(fragHoney.honeyOpenaiApiKey), 'the decoy embeds the honey key');
    const registry = (engine as unknown as { canaryRegistry: { list(): Array<{ value: string }> } }).canaryRegistry.list();
    assert.ok(registry.length > 0 && kv.puts > 0, 'synthetic canaries are still registered and persisted');
    const values = [fragHoney.honeyOpenaiApiKey];
    assertNoHoneyLeak(JSON.stringify(registry), 'registry', values);
    assertNoHoneyLeak(JSON.stringify([...kv.store.values()]), 'KV', values);
    const feed = await hit(engine, '/_tarpit/siem/canaries', { headers: { authorization: `Bearer ${dash}` } });
    assert.equal(feed.status, 200);
    assertNoHoneyLeak(feed.text, '/siem/canaries', values);
  });
});

describe('v1.2 Phase 3 review P1: planted canaries in the Node adapter and kubeconfig YAML', () => {
  const cfg = makeConfig({ rotationWindowHours: 24 });

  it('a forged /_c/ POST reaches next() with its body intact; a valid tag is answered by the tarpit', async () => {
    const middleware = createTarpitMiddleware({ ...cfg, baseTtfbMs: 0 });
    const seen: Array<{ path: string; bytes: number }> = [];
    const server = http.createServer((req, res) => {
      void middleware(req, res, () => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const bytes = Buffer.concat(chunks).length;
          seen.push({ path: req.url ?? '', bytes });
          res.statusCode = 200;
          res.end(`app saw ${bytes} bytes`);
        });
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as { port: number };
    const post = (p: string) =>
      fetch(`http://127.0.0.1:${port}${p}`, { method: 'POST', body: 'x'.repeat(100), signal: AbortSignal.timeout(5000) });
    try {
      const tag = await derivePlantedTag(SEED, 'mcp', 'repo-ci');
      const flipped = `${tag.slice(0, 15)}${tag[15] === '0' ? '1' : '0'}`;
      for (const forged of [`/_c/mcp/repo-ci/${flipped}`, `/_c/webhook/repo-ci/${tag}`, `/_c/kube/other/${tag}/api`]) {
        const res = await post(forged);
        assert.equal(res.status, 200, forged);
        assert.equal(await res.text(), 'app saw 100 bytes', `${forged}: body untouched`);
      }
      const normal = await post('/api/orders');
      assert.equal(await normal.text(), 'app saw 100 bytes');
      const valid = await post(`/_c/mcp/repo-ci/${tag}`);
      assert.equal(valid.status, 401, 'a verified tag is answered by the planted MCP lure');
      await valid.text();
      assert.deepEqual(seen.map((s) => s.bytes), [100, 100, 100, 100]);
      assert.ok(!seen.some((s) => s.path === `/_c/mcp/repo-ci/${tag}`), 'the app never sees a verified planted hit');
    } finally {
      server.close();
    }
    const engine = new TarpitEngine(cfg);
    const tag = await derivePlantedTag(SEED, 'kube', 'x1');
    assert.equal(await engine.isVerifiedPlantedCandidate(new URL(`/_c/kube/x1/${tag}/version`, BASE)), true);
    assert.equal(await engine.isVerifiedPlantedCandidate(new URL(`/_c/kube/x2/${tag}`, BASE)), false);
    assert.equal(await engine.isVerifiedPlantedCandidate(new URL('/api/orders', BASE)), false);
  });

  it('kubeconfig names are double-quoted YAML strings, so 2024 / true / null / no labels stay strings', async () => {
    for (const label of ['2024', 'true', 'null', 'no', '0x1f', 'ci-runner']) {
      const minted = await mintPlantedCanary(SEED, 'kubeconfig', label, 'https://app.example.com');
      const scalarLines = minted.content.split('\n').filter((l) => /^\s*-?\s*(name|cluster|user|current-context|server):\s/.test(l));
      assert.equal(scalarLines.length, 7, label);
      for (const line of scalarLines) assert.match(line, /:\s"[^"\\]+"$/, `${label}: ${line}`);
      assert.match(minted.content, new RegExp(`^current-context: "${label}"$`, 'm'));
      assert.match(minted.content, new RegExp(`^- name: "${label}-admin"$`, 'm'));
    }
  });
});

describe('v1.2 Phase 3 review P1: doctor --compare denylist, C1 controls and zero side effects', () => {
  it('denylists framing, redirect, auth-challenge, reporting and trace headers', () => {
    const required = [
      'content-encoding', 'location', 'keep-alive', 'www-authenticate', 'content-security-policy-report-only',
      'report-to', 'reporting-endpoints', 'nel', 'traceparent', 'tracestate', 'x-correlation-id', 'x-trace-id',
      'x-amzn-requestid', 'x-amz-request-id', 'vary', 'accept-ranges', 'allow', 'upgrade', 'te', 'trailer',
    ];
    for (const name of required) assert.ok(MIRROR_HEADER_DENYLIST.has(name), name);
    const upstream = new Headers({
      server: 'nginx',
      'content-encoding': 'gzip',
      location: 'https://app.example.com/login',
      'www-authenticate': 'Basic realm="x"',
      traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01',
      'x-amz-request-id': 'ABCDEF0123456789',
      nel: '{"report_to":"default","max_age":2592000}',
      'x-c1': 'ok\u0085evil',
    });
    const diff = compareHeadersForMirror(upstream, new Headers());
    assert.deepEqual(diff.suggested, { Server: 'nginx' });
    for (const name of ['content-encoding', 'location', 'www-authenticate', 'traceparent', 'x-amz-request-id', 'nel', 'x-c1']) {
      assert.ok(diff.ignored.includes(name), `${name} ignored`);
    }
    assert.deepEqual(JSON.parse(diff.mirrorHeadersJson), { Server: 'nginx' });
  });

  it('doctor --compare against a 301 warns, never suggests Location / Content-Encoding, and makes zero alert, SIEM or AI calls', async () => {
    let sideEffects = 0;
    const sink = http.createServer((_req, res) => {
      sideEffects++;
      res.end('{}');
    });
    const origin = http.createServer((_req, res) => {
      res.statusCode = 301;
      res.setHeader('Location', 'https://app.example.com/home');
      res.setHeader('Content-Encoding', 'gzip');
      res.setHeader('Server', 'Apache/2.4.58');
      res.end();
    });
    await Promise.all([sink, origin].map((s) => new Promise<void>((resolve) => s.listen(0, '127.0.0.1', resolve))));
    const sinkUrl = `http://127.0.0.1:${(sink.address() as { port: number }).port}`;
    const { port } = origin.address() as { port: number };
    try {
      const out = await new Promise<{ code: number | null; stdout: string }>((resolve) => {
        const child = spawn(process.execPath, [CLI, 'doctor', '--env', path.join(os.tmpdir(), 'tm-none.env'), '--compare', `http://127.0.0.1:${port}/`], {
          cwd: os.tmpdir(),
          env: {
            ...process.env,
            TARPIT_SEED: 'phase3-compare-seed-0123456789abcdef',
            DASHBOARD_TOKEN: 'phase3-dashboard-token-0123456789',
            ALERT_WEBHOOK_URL: `${sinkUrl}/alert`,
            SIEM_PUSH_URL: `${sinkUrl}/siem`,
            AI_PROVIDER: 'openai',
            AI_API_KEY: 'sk-test-0123456789abcdef',
            AI_BASE_URL: `${sinkUrl}/v1`,
          },
        });
        let stdout = '';
        child.stdout.on('data', (c: Buffer) => (stdout += c.toString()));
        child.on('close', (code) => resolve({ code, stdout }));
      });
      assert.match(out.stdout, /\(HTTP 301\)/);
      assert.match(out.stdout, /\[WARN\] .*redirect \(HTTP 301\)/);
      assert.match(out.stdout, /Upstream sends Server: Apache\/2\.4\.58/);
      assert.ok(!/"Location"|"Content-Encoding"/.test(out.stdout), 'never suggested');
      await new Promise((r) => setTimeout(r, 100));
      assert.equal(sideEffects, 0, 'sampling the decoy headers sent no alert, SIEM push or AI call');
    } finally {
      sink.close();
      origin.close();
    }
  });
});
