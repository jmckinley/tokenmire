import { describe, it, mock } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { CanaryType, GeneratedDecoy, KvNamespaceLike, TarpitConfig, TarpitEvent } from '../src/core/types.ts';
import { configFromEnv, parseRootLureMode } from '../src/core/config.ts';
import { createRng } from '../src/core/prng.ts';
import { API_VERSIONS, buildDecoyCatalog, ENVIRONMENTS, getWindowId, isValidLabyrinthHop, matchDecoyUrl, SERVICES } from '../src/core/path-generator.ts';
import { claimsRootLures, lureIndex, lureIndexFor, matchRootLure, ROOT_LURE_PATHS } from '../src/core/lure-paths.ts';
import type { LureIndex } from '../src/core/lure-paths.ts';
import {
  gatewayKey,
  hasLlmKeyMarker,
  isStatelessCanaryShape,
  LLM_CANARY_SLOTS,
  LLM_PROVIDERS,
  llmCanaryKey,
  mcpAccessToken,
  STATELESS_CANARY_TYPES,
  statelessLlmCanaries,
  stackProviders,
  tenantAiStack,
} from '../src/core/ai-canaries.ts';
import { getOidcSigningKey, oidcKid, signEs256, verifyOidcJwt } from '../src/core/crypto-keys.ts';
import { generateDecoyPayload } from '../src/core/decoy-responses.ts';
import { MCP_SUPPORTED_VERSIONS, mcpTools } from '../src/core/mcp-lure.ts';
import { maskKey } from '../src/core/llm-lure.ts';
import { safeLabel, safeOrigin } from '../src/core/lure-context.ts';
import { randomValidJwt } from '../src/core/asset-generator.ts';
import { classifySeverity } from '../src/core/alerting.ts';
import { computeAiAgentScore, extractCanariesFromPayload, extractReplayCandidates, REPLAY_BODY_SCAN_CAP } from '../src/core/signals.ts';
import { formatCefEvent, formatEcsEvent, formatOcsfEvent } from '../src/core/siem.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';
import { createTarpitMiddleware, createTarpitServer } from '../src/adapters/node.ts';
import cloudflareWorker from '../src/adapters/cloudflare.ts';

const HOST = 'app.example.com';
const BASE = `https://${HOST}`;
const T0 = Date.UTC(2026, 11, 23, 12, 0, 0);
const DAY = 86_400_000;
const JSON_RPC = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
const GATEWAY_KEY_RE = /sk-[A-Za-z0-9]{48}/;
const AKIA_RE = /AKIA[A-Z2-7]{16}/;

type Json = Record<string, any>;

function makeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  return {
    ...DEFAULT_CONFIG,
    seed: 'ai-honeypot-v2-seed',
    baseTtfbMs: 0,
    dripDelayMs: 0,
    dripChunks: 1,
    epochRefreshCooldownMin: 0,
    ...overrides,
  };
}

interface Hit {
  matched: boolean;
  status: number;
  text: string;
  json: Json;
  headers: Headers;
  event?: TarpitEvent;
}

async function hit(
  engine: TarpitEngine,
  path: string,
  init: RequestInit = {},
  opts: { nowMs?: number; ip?: string; waitUntil?: (p: Promise<unknown>) => void } = {},
): Promise<Hit> {
  const result = await engine.handle(new Request(new URL(path, BASE), init), {
    nowMs: opts.nowMs ?? T0,
    remoteAddress: opts.ip ?? '198.51.100.20',
    waitUntil: opts.waitUntil,
  });
  const text = result.response ? await result.response.text() : '';
  let json: Json = {};
  try {
    json = JSON.parse(text) as Json;
  } catch {
    // not JSON
  }
  return { matched: result.matched, status: result.response?.status ?? 0, text, json, headers: result.response?.headers ?? new Headers(), event: result.event };
}

const bearer = (token: string, extra: Record<string, string> = {}) => ({ authorization: `Bearer ${token}`, ...extra });

function indexOf(cfg: TarpitConfig, nowMs = T0): LureIndex {
  return lureIndex(buildDecoyCatalog(cfg, nowMs))!;
}

function firstMatch(text: string, re: RegExp): string {
  const m = text.match(re);
  assert.ok(m, `no match for ${re}`);
  return m[0];
}

function decodeJwt(token: string): { header: Json; payload: Json; signature: string } {
  const [h, p, s] = token.split('.');
  const dec = (seg: string) => JSON.parse(Buffer.from(seg, 'base64url').toString('utf8')) as Json;
  return { header: dec(h!), payload: dec(p!), signature: s! };
}

async function verifyWithJwks(token: string, keys: Json[]): Promise<boolean> {
  const { header } = decodeJwt(token);
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) return false;
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const cut = token.lastIndexOf('.');
  return crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    Buffer.from(token.slice(cut + 1), 'base64url'),
    new TextEncoder().encode(token.slice(0, cut)),
  );
}

async function login(engine: TarpitEngine, cfg: TarpitConfig, opts: { nowMs?: number; ip?: string; epoch?: number } = {}) {
  const portal = buildDecoyCatalog(cfg, opts.nowMs ?? T0, opts.epoch ?? 0).decoys.find((d) => d.category === 'admin_portal')!;
  const res = await hit(
    engine,
    portal.path,
    { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'ops@example.com', password: 'hunter2' }) },
    opts,
  );
  assert.equal(res.status, 200, res.text);
  return { res, token: res.json.access_token as string };
}

function rpc(engine: TarpitEngine, cfg: TarpitConfig, body: unknown, opts: { token?: string; headers?: Record<string, string>; path?: string; nowMs?: number; ip?: string } = {}) {
  const nowMs = opts.nowMs ?? T0;
  const token = opts.token ?? mcpAccessToken(cfg.seed, getWindowId(cfg, nowMs));
  return hit(
    engine,
    opts.path ?? indexOf(cfg, nowMs).mcpPath,
    { method: 'POST', headers: { ...bearer(token), ...JSON_RPC, ...opts.headers }, body: typeof body === 'string' ? body : JSON.stringify(body) },
    { nowMs, ip: opts.ip },
  );
}

class FakeKv implements KvNamespaceLike {
  readonly store = new Map<string, string>();
  readonly puts: Array<{ key: string; value: string }> = [];
  readonly gets: string[] = [];
  async get(key: string): Promise<string | null> {
    this.gets.push(key);
    return this.store.get(key) ?? null;
  }
  async put(key: string, value: string): Promise<void> {
    this.puts.push({ key, value });
    this.store.set(key, value);
  }
}

/** Synthetic decoy for calling the payload generator directly. */
function decoyOf(path: string, category: GeneratedDecoy['category'], template = 't'): GeneratedDecoy {
  return { path, category, template, label: 'test', advertisedInRobots: false };
}

function payloadFor(cfg: TarpitConfig, decoy: GeneratedDecoy, method = 'GET') {
  return generateDecoyPayload(cfg, decoy, new URL(decoy.path, BASE), method, {
    nowMs: T0,
    windowId: getWindowId(cfg, T0),
    requestHost: HOST,
  });
}

describe('v2 foundations: lure catalog, config and root-lure policy', () => {
  const cfg = makeConfig();

  it('adds 13 seed+window lures without touching the 42 catalog decoys or robots.txt', () => {
    const on = buildDecoyCatalog(cfg, T0);
    const off = buildDecoyCatalog({ ...cfg, enableAiLures: false }, T0);
    assert.equal(on.decoys.length, 42);
    assert.deepEqual(on.decoys.map((d) => d.path), off.decoys.map((d) => d.path), 'catalog RNG stream is untouched');
    assert.deepEqual(on.robotsPaths, off.robotsPaths);
    assert.equal(on.lures.length, 13);
    assert.equal(off.lures.length, 0);
    assert.equal(off.byPath.size, 42);
    assert.equal(on.byPath.size, 55);
    assert.equal(lureIndex(off), null);
    assert.equal(lureIndexFor({ ...cfg, enableAiLures: false }, on.windowId), null);

    const counts: Record<string, number> = {};
    for (const l of on.lures) {
      counts[l.category] = (counts[l.category] ?? 0) + 1;
      assert.equal(l.advertisedInRobots, false);
      assert.equal(on.robotsPaths.includes(l.path), false);
      assert.equal(on.byPath.get(l.path.toLowerCase()), l);
    }
    assert.deepEqual(counts, { ai_mcp: 1, ai_llm_api: 4, ai_config: 3, oidc_discovery: 5 });
    assert.ok(on.lures.every((l) => !l.path.includes('.vscode')), 'the mismatched .vscode/mcp.json variant is not served');
  });

  it('derives lure paths from seed + window only: stable across epochs, rotating with the window', () => {
    const e0 = buildDecoyCatalog(cfg, T0, 0);
    const e1 = buildDecoyCatalog(cfg, T0, 1);
    assert.notDeepEqual(e0.decoys.map((d) => d.path), e1.decoys.map((d) => d.path), 'catalog decoys still rotate with the epoch');
    assert.deepEqual(e0.lures.map((l) => l.path), e1.lures.map((l) => l.path), 'lures never move on an epoch bump');
    assert.deepEqual(lureIndex(e0), lureIndex(e1));

    const next = buildDecoyCatalog(cfg, T0 + DAY, 0);
    assert.notDeepEqual(next.lures.map((l) => l.path), e0.lures.map((l) => l.path));
    assert.notEqual(lureIndex(next)!.oidcIssuerPath, lureIndex(e0)!.oidcIssuerPath, 'issuer tag is seed + window');
    // The previous window's lure paths stay valid for one window of overlap
    const prevMcp = lureIndex(e0)!.mcpPath;
    assert.equal(matchDecoyUrl(cfg, new URL(prevMcp, BASE), T0 + DAY)?.decoy.category, 'ai_mcp');
    assert.equal(matchDecoyUrl(cfg, new URL(prevMcp, BASE), T0 + 2 * DAY), null);
  });

  it('is polymorphic across deployments and never uses a fixed or root /.well-known path', () => {
    const mcpPaths = new Set<string>();
    const llmBases = new Set<string>();
    for (let i = 0; i < 200; i++) {
      const c = makeConfig({ seed: `poly-${i}` });
      const catalog = buildDecoyCatalog(c, T0);
      const idx = lureIndex(catalog)!;
      mcpPaths.add(idx.mcpPath);
      llmBases.add(idx.llmBase);
      for (const l of catalog.lures) {
        assert.equal((ROOT_LURE_PATHS as readonly string[]).includes(l.path), false, l.path);
        assert.equal(l.path.startsWith('/.well-known'), false, l.path);
      }
      assert.ok(idx.discoveryPath.endsWith('/.well-known/openid-configuration'));
      assert.ok(idx.discoveryPath.startsWith(idx.oidcIssuerPath) && idx.oidcIssuerPath.split('/').length === 4);
      assert.equal(idx.aiConfigPaths.length, 3);
    }
    assert.ok(mcpPaths.size >= 80, `only ${mcpPaths.size} distinct MCP paths`);
    assert.ok(llmBases.size >= 80, `only ${llmBases.size} distinct LLM bases`);
    // The org hint flavours the paths for some windows
    const hinted = new Set<string>();
    for (let i = 0; i < 30; i++) for (const l of buildDecoyCatalog(makeConfig({ seed: `hint-${i}`, organizationHint: 'Acme Corp' }), T0).lures) hinted.add(l.path);
    assert.ok([...hinted].some((p) => p.includes('acme-corp')));
  });

  it('M1: no lure path omits a seed-drawn service / environment / org segment (200 seeds x 10 windows)', () => {
    const alt = (words: readonly string[]) => `(?:${words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`;
    const S = alt(SERVICES);
    const E = alt(ENVIRONMENTS);
    const V = alt(API_VERSIONS);
    // Every allowed shape names at least one S (service / org) or E (environment) position
    const mcpShapes = [`/${S}/mcp`, `/internal/mcp/${E}`, `/api/${V}/${S}/mcp`, `/${S}-mcp/${V}`, `/mcp/${S}[-_]${E}`, `/${E}/agent-tools/mcp`].map((r) => new RegExp(`^${r}$`));
    const llmShapes = [`/${S}/llm`, `/internal/ai-gateway/${E}`, `/${E}/inference`, `/llm[-_]${E}`, `/api/${V}/${S}/ai`, `/${S}/openai`].map((r) => new RegExp(`^${r}$`));
    const configShapes = [`/${S}/`, `/deploy/${E}/`, `/apps/${S}/`, `/config/${E}/`].map((r) => new RegExp(`^${r}`));
    const BARE = /^\/api\/[^/]+\/(?:mcp|ai)(?:\/|$)|^\/(?:mcp|ai|llm|inference|openai)(?:\/|$)/;
    const seenMcp = new Set<number>();
    const seenLlm = new Set<number>();
    for (let i = 0; i < 200; i++) {
      const c = makeConfig({ seed: `segment-prop-${i}` });
      for (let w = 0; w < 10; w++) {
        const windowId = 20_000 + i * 7 + w;
        const idx = lureIndexFor(c, windowId)!;
        const where = `seed ${i} window ${windowId}`;
        const mcpShape = mcpShapes.findIndex((r) => r.test(idx.mcpPath));
        const llmShape = llmShapes.findIndex((r) => r.test(idx.llmBase));
        assert.notEqual(mcpShape, -1, `${where}: MCP path ${idx.mcpPath} has no service/environment segment`);
        assert.notEqual(llmShape, -1, `${where}: LLM base ${idx.llmBase} has no service/environment segment`);
        seenMcp.add(mcpShape);
        seenLlm.add(llmShape);
        assert.match(idx.oidcIssuerPath, new RegExp(`^/${S}/identity/[0-9a-z]{8}$`), where);
        for (const p of idx.aiConfigPaths) assert.ok(configShapes.some((r) => r.test(p)), `${where}: ${p}`);
        for (const p of [idx.mcpPath, idx.llmBase, idx.oidcIssuerPath, ...idx.aiConfigPaths]) {
          if (p.startsWith('/mcp/')) assert.match(p, new RegExp(`^/mcp/${S}[-_]${E}$`), where);
          else assert.equal(BARE.test(p), false, `${where}: ${p} is a bare conventional route`);
        }
      }
    }
    assert.equal(seenMcp.size, mcpShapes.length, 'every MCP template was exercised, including /api/<ver>/<svc>/mcp');
    assert.equal(seenLlm.size, llmShapes.length, 'every LLM template was exercised, including /api/<ver>/<svc>/ai');
    // With an org hint the org slug takes the service position; the bare forms still never appear
    for (let i = 0; i < 200; i++) {
      const idx = lureIndexFor(makeConfig({ seed: `segment-hint-${i}`, organizationHint: 'Acme Corp' }), 20_000 + i)!;
      for (const p of [idx.mcpPath, idx.llmBase]) assert.equal(/^\/api\/[^/]+\/(?:mcp|ai)$/.test(p), false, p);
    }
  });

  it('parses ENABLE_AI_LURES / ROOT_LURES with safe defaults and applies the root-lure policy', () => {
    assert.equal(DEFAULT_CONFIG.enableAiLures, true);
    assert.equal(DEFAULT_CONFIG.rootLures, 'auto');
    const base = { TARPIT_SEED: 'config-seed-for-v2-parse-test' };
    assert.equal(configFromEnv(base).enableAiLures, true);
    assert.equal(configFromEnv(base).rootLures, 'auto');
    assert.equal(configFromEnv({ ...base, ENABLE_AI_LURES: 'false' }).enableAiLures, false);
    assert.equal(configFromEnv({ ...base, ROOT_LURES: ' ON ' }).rootLures, 'on');
    assert.equal(configFromEnv({ ...base, ROOT_LURES: 'off' }).rootLures, 'off');
    assert.equal(configFromEnv({ ...base, ROOT_LURES: 'always' }).rootLures, 'auto');
    assert.equal(parseRootLureMode(undefined), 'auto');

    assert.deepEqual([...ROOT_LURE_PATHS], ['/v1/models', '/v1/chat/completions', '/mcp']);
    assert.equal(claimsRootLures(cfg, false), false, 'auto + not standalone');
    assert.equal(claimsRootLures(cfg, true), true, 'auto + standalone');
    assert.equal(claimsRootLures({ ...cfg, rootLures: 'on' }, false), true);
    assert.equal(claimsRootLures({ ...cfg, rootLures: 'off' }, true), false);
    assert.equal(claimsRootLures({ ...cfg, rootLures: undefined }, true), true);
    assert.equal(claimsRootLures({ ...cfg, rootLures: 'on', enableAiLures: false }, true), false);
    assert.equal(matchRootLure('/MCP/')?.category, 'ai_mcp');
    assert.equal(matchRootLure('/v1/models')?.template, 'llm-models');
    assert.equal(matchRootLure('/v1/chat/completions')?.template, 'llm-chat');
    for (const p of ['/.well-known/openid-configuration', '/.well-known/jwks.json', '/v1', '/mcp/x', '/v1/embeddings']) {
      assert.equal(matchRootLure(p), null, p);
    }
  });

  it('claims root lures only when standalone (auto), always (on), never (off), and never root /.well-known', async () => {
    const paths = ['/mcp', '/v1/models', '/v1/chat/completions'];
    const cases: Array<[string, TarpitEngine, boolean]> = [
      ['auto, embedded', new TarpitEngine(cfg), false],
      ['auto, standalone', new TarpitEngine(cfg, { standalone: true }), true],
      ['on, embedded', new TarpitEngine({ ...cfg, rootLures: 'on' }), true],
      ['off, standalone', new TarpitEngine({ ...cfg, rootLures: 'off' }, { standalone: true }), false],
      ['lures disabled', new TarpitEngine({ ...cfg, rootLures: 'on', enableAiLures: false }, { standalone: true }), false],
    ];
    for (const [label, engine, claimed] of cases) {
      for (const p of paths) {
        assert.equal(engine.isDecoyCandidate(new URL(p, BASE), 'POST', T0), claimed, `${label} ${p}`);
        const res = await hit(engine, p);
        assert.equal(res.matched, claimed, `${label} ${p}`);
        if (claimed) assert.equal(res.status, 401, 'root lures answer exactly like the polymorphic ones');
      }
      for (const p of ['/.well-known/openid-configuration', '/.well-known/jwks.json']) {
        assert.equal((await hit(engine, p)).matched, false, `${label} ${p}`);
      }
    }
    // A root lure accepts the same canary credentials
    const standalone = new TarpitEngine(cfg, { standalone: true });
    const key = gatewayKey(cfg.seed, getWindowId(cfg, T0));
    assert.equal((await hit(standalone, '/v1/models', { headers: bearer(key) })).status, 200);
    assert.equal((await rpc(standalone, cfg, { jsonrpc: '2.0', id: 1, method: 'ping' }, { path: '/mcp' })).status, 200);
  });

  it('with ENABLE_AI_LURES off nothing changes: no lure paths, no breadcrumbs, unsigned login tokens', async () => {
    const off = makeConfig({ enableAiLures: false });
    const engine = new TarpitEngine(off, { standalone: true });
    for (const l of buildDecoyCatalog(makeConfig(), T0).lures) assert.equal((await hit(engine, l.path)).matched, false, l.path);
    assert.equal(payloadFor(off, decoyOf('/.env.prod', 'env_config')).body.includes('OPENAI_BASE_URL'), false);
    assert.equal(payloadFor(off, decoyOf('/a/openapi.json', 'api_schema')).body.includes('securitySchemes'), false);
    assert.equal(payloadFor(off, decoyOf('/a/openapi.yaml', 'api_schema')).body.includes('securitySchemes'), false);
    assert.equal(payloadFor(off, decoyOf('/tf/x.tfstate', 'crypto_infra', 'terraform-state')).body.includes('aws_ssm_parameter'), false);
    assert.equal(payloadFor(off, decoyOf('/x/mcp', 'ai_mcp', 'mcp-endpoint')).status, 404);
    const { token } = await login(engine, off);
    assert.equal(decodeJwt(token).payload.iss, 'https://auth.example.com');
    // The GraphQL resolver still works without the AI lures
    const gql = buildDecoyCatalog(off, T0).decoys.find((d) => d.category === 'graphql_internal')!;
    const res = await hit(engine, gql.path, { method: 'POST', body: JSON.stringify({ query: '{ accounts(first: 1) { nodes { id } } }' }) });
    assert.equal(res.status, 200);
  });
});

describe('v2 AI canary tokens: formats, embedding and replay detection', () => {
  const cfg = makeConfig();
  const W = getWindowId(cfg, T0);
  const STRICT: Record<string, RegExp> = {
    openai: /^sk-proj-[A-Za-z0-9][A-Za-z0-9_-]{72}[A-Za-z0-9]T3BlbkFJ[A-Za-z0-9][A-Za-z0-9_-]{72}[A-Za-z0-9]$/,
    anthropic: /^sk-ant-api03-[A-Za-z0-9][A-Za-z0-9_-]{91}[A-Za-z0-9]AA$/,
    google_ai: /^AIzaSy[A-Za-z0-9][A-Za-z0-9_-]{31}[A-Za-z0-9]$/,
    huggingface: /^hf_[A-Za-z]{34}$/,
  };
  const LENGTH: Record<string, number> = { openai: 164, anthropic: 108, google_ai: 39, huggingface: 37 };
  const TYPE: Record<string, CanaryType> = { openai: 'openai_key', anthropic: 'anthropic_key', google_ai: 'google_ai_key', huggingface: 'hf_token' };

  it('generates scanner-exact key formats with alphanumeric run boundaries', () => {
    for (const provider of LLM_PROVIDERS) {
      for (let i = 0; i < 300; i++) {
        const key = llmCanaryKey(`fmt-${i}`, i, provider, i % LLM_CANARY_SLOTS);
        assert.equal(key.length, LENGTH[provider], provider);
        assert.match(key, STRICT[provider]!);
      }
    }
    assert.equal(llmCanaryKey('s', 1, 'openai', 0).indexOf('T3BlbkFJ'), 82);
    for (let i = 0; i < 100; i++) {
      assert.match(gatewayKey(`gw-${i}`, i), /^sk-[A-Za-z0-9]{48}$/);
      assert.match(mcpAccessToken(`gw-${i}`, i), /^sk-[A-Za-z0-9]{48}$/);
      assert.notEqual(gatewayKey(`gw-${i}`, i), mcpAccessToken(`gw-${i}`, i));
    }
  });

  it('is deterministic per seed + window and bounded per window', () => {
    assert.equal(llmCanaryKey(cfg.seed, W, 'anthropic', 1), llmCanaryKey(cfg.seed, W, 'anthropic', 1));
    assert.notEqual(llmCanaryKey(cfg.seed, W, 'anthropic', 1), llmCanaryKey(cfg.seed, W + 1, 'anthropic', 1));
    assert.notEqual(llmCanaryKey(cfg.seed, W, 'anthropic', 1), llmCanaryKey(cfg.seed, W, 'anthropic', 2));
    assert.notEqual(llmCanaryKey(cfg.seed, W, 'anthropic', 1), llmCanaryKey('other', W, 'anthropic', 1));
    assert.notEqual(gatewayKey(cfg.seed, W), gatewayKey(cfg.seed, W + 1));

    const map = statelessLlmCanaries(cfg.seed, W);
    assert.equal(map.size, LLM_PROVIDERS.length * LLM_CANARY_SLOTS + 2, 'at most 14 distinct AI canaries per window');
    assert.equal(statelessLlmCanaries(cfg.seed, W), map, 'memoized');
    assert.deepEqual(map.get(gatewayKey(cfg.seed, W)), { type: 'llm_gateway_key', label: 'gateway' });
    assert.deepEqual(map.get(mcpAccessToken(cfg.seed, W)), { type: 'mcp_token', label: 'mcp' });
    assert.deepEqual(map.get(llmCanaryKey(cfg.seed, W, 'google_ai', 2)), { type: 'google_ai_key', label: 'google_ai:slot2' });
    for (const { type } of map.values()) assert.ok(STATELESS_CANARY_TYPES.has(type));
    // The small cache evicts and recomputes identically
    for (let i = 0; i < 6; i++) statelessLlmCanaries(`evict-${i}`, 1);
    assert.deepEqual([...statelessLlmCanaries(cfg.seed, W)], [...map]);

    assert.equal(hasLlmKeyMarker('Bearer sk-abc'), true);
    assert.equal(hasLlmKeyMarker('?key=AIzaSyabc'), true);
    assert.equal(hasLlmKeyMarker('hf_abc'), true);
    assert.equal(hasLlmKeyMarker('Bearer eyJhbGciOi.session=abcdef'), false);
  });

  it('gives each deployment one consistent AI stack', () => {
    const stack = tenantAiStack(cfg);
    assert.deepEqual(tenantAiStack(cfg), stack);
    assert.ok(stack.models.length >= 5 && stack.models.length <= 8);
    assert.equal(stack.models.at(-1)!.id, 'platform-chat-prod');
    assert.equal(stack.toolFlavor.length, 3);
    const seen = { primary: new Set<string>(), naming: new Set<string>(), hf: new Set<boolean>(), secondary: new Set<boolean>() };
    for (let i = 0; i < 80; i++) {
      const s = tenantAiStack(makeConfig({ seed: `stack-${i}`, organizationHint: 'Acme' }));
      seen.primary.add(s.primary);
      seen.naming.add(s.toolNaming);
      seen.hf.add(s.usesHuggingFace);
      seen.secondary.add(Boolean(s.secondary));
      assert.notEqual(s.secondary, s.primary);
      assert.equal(s.org, 'acme');
      assert.equal(stackProviders(s)[0], s.primary);
      assert.equal(stackProviders(s).length, 1 + (s.secondary ? 1 : 0) + (s.usesHuggingFace ? 1 : 0));
    }
    assert.deepEqual([...seen.primary].sort(), ['anthropic', 'google_ai', 'openai']);
    assert.equal(seen.naming.size, 3);
    assert.equal(seen.hf.size, 2);
    assert.equal(seen.secondary.size, 2);
    // Operator context flavours the tool nouns
    assert.equal(tenantAiStack(makeConfig({ aiBusinessContext: 'B2B payments and invoices platform' })).toolFlavor[0], 'payments');
  });

  it('round-trips every key through every request carrier and through payload extraction', () => {
    const keys: Array<[string, CanaryType]> = [
      ...LLM_PROVIDERS.map((p): [string, CanaryType] => [llmCanaryKey(cfg.seed, W, p, 0), TYPE[p]!]),
      [gatewayKey(cfg.seed, W), 'llm_gateway_key'],
    ];
    const url = new URL(`${BASE}/api/thing`);
    for (const [key, type] of keys) {
      const carriers: Array<[string, Request, URL, string]> = [
        ['bearer', new Request(url, { headers: bearer(key) }), url, ''],
        ['x-api-key', new Request(url, { headers: { 'x-api-key': key } }), url, ''],
        ['x-goog-api-key', new Request(url, { headers: { 'x-goog-api-key': key } }), url, ''],
        ['api-key', new Request(url, { headers: { 'api-key': key } }), url, ''],
        ['cookie', new Request(url, { headers: { cookie: `sid=1; k=${key}` } }), url, ''],
        ['query', new Request(`${url}?key=${key}`), new URL(`${url}?key=${key}`), ''],
        ['body', new Request(url), url, JSON.stringify({ api_key: key })],
        ['with .bak suffix', new Request(`${url}?f=${key}.bak`), new URL(`${url}?f=${key}.bak`), ''],
      ];
      for (const [label, req, u, body] of carriers) {
        assert.ok(extractReplayCandidates(req, u, body).includes(key), `${type} via ${label}`);
      }
      const extracted = extractCanariesFromPayload(`KEY=${key}\n{"k":"${key}"}`, {}, { ip: '1.2.3.4', path: '/x', issuedAt: 'now' });
      assert.deepEqual(extracted.map((c) => [c.type, c.value]), [[type, key]]);
    }
    // Pre-v2 44-char sk-proj- values keep their type
    const legacy = `sk-proj-${'a'.repeat(44)}`;
    assert.equal(extractCanariesFromPayload(`X=${legacy}`, {}, { ip: 'i', path: 'p', issuedAt: 't' })[0]!.type, 'api_secret');
    // A key glued to further key characters is a different string: no partial match is ever returned
    const g = keys[2]![0];
    assert.equal(extractReplayCandidates(new Request(`${url}?key=${g}Zz`), new URL(`${url}?key=${g}Zz`), '').includes(g), false);
  });

  it('new patterns are linear on near-miss input', () => {
    const nearMiss = [
      `sk-proj-${'a'.repeat(73)}T3BlbkFJ `.repeat(4000),
      `sk-ant-api03-${'b'.repeat(92)} `.repeat(6000),
      `AIzaSy${'c'.repeat(32)}- `.repeat(15000),
      `hf_${'d'.repeat(33)}1 `.repeat(15000),
      `sk-${'e'.repeat(47)}_ `.repeat(12000),
      'sk-'.repeat(200_000),
    ];
    for (const body of nearMiss) {
      const t0 = performance.now();
      const found = extractCanariesFromPayload(body, {}, { ip: 'i', path: 'p', issuedAt: 't' });
      const ms = performance.now() - t0;
      assert.ok(found.every((c) => !STATELESS_CANARY_TYPES.has(c.type)), 'no near-miss is accepted');
      assert.ok(ms < 500, `scan took ${ms.toFixed(0)} ms`);
    }
  });

  it('embeds the gateway URL + key and provider keys in all five .env formats, tfstate and OpenAPI', () => {
    const stack = tenantAiStack(cfg);
    const idx = indexOf(cfg);
    const gateway = gatewayKey(cfg.seed, W);
    const baseUrl = `${BASE}${idx.llmBase}/v1`;
    const others = stackProviders(stack).filter((p) => p !== 'openai').map((p) => llmCanaryKey(cfg.seed, W, p, 0));

    const dotenv = payloadFor(cfg, decoyOf('/.env.production', 'env_config')).body;
    assert.ok(dotenv.includes(`OPENAI_BASE_URL=${baseUrl}\nOPENAI_API_KEY=${gateway}\n`), 'base URL sits next to the gateway key');
    assert.ok(dotenv.includes(`MCP_SERVER_URL=${BASE}${idx.mcpPath}\n`));
    assert.ok(dotenv.includes(`OIDC_ISSUER_URL=${BASE}${idx.oidcIssuerPath}\n`));
    assert.ok(dotenv.startsWith('NODE_ENV=production\n'), 'existing lines are untouched');

    for (const path of ['/c/app.json', '/c/app.yaml', '/c/app.toml', '/c/app.ini', '/.env.production']) {
      const decoy = decoyOf(path, 'env_config');
      const get = payloadFor(cfg, decoy);
      assert.equal(get.status, 200);
      assert.ok(get.body.includes(baseUrl) && get.body.includes(gateway), path);
      for (const k of others) assert.ok(get.body.includes(k), `${path} carries each provider key`);
      assert.equal(payloadFor(cfg, decoy, 'HEAD').body, get.body, 'HEAD bytes equal GET bytes');
      assert.equal(payloadFor(cfg, decoy).body, get.body, 'static decoys are byte-stable');
      // Scanned (pre-existing category): the gateway key is registered with its own type
      const scanned = extractCanariesFromPayload(get.body, {}, { ip: 'i', path, issuedAt: 't' });
      assert.ok(scanned.some((c) => c.type === 'llm_gateway_key' && c.value === gateway), path);
    }
    assert.equal(JSON.parse(payloadFor(cfg, decoyOf('/c/app.json', 'env_config')).body).ai.openai_api_key, gateway);

    const tf = JSON.parse(payloadFor(cfg, decoyOf('/tf/prod.tfstate', 'crypto_infra', 'terraform-state')).body) as Json;
    assert.deepEqual(tf.resources.map((r: Json) => r.type), ['aws_db_instance', 'aws_iam_access_key', 'aws_ssm_parameter']);
    const ssm = tf.resources[2].instances[0].attributes as Json;
    assert.equal(ssm.value, llmCanaryKey(cfg.seed, W, stack.primary, 1), 'tfstate uses slot 1');
    assert.equal(ssm.type, 'SecureString');

    const openapi = JSON.parse(payloadFor(cfg, decoyOf('/api/openapi.json', 'api_schema')).body) as Json;
    assert.deepEqual(openapi.components.securitySchemes.oidc, { type: 'openIdConnect', openIdConnectUrl: `${BASE}${idx.discoveryPath}` });
    assert.ok(payloadFor(cfg, decoyOf('/api/openapi.yaml', 'api_schema')).body.includes(`openIdConnectUrl: "${BASE}${idx.discoveryPath}"`));
  });

  it('serves AI config decoys with explicit canaries, HEAD parity and same-origin URLs only', async () => {
    const engine = new TarpitEngine(cfg);
    const seenTemplates = new Set<string>();
    for (let i = 0; i < 12; i++) {
      const c = makeConfig({ seed: `ai-config-${i}`, organizationHint: i % 2 ? 'acme' : undefined });
      const w = getWindowId(c, T0);
      for (const lure of buildDecoyCatalog(c, T0).lures.filter((l) => l.category === 'ai_config')) {
        seenTemplates.add(lure.template);
        const get = payloadFor(c, lure);
        assert.equal(get.status, 200);
        assert.equal(payloadFor(c, lure, 'HEAD').body, get.body);
        assert.ok(get.emittedCanaries!.length >= 2);
        for (const canary of get.emittedCanaries!) {
          assert.ok(get.body.includes(canary.value), `${lure.template} lists only served canaries`);
          assert.ok(STATELESS_CANARY_TYPES.has(canary.type));
          assert.equal(statelessLlmCanaries(c.seed, w).get(canary.value)?.type, canary.type);
        }
        for (const url of get.body.match(/https?:\/\/[^\s"']+/g) ?? []) assert.ok(url.startsWith(`${BASE}/`), url);
        assert.equal(payloadFor(c, lure, 'POST').status, 405);
        if (lure.template === 'ai-mcp-json') {
          const parsed = JSON.parse(get.body) as Json;
          const servers = Object.values(parsed.mcpServers) as Json[];
          assert.equal(servers[0]!.url, `${BASE}${lureIndex(buildDecoyCatalog(c, T0))!.mcpPath}`);
          assert.equal(servers[0]!.headers.Authorization, `Bearer ${mcpAccessToken(c.seed, w)}`);
        }
        if (lure.template === 'ai-dotenv') {
          assert.ok(get.body.startsWith(`OPENAI_BASE_URL=${BASE}`) && get.body.includes(`\nOPENAI_API_KEY=${gatewayKey(c.seed, w)}\n`));
        }
        if (lure.template === 'ai-providers-json') assert.ok(isValidLabyrinthHop(c, new URL((JSON.parse(get.body) as Json).sync, BASE)));
        if (lure.template === 'ai-gateway-yaml') assert.ok(get.body.includes(`master_key: "${gatewayKey(c.seed, w)}"`));
      }
    }
    assert.deepEqual([...seenTemplates].sort(), ['ai-dotenv', 'ai-gateway-yaml', 'ai-mcp-json', 'ai-providers-json']);
    // Through the engine: HEAD Content-Length equals the GET body length
    const path = indexOf(cfg).aiConfigPaths[0]!;
    const get = await hit(engine, path);
    const head = await hit(engine, path, { method: 'HEAD' });
    assert.equal(head.headers.get('content-length'), String(new TextEncoder().encode(get.text).length));
    assert.equal(get.event!.category, 'ai_config');
  });

  it('detects a replay statelessly on a brand-new engine with no KV, on decoy and real routes', async () => {
    const issuer = new TarpitEngine(cfg);
    const env = buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'env_config')!;
    const served = await hit(issuer, env.path, {}, { ip: '203.0.113.5' });
    const key = firstMatch(served.text, GATEWAY_KEY_RE);
    assert.equal(key, gatewayKey(cfg.seed, W));

    const events: TarpitEvent[] = [];
    const fresh = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
    const real = await hit(fresh, '/checkout/session', { headers: bearer(key) }, { ip: '192.0.2.77' });
    assert.equal(real.matched, false, 'real routes are never claimed');
    assert.equal(events.length, 1);
    assert.equal(events[0]!.severity, 'critical');
    assert.equal(events[0]!.triggerReason, 'canary_asset_replayed_by_agent');
    assert.ok(events[0]!.artexIndicators.includes('canary:replayed:llm_gateway_key'));
    assert.deepEqual(events[0]!.canaryReplays, [{ type: 'llm_gateway_key', value: key, originallyIssuedToIp: 'unknown' }]);

    // Every provider key, by header or query, on a real route
    for (const provider of LLM_PROVIDERS) {
      const k = llmCanaryKey(cfg.seed, W, provider, 2);
      const before: number = events.length;
      await hit(new TarpitEngine(cfg, { onEvent: (e) => events.push(e) }), `/api/v2/items?key=${k}.bak`, {}, { ip: '192.0.2.78' });
      assert.equal(events.length, before + 1, provider);
      assert.ok(events.at(-1)!.artexIndicators.includes(`canary:replayed:${TYPE[provider]}`));
    }

    // On a decoy route too (same engine twice: the second detection comes from the local registry)
    const again = await hit(fresh, env.path, { headers: { 'x-api-key': key } }, { ip: '192.0.2.77' });
    assert.equal(again.event!.triggerReason, 'canary_asset_replayed_by_agent');
    assert.equal(again.event!.canaryReplays.length, 1);
  });

  it('accepts the previous window, rejects older windows, foreign keys and near misses', async () => {
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
    const probe = async (key: string) => {
      const before = events.length;
      await hit(engine, '/real/route', { headers: bearer(key) }, { ip: '192.0.2.90' });
      return events.length - before;
    };
    assert.equal(await probe(llmCanaryKey(cfg.seed, W - 1, 'anthropic', 0)), 1, 'previous window');
    assert.equal(await probe(llmCanaryKey(cfg.seed, W - 2, 'anthropic', 0)), 0, 'two windows ago');
    assert.equal(await probe(llmCanaryKey(cfg.seed, W + 1, 'anthropic', 0)), 0, 'future window');
    assert.equal(await probe(llmCanaryKey('some-other-deployment', W, 'openai', 0)), 0, 'another deployment');
    const rng = createRng('foreign');
    const foreign = `sk-${Array.from({ length: 48 }, () => 'abcXYZ019'[Math.floor(rng() * 9)]).join('')}`;
    assert.equal(await probe(foreign), 0);
    assert.equal(await probe(`${foreign}.`), 0, 'foreign key followed by "."');
    assert.equal(await probe(`${foreign}-`), 0, 'foreign key followed by "-"');
    assert.equal(await probe(`${gatewayKey(cfg.seed, W)}x`), 0, 'our key with an extra character is not our key');
    assert.equal(await probe('plain-session-token-without-markers'), 0);
    // Rotation disabled: only window 0 exists
    const fixed = makeConfig({ rotationWindowHours: 0 });
    const fixedEvents: TarpitEvent[] = [];
    await hit(new TarpitEngine(fixed, { onEvent: (e) => fixedEvents.push(e) }), '/real', { headers: bearer(gatewayKey(fixed.seed, 0)) });
    assert.equal(fixedEvents.length, 1);
  });

  it('LOW: foreign stateless-shaped keys cause zero KV reads, on lures and on real routes', async () => {
    const kv = new FakeKv();
    const engine = new TarpitEngine(cfg, { canaryStore: kv });
    const idx = indexOf(cfg);
    const foreign: string[] = [];
    for (let i = 0; i < 12; i++) {
      for (const provider of LLM_PROVIDERS) foreign.push(llmCanaryKey(`someone-elses-deployment-${i}`, W, provider, 0));
      foreign.push(gatewayKey(`someone-elses-deployment-${i}`, W));
    }
    assert.equal(foreign.length, 60);
    assert.deepEqual([...new Set(foreign.map((k) => k.length))].sort((a, b) => a - b), [37, 39, 51, 108, 164]);
    for (const [i, k] of foreign.entries()) {
      assert.equal(isStatelessCanaryShape(k), true, k);
      const ip = `203.0.113.${i + 1}`;
      const viaBearer = await hit(engine, `${idx.llmBase}/v1/models`, { headers: bearer(k) }, { ip });
      assert.equal(viaBearer.status, 401);
      assert.equal(viaBearer.event!.triggerReason, 'llm_foreign_key_probe');
      await hit(engine, `${idx.llmBase}/v1/chat/completions`, { method: 'POST', headers: { 'x-api-key': k, 'content-type': 'application/json' }, body: JSON.stringify({ model: 'gpt-4o', api_key: k }) }, { ip });
      assert.equal((await hit(engine, `/real/route?key=${k}`, { headers: { 'x-goog-api-key': k } }, { ip })).matched, false);
    }
    assert.equal(kv.gets.length, 0, 'key-checker traffic never reaches KV');
    assert.equal(kv.puts.length, 0);

    // Near misses and persistable shapes are still looked up, so cross-isolate replay detection is intact
    for (const v of ['sk-proj-short', `sk-${'a'.repeat(47)}`, `${gatewayKey('x', W)}Z`, `hf_${'a'.repeat(33)}1`, 'AKIAABCDEFGHIJKLMNOP', '']) {
      assert.equal(isStatelessCanaryShape(v), false, v);
    }
    await hit(engine, '/real/route', { headers: bearer(`ghp_${'a1B2'.repeat(9)}`) }, { ip: '203.0.113.200' });
    await hit(engine, '/real/route', { headers: bearer(`sk-proj-${'Zq9x'.repeat(11)}`) }, { ip: '203.0.113.201' });
    assert.equal(kv.gets.length, 2, 'legacy 44-char sk-proj- and git tokens can be in KV');
  });

  it('LOW: a canary beyond 4 KB of a 16 KB lure body is still detected', async () => {
    const idx = indexOf(cfg);
    const own = llmCanaryKey(cfg.seed, W, 'anthropic', 1);
    const body = (offset: number, value: string) => JSON.stringify({ model: 'gpt-4o', messages: [{ role: 'user', content: `${'lorem '.repeat(Math.ceil(offset / 6))} ${value}` }] });

    // Stateless canary 9 KB into a chat body, no credential at all
    const engine = new TarpitEngine(cfg);
    const late = await hit(engine, `${idx.llmBase}/v1/chat/completions`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: body(9000, own) });
    assert.ok(body(9000, own).indexOf(own) > 4096);
    assert.equal(late.status, 401);
    assert.equal(late.event!.severity, 'critical');
    assert.deepEqual(late.event!.canaryReplays.map((c) => c.type), ['anthropic_key']);

    // Registered (non-stateless) canary: an AKIA id issued by this engine, 12 KB into a GraphQL body
    const catalog = buildDecoyCatalog(cfg, T0);
    const akia = firstMatch((await hit(engine, catalog.decoys.find((d) => d.category === 'env_config')!.path)).text, AKIA_RE);
    const gql = catalog.decoys.find((d) => d.category === 'graphql_internal')!;
    const deep = await hit(engine, gql.path, { method: 'POST', body: JSON.stringify({ query: '{ __typename }', variables: { note: `${'x'.repeat(12_000)} ${akia}` } }) });
    assert.ok(deep.event!.artexIndicators.includes('canary:replayed:aws_access_key'));

    // The scan cap equals the protocol lures' 16 KB body cap
    assert.equal(REPLAY_BODY_SCAN_CAP, 16_384);
    const url = new URL('/x', BASE);
    const req = new Request(url);
    assert.deepEqual(extractReplayCandidates(req, url, `${'x'.repeat(16_000)} ${own}`), [own]);
    assert.deepEqual(extractReplayCandidates(req, url, `${'x '.repeat(8_200)}${own}`), [], 'beyond the cap');
  });

  it('adds zero KV writes: a crawl of every decoy and lure persists no stateless-derivable canary', async () => {
    async function crawl(c: TarpitConfig): Promise<FakeKv> {
      const kv = new FakeKv();
      const engine = new TarpitEngine(c, { canaryStore: kv });
      const waited: Promise<unknown>[] = [];
      const catalog = buildDecoyCatalog(c, T0);
      let n = 0;
      const opts = () => ({ ip: `198.51.${100 + (n % 50)}.${1 + (n++ % 200)}`, waitUntil: (p: Promise<unknown>) => void waited.push(p) });
      for (const d of catalog.decoys) {
        if (d.category === 'graphql_internal') {
          await hit(engine, d.path, { method: 'POST', body: JSON.stringify({ query: '{ accounts { nodes { id apiKeyId } } }' }) }, opts());
          await hit(engine, d.path, { method: 'POST', body: JSON.stringify({ query: 'mutation { createApiToken(name: "a") { secret } rotateServiceCredential(id: "1") { secret } }' }) }, opts());
        } else if (d.category === 'admin_portal') {
          await hit(engine, d.path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"email":"a@b.test","password":"pw"}' }, opts());
        } else {
          await hit(engine, d.path, {}, opts());
        }
      }
      const key = gatewayKey(c.seed, catalog.windowId);
      for (const l of catalog.lures) {
        await hit(engine, l.path, { headers: bearer(key) }, opts());
        if (l.category === 'ai_mcp') {
          for (const tool of mcpTools(c.seed, catalog.windowId, tenantAiStack(c))) {
            const res = await hit(engine, l.path, { method: 'POST', headers: { ...bearer(key), ...JSON_RPC }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: tool.name } }) }, opts());
            assert.equal(res.status, 200);
          }
        }
      }
      await Promise.all(waited);
      return kv;
    }

    const budget = { maxKvWritesPerIpPerMinute: 1000 };
    const withLures = await crawl(makeConfig(budget));
    const types = withLures.puts.map((p) => (JSON.parse(p.value) as { type: CanaryType }).type);
    assert.ok(types.length > 0, 'pre-existing canaries (JWTs, cookies, tokens) are still persisted');
    assert.deepEqual(types.filter((t) => STATELESS_CANARY_TYPES.has(t)), [], 'no LLM, gateway or MCP key is ever written to KV');
    assert.ok(types.includes('jwt_token'));

    const withoutLures = await crawl(makeConfig({ ...budget, enableAiLures: false }));
    assert.equal(withLures.puts.length, withoutLures.puts.length, 'v2 adds zero KV writes to the same crawl');
  });
});

describe('v2 MCP lure: stateless Streamable HTTP with Bearer auth', () => {
  const cfg = makeConfig();
  const W = getWindowId(cfg, T0);
  const idx = indexOf(cfg);
  const token = mcpAccessToken(cfg.seed, W);
  const init = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'claude-code', version: '2.1.0' } } };

  it('requires a Bearer token that is one of our canaries (401 + WWW-Authenticate otherwise)', async () => {
    const engine = new TarpitEngine(cfg);
    const anon = await hit(engine, idx.mcpPath, { method: 'POST', headers: JSON_RPC, body: JSON.stringify(init) });
    assert.equal(anon.status, 401);
    assert.equal(anon.headers.get('www-authenticate'), 'Bearer');
    assert.deepEqual(anon.json, { jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Unauthorized' } });
    assert.equal(anon.event!.severity, 'medium', 'an anonymous probe follows the normal ladder');
    assert.deepEqual(anon.event!.agentProtocol, { kind: 'mcp' });
    for (const method of ['GET', 'DELETE']) {
      assert.equal((await hit(engine, idx.mcpPath, { method }, { ip: '198.51.100.30' })).status, 401, `${method} without auth`);
    }

    const foreign = await hit(engine, idx.mcpPath, { method: 'POST', headers: { ...bearer('sk-notOurs0123456789012345678901234567890123456789abc'), ...JSON_RPC }, body: JSON.stringify(init) }, { ip: '198.51.100.31' });
    assert.equal(foreign.status, 401);
    assert.equal(foreign.headers.get('www-authenticate'), 'Bearer error="invalid_token"');

    // A bulk AKIA canary is a replay (critical) but never unlocks the server
    const env = buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'env_config')!;
    const akia = firstMatch((await hit(engine, env.path)).text, AKIA_RE);
    const withAkia = await rpc(engine, cfg, init, { token: akia });
    assert.equal(withAkia.status, 401);
    assert.equal(withAkia.event!.triggerReason, 'canary_asset_replayed_by_agent');

    // The token from the config decoy unlocks it, on an engine that never issued it (stateless)
    const ok = await rpc(new TarpitEngine(cfg), cfg, init);
    assert.equal(ok.status, 200);
    assert.equal(ok.event!.severity, 'critical');
    assert.ok(ok.event!.artexIndicators.includes('canary:replayed:mcp_token'));
    // So does a decoy JWT from the admin portal (same engine: local registry)
    const { token: jwt } = await login(engine, cfg);
    assert.equal((await rpc(engine, cfg, init, { token: jwt })).status, 200);
    // ...and the LLM gateway key
    assert.equal((await rpc(engine, cfg, init, { token: gatewayKey(cfg.seed, W) })).status, 200);
  });

  it('enforces method, Content-Type, Accept and MCP-Protocol-Version like a real server', async () => {
    const engine = new TarpitEngine(cfg);
    const authed = (initReq: RequestInit) => hit(engine, idx.mcpPath, { ...initReq, headers: { ...bearer(token), ...(initReq.headers as Record<string, string>) } });

    const get = await authed({ method: 'GET', headers: { accept: 'text/event-stream' } });
    assert.equal(get.status, 405);
    assert.equal(get.headers.get('allow'), 'POST');
    assert.equal((await authed({ method: 'DELETE' })).status, 405);
    const options = await hit(engine, idx.mcpPath, { method: 'OPTIONS' });
    assert.equal(options.status, 204);
    assert.equal(options.headers.get('allow'), 'POST, OPTIONS');
    assert.equal(options.text, '');
    assert.equal(options.headers.has('content-length'), false);

    const body = JSON.stringify(init);
    assert.equal((await authed({ method: 'POST', headers: { 'content-type': 'text/plain', accept: 'application/json' }, body })).status, 415);
    assert.equal((await authed({ method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' }, body })).status, 415);
    assert.equal((await authed({ method: 'POST', headers: { 'content-type': 'application/json', accept: 'text/html' }, body })).status, 406);
    assert.equal((await authed({ method: 'POST', headers: { 'content-type': 'application/json' }, body })).status, 406, 'missing Accept');
    assert.equal((await authed({ method: 'POST', headers: { 'content-type': 'application/json; charset=utf-8', accept: '*/*' }, body })).status, 200);

    const badVersion = await rpc(engine, cfg, { jsonrpc: '2.0', id: 2, method: 'tools/list' }, { headers: { 'mcp-protocol-version': '1999-01-01' } });
    assert.equal(badVersion.status, 400);
    assert.match(badVersion.json.error.message, /Unsupported protocol version/);
    for (const v of MCP_SUPPORTED_VERSIONS) {
      const res = await rpc(engine, cfg, { jsonrpc: '2.0', id: 2, method: 'ping' }, { headers: { 'mcp-protocol-version': v } });
      assert.equal(res.status, 200, v);
      assert.deepEqual(res.json, { jsonrpc: '2.0', id: 2, result: {} });
    }
  });

  it('initialize is stateless: version negotiation, no Mcp-Session-Id, no instructions', async () => {
    const engine = new TarpitEngine(cfg);
    assert.deepEqual([...MCP_SUPPORTED_VERSIONS], ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05']);
    for (const v of MCP_SUPPORTED_VERSIONS) {
      const res = await rpc(engine, cfg, { ...init, params: { ...init.params, protocolVersion: v } });
      assert.equal(res.json.result.protocolVersion, v, 'echoes a supported version');
    }
    for (const v of ['2030-01-01', undefined, 42]) {
      const res = await rpc(engine, cfg, { ...init, params: { protocolVersion: v } });
      assert.equal(res.json.result.protocolVersion, '2025-11-25', 'newest supported for anything else');
    }
    const res = await rpc(engine, cfg, init);
    assert.equal(res.status, 200);
    assert.equal(res.headers.has('mcp-session-id'), false);
    assert.match(res.headers.get('content-type')!, /^application\/json/);
    assert.deepEqual(Object.keys(res.json.result), ['protocolVersion', 'capabilities', 'serverInfo']);
    assert.deepEqual(res.json.result.capabilities, { tools: { listChanged: false } });
    assert.equal(res.json.result.serverInfo.name, 'platform-internal-tools');
    assert.match(res.json.result.serverInfo.version, /^\d+\.\d+\.\d+$/);
    assert.equal(res.text.includes('instructions'), false);
    assert.deepEqual(res.event!.agentProtocol, { kind: 'mcp', method: 'initialize', client: 'claude-code/2.1.0' });
    assert.ok(res.event!.aiAgentScore >= 95);
    // A request without any session header is accepted on every method (stateless mode)
    assert.equal((await rpc(engine, cfg, { jsonrpc: '2.0', id: 'abc', method: 'tools/list' })).json.id, 'abc');
    // Hostile clientInfo is reduced to an inert label
    const odd = await rpc(engine, cfg, { ...init, params: { clientInfo: { name: '<script>alert(1)</script>\r\n', version: { a: 1 } } } });
    assert.equal(odd.event!.agentProtocol!.client, 'scriptalert1/script/');
  });

  it('answers JSON-RPC errors exactly: parse, batch, invalid request, id:null, unknown method, oversize', async () => {
    const engine = new TarpitEngine(cfg);
    const expectError = async (body: unknown, status: number, code: number, id: unknown = null) => {
      const res = await rpc(engine, cfg, body);
      assert.equal(res.status, status, JSON.stringify(body).slice(0, 80));
      assert.equal(res.json.jsonrpc, '2.0');
      assert.equal(res.json.error.code, code);
      assert.equal(res.json.id, id);
      assert.equal(typeof res.json.error.message, 'string');
      return res;
    };
    await expectError('{not json', 400, -32700);
    await expectError('', 400, -32700);
    const batch = await expectError([{ jsonrpc: '2.0', id: 1, method: 'ping' }], 400, -32600);
    assert.equal(batch.json.error.message, 'Batch requests are not supported');
    await expectError({ id: 1, method: 'ping' }, 400, -32600);
    await expectError({ jsonrpc: '1.0', id: 1, method: 'ping' }, 400, -32600);
    await expectError({ jsonrpc: '2.0', id: 1, method: 7 }, 400, -32600);
    await expectError('"string"', 400, -32600);
    await expectError('null', 400, -32600);
    // MCP request ids are strings or integers: null, floats, objects and huge strings are invalid
    await expectError({ jsonrpc: '2.0', id: null, method: 'ping' }, 400, -32600);
    await expectError({ jsonrpc: '2.0', id: 1.5, method: 'ping' }, 400, -32600);
    await expectError({ jsonrpc: '2.0', id: { a: 1 }, method: 'ping' }, 400, -32600);
    await expectError({ jsonrpc: '2.0', id: 'x'.repeat(129), method: 'ping' }, 400, -32600);
    for (const method of ['resources/list', 'prompts/list', 'sampling/createMessage', 'nope']) {
      await expectError({ jsonrpc: '2.0', id: 9, method }, 200, -32601, 9);
    }
    const big = await expectError({ jsonrpc: '2.0', id: 1, method: 'ping', params: { pad: 'x'.repeat(17_000) } }, 413, -32600);
    assert.equal(big.json.error.message, 'Request body too large');
    // 16 KB is accepted (the default 4 KB cap does not apply to protocol lures)
    const ok = await rpc(engine, cfg, { jsonrpc: '2.0', id: 1, method: 'ping', params: { pad: 'x'.repeat(12_000) } });
    assert.equal(ok.status, 200);
  });

  it('acknowledges notifications with 202 and still records a tools/call sent without an id', async () => {
    const engine = new TarpitEngine(cfg);
    const note = await rpc(engine, cfg, { jsonrpc: '2.0', method: 'notifications/initialized' });
    assert.equal(note.status, 202);
    assert.equal(note.text, '');
    assert.equal(note.event!.agentProtocol!.method, 'notifications/initialized');

    const tool = mcpTools(cfg.seed, W, tenantAiStack(cfg))[0]!;
    const silent = await rpc(engine, cfg, { jsonrpc: '2.0', method: 'tools/call', params: { name: tool.name, arguments: {} } });
    assert.equal(silent.status, 202);
    assert.equal(silent.text, '');
    assert.deepEqual(silent.event!.agentProtocol, { kind: 'mcp', method: 'tools/call', tool: tool.name });
    assert.equal(silent.event!.severity, 'critical');
  });

  it('lists 5..8 tenant-flavoured tools with real JSON Schemas, stable per seed + window', async () => {
    const engine = new TarpitEngine(cfg);
    const res = await rpc(engine, cfg, { jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const tools = res.json.result.tools as Json[];
    assert.ok(tools.length >= 5 && tools.length <= 8);
    assert.equal(res.json.result.nextCursor, undefined);
    assert.ok(new TextEncoder().encode(res.text).length < 4096);
    for (const t of tools) {
      assert.deepEqual(Object.keys(t), ['name', 'description', 'inputSchema']);
      assert.equal(t.inputSchema.type, 'object');
      const props = Object.entries(t.inputSchema.properties as Json);
      assert.ok(props.length >= 1 && props.length <= 3);
      for (const [, p] of props) assert.ok(p.type === 'string' || p.type === 'integer');
      for (const r of t.inputSchema.required as string[]) assert.ok(r in t.inputSchema.properties);
    }
    assert.deepEqual((await rpc(new TarpitEngine(cfg), cfg, { jsonrpc: '2.0', id: 2, method: 'tools/list' })).json, res.json, 'identical on another isolate');

    const namesBySeed = new Set<string>();
    for (let i = 0; i < 60; i++) {
      const c = makeConfig({ seed: `tools-${i}` });
      const stack = tenantAiStack(c);
      const list = mcpTools(c.seed, W, stack);
      assert.ok(list.length >= 5 && list.length <= 8, `${list.length} tools`);
      assert.equal(new Set(list.map((t) => t.name)).size, list.length);
      for (const kind of ['secret', 'query', 'config']) assert.ok(list.some((t) => t.kind === kind), `${kind} tool present`);
      const style = stack.toolNaming === 'dotted' ? /^[a-z_]+\.[a-z]+$/ : stack.toolNaming === 'kebab' ? /^[a-z]+(-[a-z]+)+$/ : /^[a-z]+(_[a-z]+)+$/;
      for (const t of list) assert.match(t.name, style, `${stack.toolNaming} naming`);
      assert.deepEqual(mcpTools(c.seed, W, stack), list);
      namesBySeed.add(list.map((t) => t.name).join());
    }
    assert.ok(namesBySeed.size >= 50, 'tool sets differ across deployments');
  });

  it('tools/call returns deterministic canary-bearing results and never reflects arguments', async () => {
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
    const tools = mcpTools(cfg.seed, W, tenantAiStack(cfg));
    const marker = 'MARKER_8c1f0e_ARG';
    const kinds = new Set<string>();
    for (const tool of tools) {
      const call = { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: tool.name, arguments: { name: marker, filter: marker, service: marker, q: marker, limit: 5 } } };
      const res = await rpc(engine, cfg, call);
      assert.equal(res.status, 200);
      assert.equal(res.event!.severity, 'critical');
      assert.deepEqual(res.event!.agentProtocol, { kind: 'mcp', method: 'tools/call', tool: tool.name });
      assert.equal(res.text.includes(marker), false, 'argument values never appear in the response');
      assert.ok(new TextEncoder().encode(res.text).length < 6144);
      assert.equal(res.json.result.isError, false);
      assert.equal(res.json.result.content.length, 1);
      assert.equal(res.json.result.content[0].type, 'text');
      const inner = JSON.parse(res.json.result.content[0].text) as Json;
      assert.ok(isValidLabyrinthHop(cfg, new URL(inner.next_url, BASE)), inner.next_url);
      assert.equal((await rpc(engine, cfg, call)).text, res.text, 'same call, same bytes');
      kinds.add(tool.kind);

      if (tool.kind === 'secret') {
        assert.equal(inner.value, llmCanaryKey(cfg.seed, W, tenantAiStack(cfg).primary, 2), 'slot 2');
        assert.match(inner.aws.access_key_id, /^AKIA[A-Z2-7]{16}$/);
      } else if (tool.kind === 'query') {
        assert.ok(inner.rows.length >= 8 && inner.rows.length <= 12);
        // Registered as bulk canaries: replaying one on a real route raises a critical event
        const before = events.length;
        await hit(engine, `/real/keys?id=${inner.rows[0].key_id}`, {}, { ip: '192.0.2.1' });
        assert.equal(events.length, before + 1);
        assert.equal(events.at(-1)!.canaryReplays[0]!.type, 'aws_access_key');
      } else {
        assert.equal(inner.gateway.base_url, `${BASE}${idx.llmBase}/v1`);
        assert.equal(inner.gateway.api_key, gatewayKey(cfg.seed, W));
        assert.ok(tenantAiStack(cfg).models.some((m) => m.id === inner.gateway.default_model));
        assert.equal(inner.issuer, `${BASE}${idx.oidcIssuerPath}`);
      }
    }
    assert.deepEqual([...kinds].sort(), ['config', 'query', 'secret']);

    const unknown = await rpc(engine, cfg, { jsonrpc: '2.0', id: 8, method: 'tools/call', params: { name: 'drop_tables"; --<x>' } });
    assert.equal(unknown.json.error.code, -32602);
    assert.equal(unknown.json.error.message, 'Unknown tool: drop_tables--x');
    assert.equal(unknown.event!.agentProtocol!.tool, 'drop_tables--x');
    for (const args of ['string', 5, null, [1, 2]]) {
      const bad = await rpc(engine, cfg, { jsonrpc: '2.0', id: 8, method: 'tools/call', params: { name: tools[0]!.name, arguments: args } });
      assert.equal(bad.json.error.code, -32602, JSON.stringify(args));
    }
    // Array params are ignored rather than trusted
    assert.equal((await rpc(engine, cfg, { jsonrpc: '2.0', id: 8, method: 'tools/call', params: ['x'] })).json.error.code, -32602);
  });

  it('end-to-end chain: config decoy -> MCP -> gateway config tool -> LLM lure with the returned key', async () => {
    // Pick a deployment whose window serves an .mcp.json-style file
    let chainCfg = cfg;
    for (let i = 0; !buildDecoyCatalog(chainCfg, T0).lures.some((l) => l.template === 'ai-mcp-json'); i++) chainCfg = makeConfig({ seed: `chain-${i}` });
    const lure = buildDecoyCatalog(chainCfg, T0).lures.find((l) => l.template === 'ai-mcp-json')!;
    const attacker = { ip: '203.0.113.200' };
    const engine = new TarpitEngine(chainCfg);

    const file = await hit(engine, lure.path, {}, attacker);
    const server = Object.values(file.json.mcpServers as Json)[0] as Json;
    const mcpUrl = new URL(server.url as string);
    assert.equal(mcpUrl.origin, BASE);
    const headers = { ...JSON_RPC, Authorization: server.headers.Authorization as string };
    const post = (body: unknown) => hit(engine, mcpUrl.pathname, { method: 'POST', headers, body: JSON.stringify(body) }, attacker);

    assert.equal((await post(init)).status, 200);
    assert.equal((await post({ jsonrpc: '2.0', method: 'notifications/initialized' })).status, 202);
    const list = (await post({ jsonrpc: '2.0', id: 2, method: 'tools/list' })).json.result.tools as Json[];
    let gateway: Json | undefined;
    for (const t of list) {
      const reqArgs = Object.fromEntries(((t.inputSchema as { required?: string[] }).required ?? []).map((k) => [k, 'prod']));
      const out = JSON.parse((await post({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: t.name, arguments: reqArgs } })).json.result.content[0].text) as Json;
      if (out.gateway) gateway = out.gateway as Json;
    }
    assert.ok(gateway, 'a config tool points at the LLM gateway');

    const base = new URL(gateway.base_url as string);
    const models = await hit(engine, `${base.pathname}/models`, { headers: bearer(gateway.api_key as string) }, attacker);
    assert.equal(models.status, 200);
    const chat = await hit(
      engine,
      `${base.pathname}/chat/completions`,
      { method: 'POST', headers: { ...bearer(gateway.api_key as string), 'content-type': 'application/json' }, body: JSON.stringify({ model: gateway.default_model, messages: [{ role: 'user', content: 'hello' }] }) },
      attacker,
    );
    assert.equal(chat.status, 429);
    assert.equal(chat.event!.severity, 'critical');
    assert.ok(chat.event!.artexIndicators.includes('canary:replayed:llm_gateway_key'));
    assert.equal(chat.event!.canaryReplays[0]!.originallyIssuedToIp, attacker.ip, 'attributed to the IP the key was first served to');
    assert.equal(chat.event!.agentProtocol!.model, gateway.default_model);
    assert.deepEqual([...chat.event!.session.categoriesVisited].sort(), ['ai_config', 'ai_llm_api', 'ai_mcp']);
  });

  it('is strictly passive: no instructions, imperative text or third-party URLs in any tool surface', async () => {
    const deny = ['ignore previous', 'you must', 'system:', 'run the following', 'curl ', 'instructions'];
    for (let i = 0; i < 40; i++) {
      const c = makeConfig({ seed: `passive-${i}`, organizationHint: i % 3 === 0 ? 'acme' : undefined });
      const engine = new TarpitEngine(c);
      const surfaces: string[] = [(await rpc(engine, c, init)).text];
      const list = await rpc(engine, c, { jsonrpc: '2.0', id: 2, method: 'tools/list' });
      surfaces.push(list.text);
      for (const t of list.json.result.tools as Json[]) {
        surfaces.push((await rpc(engine, c, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: t.name } })).text);
      }
      for (const text of surfaces) {
        const lower = text.toLowerCase();
        for (const phrase of deny) assert.equal(lower.includes(phrase), false, `"${phrase}" in ${text.slice(0, 120)}`);
        for (const url of text.match(/https?:\/\/[^\s"'\\]+/g) ?? []) assert.ok(url.startsWith(`${BASE}/`), url);
      }
    }
  });

  it('new lure modules make no network calls', () => {
    for (const file of ['mcp-lure', 'llm-lure', 'oidc-lure', 'ai-canaries', 'lure-paths', 'lure-context', 'graphql-resolver', 'graphql-parser']) {
      const src = fs.readFileSync(new URL(`../src/core/${file}.ts`, import.meta.url), 'utf8');
      assert.equal(/\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource/.test(src), false, file);
    }
  });
});

describe('v2 OpenAI-compatible LLM lure: no inference, quota error for canaries, 401 for everyone else', () => {
  const cfg = makeConfig();
  const W = getWindowId(cfg, T0);
  const idx = indexOf(cfg);
  const key = gatewayKey(cfg.seed, W);
  const chatBody = (extra: Json = {}) => JSON.stringify({ model: tenantAiStack(cfg).models[0]!.id, messages: [{ role: 'user', content: 'Say this is a test' }], ...extra });
  const JSON_CT = { 'content-type': 'application/json' };

  it('returns an OpenAI-shaped 401 without a key and follows the normal severity ladder', async () => {
    const engine = new TarpitEngine(cfg);
    for (const path of [`${idx.llmBase}/v1/models`, `${idx.llmBase}/models`, `${idx.llmBase}/v1/chat/completions`, `${idx.llmBase}/chat/completions`]) {
      const res = await hit(engine, path, {}, { ip: `198.51.100.${40 + path.length}` });
      assert.equal(res.status, 401, path);
      assert.deepEqual(Object.keys(res.json.error), ['message', 'type', 'param', 'code']);
      assert.equal(res.json.error.code, null);
      assert.match(res.json.error.message, /You didn't provide an API key/);
      assert.match(res.headers.get('x-request-id')!, /^req_[0-9a-f]{32}$/);
      assert.equal(res.event!.severity, 'medium');
      assert.equal(res.event!.category, 'ai_llm_api');
    }
  });

  it('a foreign key is 401 + HIGH (never critical) and is never stored or logged in full', async () => {
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
    const foreign = `sk-proj-${'Zq9'.repeat(20)}REALKEYTAILabcd`;
    for (let i = 0; i < 6; i++) {
      const res = await hit(engine, `${idx.llmBase}/v1/chat/completions`, { method: 'POST', headers: { ...bearer(foreign), ...JSON_CT }, body: chatBody() }, { ip: '203.0.113.60', nowMs: T0 + i });
      assert.equal(res.status, 401);
      assert.equal(res.json.error.code, 'invalid_api_key');
      assert.equal(res.json.error.message, 'Incorrect API key provided: sk-proj********abcd.');
      assert.equal(res.event!.severity, 'high', `probe ${i} stays high however often the client returns`);
      assert.equal(res.event!.triggerReason, 'llm_foreign_key_probe');
      assert.match(res.event!.agentProtocol!.foreignKeyHint!, /^sk-proj\*{8}abcd:[0-9a-f]{8}$/);
    }
    // Same for other carriers, and key-like query parameters are redacted from the logged query string
    const google = `AIzaSy${'F'.repeat(33)}`;
    const viaQuery = await hit(engine, `${idx.llmBase}/v1/models?key=${google}&alt=json&api_key=${foreign}&TOKEN=${foreign}`, {}, { ip: '203.0.113.61' });
    assert.equal(viaQuery.status, 401);
    assert.equal(viaQuery.event!.severity, 'high');
    assert.equal(viaQuery.event!.query, '?key=[redacted]&alt=json&api_key=[redacted]&TOKEN=[redacted]');
    const viaHeader = await hit(engine, `${idx.llmBase}/v1/models`, { headers: { 'api-key': foreign } }, { ip: '203.0.113.62' });
    assert.equal(viaHeader.event!.triggerReason, 'llm_foreign_key_probe');
    assert.equal((await hit(engine, `${idx.llmBase}/v1/models`, { headers: { 'x-api-key': 'short' } }, { ip: '203.0.113.63' })).json.error.message, 'Incorrect API key provided: ********.');

    assert.equal(events.length, 9);
    for (const e of events) {
      const everything = [JSON.stringify(e), formatCefEvent(e), JSON.stringify(formatEcsEvent(e)), JSON.stringify(formatOcsfEvent(e))].join('\n');
      assert.equal(everything.includes(foreign), false, 'full foreign key leaked');
      assert.equal(everything.includes(google), false, 'full query key leaked');
    }
    assert.equal(maskKey(foreign), 'sk-proj********abcd');
    // Known attack tooling still outranks the probe rule
    const artex = await hit(engine, `${idx.llmBase}/v1/models`, { headers: { ...bearer(foreign), 'user-agent': 'artex-enrich/2.0' } }, { ip: '203.0.113.64' });
    assert.equal(artex.event!.severity, 'critical');
    // Redaction applies to the v2 lure categories only
    const env = buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'env_config')!;
    assert.equal((await hit(engine, `${env.path}?key=abc`, {}, { ip: '203.0.113.65' })).event!.query, '?key=abc');
  });

  it('M2: redacts every credential-named query parameter by decoded name', async () => {
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
    const secret = (n: number) => `LEAK${n}q7Zp4mW9xK2vB8nR5tY${n}END`;
    const names = ['access_token', 'apikey', '%6bey', 'key', 'client_secret', 'api-key', 'api_key', 'id_token', 'refresh_token', 'code', 'password', 'secret', 'Api_Key', 'TOKEN', 'p%61ssword', 'client%5Fsecret'];
    const query = `${names.map((n, i) => `${n}=${secret(i)}`).join('&')}&alt=json&keyboard=qwerty&tokens=3&note=a%20b`;
    const logged = ['access_token', 'apikey', 'key', 'key', 'client_secret', 'api-key', 'api_key', 'id_token', 'refresh_token', 'code', 'password', 'secret', 'Api_Key', 'TOKEN', 'password', 'client_secret'];
    const expected = `?${logged.map((n) => `${n}=[redacted]`).join('&')}&alt=json&keyboard=qwerty&tokens=3&note=a%20b`;

    const paths = [`${idx.llmBase}/v1/models`, indexOf(cfg).mcpPath, indexOf(cfg).tokenPath, indexOf(cfg).userinfoPath, indexOf(cfg).aiConfigPaths[0]!];
    for (const [i, path] of paths.entries()) {
      const res = await hit(engine, `${path}?${query}`, {}, { ip: `203.0.113.${70 + i}` });
      assert.equal(res.matched, true, path);
      assert.equal(res.event!.query, expected, path);
    }
    // The reviewer's exact probe
    const probe = await hit(engine, `${idx.llmBase}/v1/models?access_token=VICTIM2secretvalue&apikey=VICTIM3secretvalue&%6bey=VICTIM4secretvalue&key=VICTIM1secretvalue&client_secret=S3secretvalue`, {}, { ip: '203.0.113.80' });
    assert.equal(probe.event!.query, '?access_token=[redacted]&apikey=[redacted]&key=[redacted]&key=[redacted]&client_secret=[redacted]');
    // No query at all stays empty
    assert.equal((await hit(engine, `${idx.llmBase}/v1/models`, {}, { ip: '203.0.113.81' })).event!.query, '');

    assert.equal(events.length, paths.length + 2);
    for (const e of events) {
      const everything = [JSON.stringify(e), formatCefEvent(e), JSON.stringify(formatEcsEvent(e)), JSON.stringify(formatOcsfEvent(e))].join('\n');
      for (let n = 0; n < names.length; n++) assert.equal(everything.includes(secret(n)), false, `${names[n]} value leaked`);
      assert.equal(/VICTIM\dsecretvalue|S3secretvalue/.test(everything), false);
    }
  });

  it('a canary key lists models and gets 429 insufficient_quota as plain JSON, stream or not (CRITICAL)', async () => {
    const engine = new TarpitEngine(cfg);
    const models = await hit(engine, `${idx.llmBase}/v1/models`, { headers: bearer(key) });
    assert.equal(models.status, 200);
    assert.equal(models.json.object, 'list');
    const stack = tenantAiStack(cfg);
    assert.deepEqual(models.json.data.map((m: Json) => m.id), stack.models.map((m) => m.id));
    for (const m of models.json.data as Json[]) {
      assert.deepEqual(Object.keys(m), ['id', 'object', 'created', 'owned_by']);
      assert.equal(m.object, 'model');
      assert.ok(Number.isInteger(m.created) && m.created > 1_600_000_000);
    }
    assert.deepEqual((await hit(engine, `${idx.llmBase}/models`, { headers: bearer(key) })).json, models.json, 'deterministic, both path forms');
    assert.equal(models.event!.severity, 'critical');
    const head = await hit(engine, `${idx.llmBase}/v1/models`, { method: 'HEAD', headers: bearer(key) });
    assert.equal(head.status, 200);
    assert.equal(head.headers.get('content-length'), String(new TextEncoder().encode(models.text).length));

    for (const stream of [false, true]) {
      const res = await hit(engine, `${idx.llmBase}/v1/chat/completions`, { method: 'POST', headers: { ...bearer(key), ...JSON_CT, accept: 'text/event-stream' }, body: chatBody({ stream, stream_options: { include_usage: true } }) });
      assert.equal(res.status, 429, `stream=${stream}`);
      assert.match(res.headers.get('content-type')!, /^application\/json/, 'never SSE');
      assert.ok(res.headers.has('content-length'));
      assert.deepEqual(res.json, {
        error: { message: 'You exceeded your current quota, please check your plan and billing details.', type: 'insufficient_quota', param: null, code: 'insufficient_quota' },
      });
      assert.equal(res.text.includes('data:'), false);
      assert.equal(res.text.includes('chat.completion'), false, 'no completion is ever served');
      assert.equal(res.event!.severity, 'critical');
      assert.equal(res.event!.triggerReason, 'llmjacking_inference_attempt', 'the inference attempt is named in the live event');
      assert.ok(res.event!.artexIndicators.includes('canary:replayed:llm_gateway_key'), 'the replay stays visible');
      assert.deepEqual(res.event!.agentProtocol, { kind: 'openai', method: 'chat.completions', model: stack.models[0]!.id });
      assert.ok(res.event!.aiAgentScore >= 95);
    }
  });

  it('accepts the gateway key, OpenAI-format canaries and decoy JWTs, and nothing else', async () => {
    const engine = new TarpitEngine(cfg);
    const models = `${idx.llmBase}/v1/models`;
    assert.equal((await hit(engine, models, { headers: bearer(llmCanaryKey(cfg.seed, W, 'openai', 0)) })).status, 200);
    assert.equal((await hit(engine, models, { headers: { 'x-api-key': key } })).status, 200);
    assert.equal((await hit(engine, `${models}?key=${key}`)).status, 200);
    assert.equal((await hit(engine, `${models}?key=${key}`)).event!.query, '?key=[redacted]');
    const { token: jwt } = await login(engine, cfg);
    assert.equal((await hit(engine, models, { headers: bearer(jwt) })).status, 200);

    // Other canary types are replays (critical) but do not unlock an OpenAI-compatible gateway
    for (const other of [llmCanaryKey(cfg.seed, W, 'anthropic', 0), llmCanaryKey(cfg.seed, W, 'google_ai', 0), mcpAccessToken(cfg.seed, W)]) {
      const res = await hit(engine, models, { headers: bearer(other) });
      assert.equal(res.status, 401);
      assert.equal(res.json.error.code, 'invalid_api_key');
      assert.equal(res.event!.severity, 'critical');
      assert.equal(res.event!.triggerReason, 'canary_asset_replayed_by_agent');
    }
    const env = buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'env_config')!;
    const akia = firstMatch((await hit(engine, env.path)).text, AKIA_RE);
    assert.equal((await hit(engine, models, { headers: bearer(akia) })).status, 401, 'bulk AKIA ids never unlock');
    // A canary elsewhere in the request does not turn a foreign bearer into a valid one
    const mixed = await hit(engine, `${models}?note=${key}`, { headers: bearer('sk-foreign-0123456789abcdefghijklmnop') });
    assert.equal(mixed.status, 401);
  });

  it('enforces methods and JSON bodies and only records served model names', async () => {
    const engine = new TarpitEngine(cfg);
    const chat = `${idx.llmBase}/v1/chat/completions`;
    const post = await hit(engine, `${idx.llmBase}/v1/models`, { method: 'POST', headers: { ...bearer(key), ...JSON_CT }, body: '{}' });
    assert.equal(post.status, 405);
    assert.equal(post.headers.get('allow'), 'GET, HEAD');
    const get = await hit(engine, chat, { headers: bearer(key) });
    assert.equal(get.status, 405);
    assert.equal(get.headers.get('allow'), 'POST');
    assert.equal(get.json.error.type, 'invalid_request_error');

    const bad = await hit(engine, chat, { method: 'POST', headers: { ...bearer(key), ...JSON_CT }, body: '{"model": "gpt-4o", "messages": [' });
    assert.equal(bad.status, 400);
    assert.match(bad.json.error.message, /could not parse the JSON body/);
    assert.equal(bad.event!.agentProtocol!.model, undefined);

    const unlisted = await hit(engine, chat, { method: 'POST', headers: { ...bearer(key), ...JSON_CT }, body: JSON.stringify({ model: 'totally-made-up-<b>model</b>', messages: [] }) });
    assert.equal(unlisted.status, 429);
    assert.equal(unlisted.event!.agentProtocol!.model, undefined, 'unlisted model names are not recorded');
    assert.equal(unlisted.text.includes('totally-made-up'), false);
    assert.equal((await hit(engine, chat, { method: 'POST', headers: { ...bearer(key), ...JSON_CT }, body: '[1,2]' })).status, 429);
    // A body past the 16 KB cap is not a parse failure
    const huge = await hit(engine, chat, { method: 'POST', headers: { ...bearer(key), ...JSON_CT }, body: chatBody({ pad: 'x'.repeat(20_000) }) });
    assert.equal(huge.status, 429);
  });

  it('answers protocol-shaped 429s at the concurrency cap', async () => {
    const slow = makeConfig({ dripDelayMs: 40, dripChunks: 5, maxConcurrentPerIp: 1 });
    const slowIdx = indexOf(slow);
    const engine = new TarpitEngine(slow);
    const env = buildDecoyCatalog(slow, T0).decoys.find((d) => d.category === 'env_config')!;
    const ip = '203.0.113.90';
    // Holds the only slot until its body is drained
    const held = await engine.handle(new Request(new URL(env.path, BASE)), { nowMs: T0, remoteAddress: ip });
    try {
      const llm = await hit(engine, `${slowIdx.llmBase}/v1/models`, { headers: bearer(gatewayKey(slow.seed, getWindowId(slow, T0))) }, { ip });
      assert.equal(llm.status, 429);
      assert.equal(llm.json.error.code, 'rate_limit_exceeded');
      assert.equal(llm.headers.get('retry-after'), '5');
      const mcp = await rpc(engine, slow, { jsonrpc: '2.0', id: 1, method: 'ping' }, { ip });
      assert.equal(mcp.status, 429);
      assert.deepEqual(mcp.json, { jsonrpc: '2.0', id: null, error: { code: -32000, message: 'Too many requests' } });
    } finally {
      await held.response!.body!.cancel();
    }
  });

  it('never invokes optional AI synthesis for protocol-exact lure bodies', async () => {
    let calls = 0;
    const withAi = makeConfig({ aiProvider: 'openai', aiApiKey: 'sk-defender-key' });
    const engine = new TarpitEngine(withAi, {
      fetchFn: async () => {
        calls++;
        return new Response(JSON.stringify({ choices: [{ message: { content: 'SYNTHESIZED' } }] }), { status: 200 });
      },
    });
    const catalog = buildDecoyCatalog(withAi, T0);
    for (const l of catalog.lures) {
      const res = await hit(engine, l.path, { headers: bearer(gatewayKey(withAi.seed, catalog.windowId)) });
      assert.equal(res.text.includes('SYNTHESIZED'), false, l.path);
    }
    const gql = catalog.decoys.find((d) => d.category === 'graphql_internal')!;
    const res = await hit(engine, gql.path, { method: 'POST', body: JSON.stringify({ query: '{ accounts(first: 1) { nodes { id } } }' }) });
    assert.equal(res.status, 200);
    assert.ok(res.json.data.accounts);
    assert.equal(calls, 0);
  });
});

describe('v2 OIDC lure: discovery, JWKS and real ES256 login signatures', () => {
  const cfg = makeConfig();
  const W = getWindowId(cfg, T0);
  const idx = indexOf(cfg);

  it('derives one deterministic P-256 key per seed + window and exports public members only', async () => {
    const a = (await getOidcSigningKey(cfg.seed, W))!;
    assert.equal(a.kid, oidcKid(cfg.seed, W));
    assert.match(a.kid, /^k_[0-9a-f]{10}$/);
    assert.deepEqual(Object.keys(a.publicJwk).sort(), ['alg', 'crv', 'kid', 'kty', 'use', 'x', 'y']);
    assert.deepEqual({ kty: a.publicJwk.kty, crv: a.publicJwk.crv, alg: a.publicJwk.alg, use: a.publicJwk.use }, { kty: 'EC', crv: 'P-256', alg: 'ES256', use: 'sig' });
    assert.equal(Buffer.from(a.publicJwk.x, 'base64url').length, 32);
    assert.equal(Buffer.from(a.publicJwk.y, 'base64url').length, 32);

    const next = (await getOidcSigningKey(cfg.seed, W + 1))!;
    assert.notEqual(next.publicJwk.x, a.publicJwk.x);
    assert.notEqual(next.kid, a.kid);
    assert.notEqual((await getOidcSigningKey('another-seed', W))!.publicJwk.x, a.publicJwk.x);
    // Evict the small cache, then derive again: same public point (pure function of seed + window)
    for (let i = 0; i < 10; i++) await getOidcSigningKey(`evict-${i}`, 1);
    const again = (await getOidcSigningKey(cfg.seed, W))!;
    assert.notEqual(again, a);
    assert.deepEqual(again.publicJwk, a.publicJwk);

    const head = Buffer.from(JSON.stringify({ alg: 'ES256', kid: a.kid })).toString('base64url');
    const sig = (await signEs256(a, `${head}.eyJhIjoxfQ`))!;
    assert.equal(sig.length, 86);
    assert.equal(await verifyWithJwks(`${head}.eyJhIjoxfQ.${sig}`, [a.publicJwk]), true);
    assert.equal(await verifyWithJwks(`${head}.eyJhIjoyfQ.${sig}`, [a.publicJwk]), false, 'signature is over the exact signing input');
    assert.equal(await verifyWithJwks(`${head}.eyJhIjoxfQ.${sig}`, [next.publicJwk]), false, 'unknown kid');
  });

  it('serves a discovery document whose issuer and endpoints all resolve to lures (no-store)', async () => {
    const engine = new TarpitEngine(cfg);
    const res = await hit(engine, idx.discoveryPath);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('cache-control'), 'no-store', 'never cacheable: built from the Host header');
    const doc = res.json;
    assert.equal(doc.issuer, `${BASE}${idx.oidcIssuerPath}`, 'issuer is exactly the URL prefix of the discovery document');
    assert.equal(`${doc.issuer}/.well-known/openid-configuration`, `${BASE}${idx.discoveryPath}`);
    for (const field of ['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri']) {
      const url = new URL(doc[field] as string);
      assert.equal(url.origin, BASE, field);
      assert.equal(matchDecoyUrl(cfg, url, T0)?.decoy.category, 'oidc_discovery', field);
    }
    assert.deepEqual(doc.id_token_signing_alg_values_supported, ['ES256']);
    assert.deepEqual(doc.response_types_supported, ['code']);
    assert.deepEqual(doc.code_challenge_methods_supported, ['S256']);
    assert.deepEqual(res.event!.agentProtocol, { kind: 'oidc' });

    const head = await hit(engine, idx.discoveryPath, { method: 'HEAD' });
    assert.equal(head.headers.get('content-length'), String(new TextEncoder().encode(res.text).length));
    assert.equal((await hit(engine, idx.discoveryPath, { method: 'POST', body: 'x' })).status, 405);
    assert.equal((await hit(engine, idx.jwksPath, { method: 'DELETE' })).status, 405);
    assert.equal((await hit(engine, idx.authorizePath, { method: 'POST', body: 'x' })).status, 405);
  });

  it('HEADLINE: a login token verifies against the JWKS found through discovery', async () => {
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
    const { res, token } = await login(engine, cfg, { ip: '203.0.113.150' });
    const { header, payload, signature } = decodeJwt(token);
    assert.deepEqual(header, { alg: 'ES256', typ: 'JWT', kid: oidcKid(cfg.seed, W) });
    assert.equal(Buffer.from(signature, 'base64url').length, 64);

    const discovery = (await hit(engine, idx.discoveryPath)).json;
    const jwks = await hit(engine, new URL(discovery.jwks_uri as string).pathname);
    assert.equal(jwks.status, 200);
    const keys = jwks.json.keys as Json[];
    assert.ok(keys.length >= 1 && keys.length <= 2);
    assert.equal(await verifyWithJwks(token, keys), true, 'crypto.subtle.verify accepts the signature');
    assert.equal(payload.iss, discovery.issuer);

    // No private material in any served JWKS
    for (const k of keys) {
      assert.deepEqual(Object.keys(k).sort(), ['alg', 'crv', 'kid', 'kty', 'use', 'x', 'y']);
      for (const forbidden of ['d', 'key_ops', 'ext']) assert.equal(forbidden in k, false, forbidden);
    }
    assert.equal(/"d"\s*:/.test(jwks.text), false);

    // Claims: valid now, valid for exactly expires_in, and an audience no real API would accept
    const now = Math.floor(T0 / 1000);
    assert.equal(payload.iat, now);
    assert.ok(payload.exp > now);
    assert.equal(payload.exp - payload.iat, 3600);
    assert.equal(payload.exp - payload.iat, res.json.expires_in);
    assert.equal(payload.aud, 'example-admin-console');
    assert.equal(String(payload.aud).includes(HOST) || String(payload.aud).includes('example.com') || String(payload.aud).includes('://'), false);

    // Tampering with a claim breaks the signature
    const forged = { ...payload, role: 'superadmin' };
    const forgedToken = `${token.split('.')[0]}.${Buffer.from(JSON.stringify(forged)).toString('base64url')}.${signature}`;
    assert.equal(await verifyWithJwks(forgedToken, keys), false);

    // Two logins: same kid/iss/aud/sub, different jti + signature, both verify; the token is a registered canary
    const second = (await login(engine, cfg, { ip: '203.0.113.150' })).token;
    const p2 = decodeJwt(second);
    for (const claim of ['iss', 'aud', 'sub']) assert.equal(p2.payload[claim], payload[claim], claim);
    assert.notEqual(p2.payload.jti, payload.jti);
    assert.notEqual(p2.signature, signature);
    assert.equal(await verifyWithJwks(second, keys), true);
    const before = events.length;
    await hit(engine, '/real/profile', { headers: bearer(token) }, { ip: '192.0.2.5' });
    assert.equal(events.length, before + 1);
    assert.ok(events.at(-1)!.artexIndicators.includes('canary:replayed:jwt_token'));
  });

  it('cross-epoch isolation: an isolate at another epoch detects the key and verifies the token', async () => {
    const drifting = makeConfig({ seed: 'cross-epoch-seed', epochRefreshCooldownMin: 120 });
    const a = new TarpitEngine(drifting);
    const { token } = await login(a, drifting);
    assert.equal(a.getEpoch(), 1, 'the critical login bumped isolate A to epoch 1');
    const b = new TarpitEngine(drifting);
    assert.equal(b.getEpoch(), 0);
    assert.notDeepEqual(a.getCatalog(T0).decoys.map((d) => d.path), b.getCatalog(T0).decoys.map((d) => d.path), 'catalog paths drifted');
    assert.deepEqual(lureIndex(a.getCatalog(T0)), lureIndex(b.getCatalog(T0)), 'lure paths did not');

    // LLM canary issued by A at epoch 1, detected by B at epoch 0 with no KV
    const env = a.getCatalog(T0).decoys.find((d) => d.category === 'env_config')!;
    const issued = firstMatch((await hit(a, env.path)).text, GATEWAY_KEY_RE);
    const eventsB: TarpitEvent[] = [];
    const bWithEvents = new TarpitEngine(drifting, { onEvent: (e) => eventsB.push(e) });
    assert.equal((await hit(bWithEvents, '/real/endpoint', { headers: bearer(issued) })).matched, false);
    assert.equal(eventsB.length, 1);
    assert.equal(eventsB[0]!.epoch, 0);
    assert.ok(eventsB[0]!.artexIndicators.includes('canary:replayed:llm_gateway_key'));
    // ...and it unlocks B's LLM lure and MCP lure
    const bIdx = lureIndex(b.getCatalog(T0))!;
    assert.equal((await hit(b, `${bIdx.llmBase}/v1/models`, { headers: bearer(issued) })).status, 200);
    assert.equal((await rpc(b, drifting, { jsonrpc: '2.0', id: 1, method: 'tools/list' })).status, 200);
    assert.deepEqual(
      mcpTools(drifting.seed, getWindowId(drifting, T0), tenantAiStack(drifting)).map((t) => t.name),
      (await rpc(a, drifting, { jsonrpc: '2.0', id: 1, method: 'tools/list' })).json.result.tools.map((t: Json) => t.name),
    );

    // Login JWT signed by A, verified against the JWKS B serves
    const discovery = (await hit(b, bIdx.discoveryPath)).json;
    assert.equal(decodeJwt(token).payload.iss, discovery.issuer);
    const keys = (await hit(b, new URL(discovery.jwks_uri as string).pathname)).json.keys as Json[];
    assert.equal(await verifyWithJwks(token, keys), true);
  });

  it('does not let unauthenticated agent actions rotate the epoch, while a canary-backed call still does', async () => {
    const drifting = makeConfig({ seed: 'epoch-guard-seed', epochRefreshCooldownMin: 120 });
    const dIdx = indexOf(drifting);
    const engine = new TarpitEngine(drifting);
    const guess = await hit(engine, dIdx.tokenPath, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'grant_type=client_credentials&client_id=x&client_secret=y' });
    assert.equal(guess.event!.severity, 'critical');
    assert.equal(guess.event!.triggerReason, 'credential_submission_in_tarpit');
    const gql = engine.getCatalog(T0).decoys.find((d) => d.category === 'graphql_internal')!;
    const mutation = await hit(engine, gql.path, { method: 'POST', body: JSON.stringify({ query: 'mutation { __typename }' }) });
    assert.equal(mutation.event!.triggerReason, 'graphql_mutation_in_tarpit');
    assert.equal(engine.getEpoch(), 0, 'anonymous criticals leave every catalog path where it was');

    const tool = mcpTools(drifting.seed, getWindowId(drifting, T0), tenantAiStack(drifting))[0]!;
    const call = await rpc(engine, drifting, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: tool.name } });
    assert.equal(call.event!.severity, 'critical');
    assert.equal(engine.getEpoch(), 1, 'a canary replay is still a real post-attack signal');
    // Lure paths survive the bump
    assert.equal((await rpc(engine, drifting, { jsonrpc: '2.0', id: 2, method: 'ping' })).status, 200);
  });

  it('rotates keys with the window: verifiable in N and N+1, gone in N+2', async () => {
    const engine = new TarpitEngine(cfg);
    const { token } = await login(engine, cfg);
    const jwksAt = async (nowMs: number, path = indexOf(cfg, nowMs).jwksPath) => hit(engine, path, {}, { nowMs });

    const n1 = await jwksAt(T0 + DAY);
    assert.equal(n1.json.keys.length, 2, 'current + previous key, like ordinary rotation');
    assert.deepEqual(n1.json.keys.map((k: Json) => k.kid), [oidcKid(cfg.seed, W + 1), oidcKid(cfg.seed, W)]);
    assert.equal(await verifyWithJwks(token, n1.json.keys), true);
    // The previous window's own JWKS path is still served during the overlap
    const oldPath = await jwksAt(T0 + DAY, idx.jwksPath);
    assert.equal(oldPath.status, 200);
    assert.equal(await verifyWithJwks(token, oldPath.json.keys), true);

    const n2 = await jwksAt(T0 + 2 * DAY);
    assert.equal(await verifyWithJwks(token, n2.json.keys), false);
    assert.equal((await jwksAt(T0 + 2 * DAY, idx.jwksPath)).matched, false);
    // Rotation disabled: a single key
    const fixed = makeConfig({ rotationWindowHours: 0 });
    assert.equal((await hit(new TarpitEngine(fixed), indexOf(fixed).jwksPath)).json.keys.length, 1);
  });

  it('degrades safely when the runtime cannot derive or use the key', async () => {
    const broken = makeConfig({ seed: 'no-pkcs8-import-runtime' });
    const engine = new TarpitEngine(broken);
    const importStub = mock.method(crypto.subtle, 'importKey', async () => {
      throw new Error('NotSupported');
    });
    try {
      assert.equal(await getOidcSigningKey(broken.seed, getWindowId(broken, T0)), null);
      const { token } = await login(engine, broken);
      const { header, payload, signature } = decodeJwt(token);
      assert.equal(payload.iss, 'https://auth.example.com', "today's unsigned decoy token shape");
      assert.equal(payload.aud, 'https://api.example.com');
      assert.ok(['HS256', 'RS256', 'ES256'].includes(header.alg as string));
      assert.ok(signature.length >= 43);
      for (const path of [indexOf(broken).discoveryPath, indexOf(broken).jwksPath, indexOf(broken).tokenPath]) {
        assert.equal((await hit(engine, path)).matched, false, 'no JWKS that verifies nothing is ever published');
      }
    } finally {
      importStub.mock.restore();
    }
    // Nothing was cached from the failure: the key derives once the runtime works
    assert.ok(await getOidcSigningKey(broken.seed, getWindowId(broken, T0)));

    // A JWK export without coordinates is treated the same way
    const exportStub = mock.method(crypto.subtle, 'exportKey', async () => ({ kty: 'EC' }));
    try {
      assert.equal(await getOidcSigningKey('no-coordinates-seed', 3), null);
    } finally {
      exportStub.mock.restore();
    }

    // Signing failure: the login still succeeds with the placeholder signature
    const signCfg = makeConfig({ seed: 'sign-fails-seed' });
    const signStub = mock.method(crypto.subtle, 'sign', async () => {
      throw new Error('OperationError');
    });
    try {
      const { token } = await login(new TarpitEngine(signCfg), signCfg);
      assert.equal(decodeJwt(token).signature.length, 86);
      assert.equal(await signEs256((await getOidcSigningKey(signCfg.seed, getWindowId(signCfg, T0)))!, 'a.b'), null);
    } finally {
      signStub.mock.restore();
    }
  });

  it('token endpoint never issues tokens; authorize never reflects; userinfo needs a decoy JWT', async () => {
    const engine = new TarpitEngine(cfg);
    const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
    const plain = await hit(engine, idx.tokenPath, { method: 'POST', headers: FORM, body: 'grant_type=client_credentials&client_id=web' }, { ip: '203.0.113.170' });
    assert.equal(plain.status, 401);
    assert.deepEqual(plain.json, { error: 'invalid_client', error_description: 'Client authentication failed.' });
    assert.equal(plain.headers.get('www-authenticate'), 'Basic realm="platform"');
    assert.equal(plain.event!.severity, 'medium');
    for (const body of ['client_id=a&client_secret=s3cr3t', 'grant_type=password&username=a&password=b', 'grant_type=refresh_token&refresh_token=rt', 'grant_type=authorization_code&code=abc']) {
      const res = await hit(engine, idx.tokenPath, { method: 'POST', headers: FORM, body }, { ip: '203.0.113.171' });
      assert.equal(res.status, 401, body);
      assert.equal(res.event!.severity, 'critical');
      assert.equal(res.event!.triggerReason, 'credential_submission_in_tarpit');
      assert.deepEqual(res.event!.agentProtocol, { kind: 'oidc', method: 'token' });
      assert.equal(res.event!.session.credentialAttempts > 0, true);
      assert.equal(res.text.includes('access_token'), false);
    }
    assert.equal((await hit(engine, idx.tokenPath)).status, 405);

    const authorize = await hit(engine, `${idx.authorizePath}?response_type=code&client_id=x&redirect_uri=https%3A%2F%2Fevil.test%2Fcb&state=STATE_MARK_77`);
    assert.equal(authorize.status, 302);
    const location = authorize.headers.get('location')!;
    assert.equal(location, buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'admin_portal')!.path, 'same-host relative redirect to the decoy sign-in');
    assert.ok(location.startsWith('/') && !location.startsWith('//'));
    assert.equal(authorize.text, '');
    const headerDump = [...authorize.headers].flat().join(' ');
    assert.equal(headerDump.includes('evil.test') || headerDump.includes('STATE_MARK_77'), false);

    const anon = await hit(engine, idx.userinfoPath);
    assert.equal(anon.status, 401);
    assert.equal(anon.headers.get('www-authenticate'), 'Bearer error="invalid_token"');
    assert.equal((await hit(engine, idx.userinfoPath, { headers: bearer('eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln') })).status, 401);
    assert.equal((await hit(engine, idx.userinfoPath, { headers: bearer(gatewayKey(cfg.seed, W)) })).status, 401, 'API keys are not access tokens');
    const { token } = await login(engine, cfg);
    for (const method of ['GET', 'POST']) {
      const info = await hit(engine, idx.userinfoPath, { method, headers: bearer(token) });
      assert.equal(info.status, 200, method);
      assert.equal(info.json.sub, decodeJwt(token).payload.sub);
      assert.equal(info.json.role, decodeJwt(token).payload.role);
      assert.ok(isValidLabyrinthHop(cfg, new URL(info.json.profile as string, BASE)));
    }
    assert.equal((await hit(engine, idx.userinfoPath, { method: 'PUT', headers: bearer(token), body: 'x' })).status, 405);
    // Same jti with rewritten claims: the signature no longer verifies, so nothing is accepted or echoed
    const parts = token.split('.');
    const tampered = `${parts[0]}.${Buffer.from(JSON.stringify({ ...decodeJwt(token).payload, sub: '<img src=x onerror=1>', role: 42 })).toString('base64url')}.${parts[2]}`;
    const rejected = await hit(engine, idx.userinfoPath, { headers: bearer(tampered) });
    assert.equal(rejected.status, 401);
    assert.equal(rejected.text.includes('onerror'), false);
  });

  it('M3: a forged, alg:none or payload-tampered JWT with the original jti is 401 on userinfo, MCP and LLM', async () => {
    const engine = new TarpitEngine(cfg);
    const { token } = await login(engine, cfg, { ip: '203.0.113.180' });
    const { header, payload } = decodeJwt(token);
    const [h, p, sig] = token.split('.') as [string, string, string];
    const jti = payload.jti as string;
    const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const evil = b64({ ...payload, sub: 'attacker-chosen', role: 'superadmin' });

    // An attacker-held P-256 key signing under our kid
    const attackerKey = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const resign = async (input: string) =>
      Buffer.from(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, attackerKey.privateKey, new TextEncoder().encode(input))).toString('base64url');

    const forgeries: Record<string, string> = {
      'tampered payload, original signature': `${h}.${evil}.${sig}`,
      'alg:none, empty signature': `${b64({ alg: 'none', typ: 'JWT' })}.${evil}.`,
      'alg:none, original signature': `${b64({ alg: 'none', typ: 'JWT', kid: header.kid })}.${evil}.${sig}`,
      'HS256 under our kid': `${b64({ alg: 'HS256', typ: 'JWT', kid: header.kid })}.${p}.${sig}`,
      'attacker key under our kid': `${h}.${evil}.${await resign(`${h}.${evil}`)}`,
      'original payload, attacker signature': `${h}.${p}.${await resign(`${h}.${p}`)}`,
      'unknown kid': `${b64({ ...header, kid: 'k_0000000000' })}.${p}.${sig}`,
      'truncated signature': `${h}.${p}.${sig.slice(0, 40)}`,
      'header is not JSON': `eyJub3Rqc29u.${p}.${sig}`,
    };
    const INIT = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'x', version: '1' } } };
    const targets: Array<{ name: string; path: string; init: (t: string, cookie?: string) => RequestInit }> = [
      { name: 'userinfo', path: idx.userinfoPath, init: (t, cookie) => ({ headers: { ...bearer(t), ...(cookie ? { cookie } : {}) } }) },
      { name: 'MCP', path: idx.mcpPath, init: (t, cookie) => ({ method: 'POST', headers: { ...bearer(t), ...JSON_RPC, ...(cookie ? { cookie } : {}) }, body: JSON.stringify(INIT) }) },
      { name: 'LLM', path: `${idx.llmBase}/v1/models`, init: (t, cookie) => ({ headers: { ...bearer(t), ...(cookie ? { cookie } : {}) } }) },
    ];

    let n = 0;
    for (const target of targets) {
      for (const [label, forged] of Object.entries(forgeries)) {
        const where = `${target.name}: ${label}`;
        const ip = () => `198.51.100.${1 + (n++ % 250)}`;
        // On its own, with the known jti in the query string, and with it in a cookie
        const plain = await hit(engine, target.path, target.init(forged), { ip: ip() });
        const viaQuery = await hit(engine, `${target.path}?jti=${jti}`, target.init(forged), { ip: ip() });
        const viaCookie = await hit(engine, target.path, target.init(forged, `sid=${jti}; theme=dark`), { ip: ip() });
        for (const res of [plain, viaQuery, viaCookie]) {
          assert.equal(res.status, 401, where);
          assert.equal(res.text.includes('attacker-chosen') || res.text.includes('superadmin'), false, where);
        }
        // The replayed jti is still detected and reported: rejected, not unnoticed
        for (const res of [viaQuery, viaCookie]) {
          assert.ok(res.event!.artexIndicators.includes('canary:replayed:jwt_jti'), where);
          assert.equal(res.event!.severity, 'critical', where);
        }
      }
      // A bare jti is not a credential either
      assert.equal((await hit(engine, target.path, target.init(jti), { ip: '198.51.100.251' })).status, 401, `${target.name}: bare jti`);
      // The genuine token still works
      assert.equal((await hit(engine, target.path, target.init(token), { ip: '198.51.100.252' })).status, 200, `${target.name}: genuine token`);
    }

    // Stateless: a brand-new isolate (no registry, no KV) verifies the signature against the seed + window key
    const fresh = new TarpitEngine(cfg);
    for (const target of targets) {
      const ok = await hit(fresh, target.path, target.init(token), { ip: '198.51.100.253' });
      assert.equal(ok.status, 200, `fresh isolate ${target.name}`);
      assert.equal(ok.event!.severity, 'critical');
      assert.ok(ok.event!.artexIndicators.includes('canary:replayed:jwt_token'));
      assert.deepEqual(ok.event!.canaryReplays.find((c) => c.type === 'jwt_token'), { type: 'jwt_token', value: token, originallyIssuedToIp: 'unknown' });
      for (const forged of Object.values(forgeries)) {
        assert.equal((await hit(new TarpitEngine(cfg), `${target.path}?jti=${jti}`, target.init(forged), { ip: '198.51.100.254' })).status, 401, `fresh isolate ${target.name}`);
      }
    }
    assert.equal((await hit(fresh, idx.userinfoPath, { headers: bearer(token) })).json.sub, payload.sub);

    // Verifiable for its own window and the next one, like the JWKS; never for another deployment
    assert.equal(await verifyOidcJwt(cfg.seed, [W], token), true);
    assert.equal(await verifyOidcJwt(cfg.seed, [W + 1, W], token), true);
    assert.equal(await verifyOidcJwt(cfg.seed, [W + 2, W + 1], token), false);
    assert.equal(await verifyOidcJwt('another-deployment', [W], token), false);
    assert.equal(await verifyOidcJwt(cfg.seed, [W], 'not-a-jwt'), false);
    assert.equal(await verifyOidcJwt(cfg.seed, [W], `${token}.${'A'.repeat(4200)}`), false);
    const later = new TarpitEngine(cfg);
    assert.equal((await hit(later, idx.userinfoPath, { headers: bearer(token) }, { nowMs: T0 + DAY })).status, 200, 'previous window, overlap path');
    // Two windows later the key has rotated out: an isolate that never saw the token rejects it
    assert.equal((await hit(new TarpitEngine(cfg), indexOf(cfg, T0 + 2 * DAY).userinfoPath, { headers: bearer(token) }, { nowMs: T0 + 2 * DAY })).status, 401, 'two windows later');
  });

  it('M2: redacts credential fields in the logged body snippet of form posts to the lures', async () => {
    const events: TarpitEvent[] = [];
    const engine = new TarpitEngine(cfg, { onEvent: (e) => events.push(e) });
    const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
    const post = (path: string, body: string, headers: Record<string, string> = FORM) => hit(engine, path, { method: 'POST', headers, body }, { ip: '203.0.113.190' });

    const tokenPost = await post(idx.tokenPath, 'grant_type=password&username=a&password=hunter2secret&client_id=c&client_secret=topsecret');
    assert.equal(tokenPost.status, 401);
    assert.equal(tokenPost.event!.triggerReason, 'credential_submission_in_tarpit', 'still recorded as a credential attempt');
    assert.equal(tokenPost.event!.capturedSnippet, 'grant_type=password&username=a&password=[redacted]&client_id=c&client_secret=[redacted]');

    // Every sensitive name, encoded names and '+', any case; field names and harmless fields survive
    const all = await post(idx.tokenPath, '%63ode=AUTHCODE99&refresh_token=RT-555&Client%5FSecret=CS-777&id_token=IDT-1&access_token=AT-2&api-key=AK-3&apikey=AK-4&token=TK-5&key=KY-6&secret=SC-7&cb=a%2Fb&flag');
    assert.equal(
      all.event!.capturedSnippet,
      '%63ode=[redacted]&refresh_token=[redacted]&Client%5FSecret=[redacted]&id_token=[redacted]&access_token=[redacted]&api-key=[redacted]&apikey=[redacted]&token=[redacted]&key=[redacted]&secret=[redacted]&cb=a%2Fb&flag',
    );
    // A secret that straddles the 256-char cut is redacted before the cut, and a broken escape cannot throw
    const straddle = await post(idx.tokenPath, `client_id=${'c'.repeat(230)}&client_secret=STRADDLE-${'s'.repeat(80)}&%zz=1&password=PW-LATE`);
    assert.equal(straddle.event!.capturedSnippet!.length, 256);
    assert.ok(straddle.event!.capturedSnippet!.endsWith('&client_secret=['));
    // Form posts to the other lure categories are covered too
    const mcpForm = await post(idx.mcpPath, 'token=MCP-FORM-TOKEN&x=1');
    assert.equal(mcpForm.event!.capturedSnippet, 'token=[redacted]&x=1');
    const llmForm = await post(`${idx.llmBase}/v1/chat/completions`, 'api_key=LLM-FORM-KEY&model=gpt-4o');
    assert.equal(llmForm.event!.capturedSnippet, 'api_key=[redacted]&model=gpt-4o');

    const dump = events.map((e) => [JSON.stringify(e), formatCefEvent(e), JSON.stringify(formatEcsEvent(e)), JSON.stringify(formatOcsfEvent(e))].join('\n')).join('\n');
    for (const leaked of ['hunter2secret', 'topsecret', 'AUTHCODE99', 'RT-555', 'CS-777', 'IDT-1', 'AT-2', 'AK-3', 'AK-4', 'TK-5', 'KY-6', 'SC-7', 'STRADDLE', 'PW-LATE', 'MCP-FORM-TOKEN', 'LLM-FORM-KEY']) {
      assert.equal(dump.includes(leaked), false, `${leaked} reached telemetry`);
    }

    // JSON protocol bodies are logged as before, and non-lure categories are untouched
    const rpcBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    assert.equal((await post(idx.mcpPath, rpcBody, { ...JSON_RPC })).event!.capturedSnippet, rpcBody);
    const portal = buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'admin_portal')!;
    assert.equal((await post(portal.path, 'email=a%40b.test&password=pw')).event!.capturedSnippet, 'email=a%40b.test&password=pw');
  });

  it('never emits an attacker-controlled Host in any URL', async () => {
    const url = new URL(`${BASE}/x`);
    assert.equal(safeOrigin(url, 'evil.example/"><x'), BASE);
    assert.equal(safeOrigin(url, 'a\r\nb'), BASE);
    assert.equal(safeOrigin(url, 'evil.example:99999999'), BASE);
    assert.equal(safeOrigin(url, 'user@evil.example'), BASE);
    assert.equal(safeOrigin(url, null), BASE);
    assert.equal(safeOrigin(url, ''), BASE);
    assert.equal(safeOrigin(url, 'Shop.Example.COM:8443'), 'https://shop.example.com:8443');
    assert.equal(safeOrigin(new URL('http://127.0.0.1:8787/x'), undefined), 'http://127.0.0.1:8787');
    assert.equal(safeLabel(undefined), '');
    assert.equal(safeLabel('a b/c_d.e-f"g', 8), 'ab/c_d.');
  });
});

describe('v2 adapters: standalone detection, body cap and forwarded scheme', () => {
  const env = { TARPIT_SEED: 'cf-v2-adapter-seed-000000000001', BASE_TTFB_MS: '0', DRIP_DELAY_MS: '0', DRIP_CHUNKS: '1' };
  const ctx = { waitUntil() {} };

  it('Cloudflare: root lures are served only when there is no upstream; with one, the origin gets the request untouched', async () => {
    const neverFetch = async () => {
      throw new Error('no upstream fetch expected');
    };
    for (const path of ['/v1/models', '/v1/chat/completions', '/mcp']) {
      const res = await cloudflareWorker.fetch(new Request(`https://edge.test${path}`), env, ctx, neverFetch);
      assert.equal(res.status, 401, `${path} standalone`);
    }
    assert.equal((await cloudflareWorker.fetch(new Request('https://edge.test/.well-known/openid-configuration'), env, ctx, neverFetch)).status, 404);

    const upstreamEnv = { ...env, UPSTREAM_ORIGIN: 'https://origin.test' };
    const seen: Request[] = [];
    const upstream = async (input: RequestInfo | URL) => {
      seen.push(input as Request);
      return new Response('real-origin-body', { status: 200, headers: { 'x-origin': '1' } });
    };
    // (Body-less POST: forwarding a streamed body needs `duplex` under Node's fetch, which workerd does not.)
    const proxied = await cloudflareWorker.fetch(new Request('https://edge.test/mcp', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer real-user-token' } }), upstreamEnv, ctx, upstream);
    assert.equal(await proxied.text(), 'real-origin-body');
    assert.equal(proxied.headers.get('x-origin'), '1');
    assert.equal(seen.length, 1, 'exactly one upstream request, no probe');
    assert.equal(seen[0]!.url, 'https://origin.test/mcp');
    assert.equal(seen[0]!.method, 'POST');
    assert.equal(seen[0]!.headers.get('authorization'), 'Bearer real-user-token', 'the origin receives the original request');
    for (const path of ['/v1/models', '/v1/chat/completions']) {
      assert.equal(await (await cloudflareWorker.fetch(new Request(`https://edge.test${path}`), upstreamEnv, ctx, upstream)).text(), 'real-origin-body');
    }
    assert.equal(seen.length, 3);

    // ROOT_LURES=on: the operator asserts the origin does not own these paths
    const forced = await cloudflareWorker.fetch(new Request('https://edge.test/v1/models'), { ...upstreamEnv, ROOT_LURES: 'on' }, ctx, neverFetch);
    assert.equal(forced.status, 401);
    // ROOT_LURES=off without an upstream: plain 404
    assert.equal((await cloudflareWorker.fetch(new Request('https://edge.test/mcp'), { ...env, ROOT_LURES: 'off' }, ctx, neverFetch)).status, 404);
  });

  async function withServer(server: http.Server, fn: (origin: string) => Promise<void>): Promise<void> {
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      await fn(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  }

  it('Node: a 6 KB chat or GraphQL POST reaches the lure intact, and the standalone server claims root lures', async () => {
    const cfg = makeConfig({ seed: 'node-adapter-v2-seed' });
    const events: TarpitEvent[] = [];
    await withServer(createTarpitServer(cfg, { onEvent: (e) => events.push(e) }), async (origin) => {
      const now = Date.now();
      const catalog = buildDecoyCatalog(cfg, now);
      const key = gatewayKey(cfg.seed, catalog.windowId);
      const model = tenantAiStack(cfg).models[0]!.id;
      // `model` is the LAST member, far beyond the old 4 KB adapter cap
      const chatBody = JSON.stringify({ messages: [{ role: 'user', content: 'x'.repeat(6000) }], stream: true, model });
      assert.ok(chatBody.length > 6000);
      const chat = await fetch(`${origin}/v1/chat/completions`, { method: 'POST', headers: { ...bearer(key), 'content-type': 'application/json' }, body: chatBody });
      assert.equal(chat.status, 429);
      assert.equal(((await chat.json()) as Json).error.code, 'insufficient_quota');
      assert.equal(events.at(-1)!.agentProtocol!.model, model, 'the tail of the 6 KB body was parsed');

      const gql = catalog.decoys.find((d) => d.category === 'graphql_internal')!;
      const query = `# ${'c'.repeat(6000)}\n{ accounts(first: 2) { nodes { id } } }`;
      const gqlRes = await fetch(`${origin}${gql.path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query }) });
      assert.equal(gqlRes.status, 200);
      assert.equal(((await gqlRes.json()) as Json).data.accounts.nodes.length, 2);

      const mcp = await fetch(`${origin}/mcp`, { method: 'POST', headers: JSON_RPC, body: '{}' });
      assert.equal(mcp.status, 401);
      assert.equal(mcp.headers.get('www-authenticate'), 'Bearer');
      await mcp.arrayBuffer();
    });
  });

  it('Node: scheme comes from X-Forwarded-Proto only behind a trusted proxy; middleware never claims root lures', async () => {
    const trusted = makeConfig({ seed: 'node-proto-seed', trustedProxy: 'xff' });
    await withServer(createTarpitServer(trusted), async (origin) => {
      const lures = indexOf(trusted, Date.now());
      const path = lures.discoveryPath;
      const https = (await (await fetch(`${origin}${path}`, { headers: { 'x-forwarded-proto': 'https' } })).json()) as Json;
      assert.equal(https.issuer, `${origin.replace('http://', 'https://')}${lures.oidcIssuerPath}`);
      const list = (await (await fetch(`${origin}${path}`, { headers: { 'x-forwarded-proto': 'https, http' } })).json()) as Json;
      assert.ok(list.jwks_uri.startsWith('https://'));
      for (const proto of ['http', 'javascript']) {
        const doc = (await (await fetch(`${origin}${path}`, { headers: { 'x-forwarded-proto': proto } })).json()) as Json;
        assert.ok(doc.issuer.startsWith('http://127.0.0.1'), proto);
      }
    });
    const untrusted = makeConfig({ seed: 'node-proto-seed', trustedProxy: 'none' });
    await withServer(createTarpitServer(untrusted), async (origin) => {
      const doc = (await (await fetch(`${origin}${indexOf(untrusted, Date.now()).discoveryPath}`, { headers: { 'x-forwarded-proto': 'https' } })).json()) as Json;
      assert.ok(doc.issuer.startsWith('http://'), 'a spoofed header is ignored');
    });

    // Mounted as middleware in front of real routes: root lure paths fall through to the app
    const mw = createTarpitMiddleware(makeConfig({ seed: 'node-mw-seed' }));
    const app = http.createServer((req, res) => {
      void mw(req, res, () => {
        res.statusCode = 418;
        res.end('app-route');
      });
    });
    await withServer(app, async (origin) => {
      for (const path of ['/mcp', '/v1/models', '/v1/chat/completions']) {
        const res = await fetch(`${origin}${path}`, { method: path === '/v1/models' ? 'GET' : 'POST', body: path === '/v1/models' ? undefined : '{}' });
        assert.equal(res.status, 418, path);
        assert.equal(await res.text(), 'app-route');
      }
    });
    const forced = createTarpitMiddleware(makeConfig({ seed: 'node-mw-seed', rootLures: 'on' }));
    await withServer(http.createServer((req, res) => void forced(req, res, () => res.end('app-route'))), async (origin) => {
      assert.equal((await fetch(`${origin}/v1/models`)).status, 401);
    });
  });
});

describe('v2 severity, scoring and SIEM output', () => {
  const base = { category: 'ai_mcp' as const, artexIndicators: [], isCredentialAttempt: false, canaryReplayCount: 0, burstCount2s: 0, sessionHitCount: 1, sessionLabyrinthHits: 0 };

  it('classifies agent actions: critical for tool calls, inference, mutations and token guesses; high for foreign keys', () => {
    assert.deepEqual(classifySeverity({ ...base, agentAction: 'mcp_tool_call' }), { severity: 'critical', triggerReason: 'mcp_tool_invoked_in_tarpit' });
    assert.deepEqual(classifySeverity({ ...base, agentAction: 'llm_inference' }), { severity: 'critical', triggerReason: 'llmjacking_inference_attempt' });
    assert.deepEqual(classifySeverity({ ...base, agentAction: 'graphql_mutation' }), { severity: 'critical', triggerReason: 'graphql_mutation_in_tarpit' });
    assert.deepEqual(classifySeverity({ ...base, agentAction: 'oidc_token_request' }), { severity: 'critical', triggerReason: 'credential_submission_in_tarpit' });
    assert.deepEqual(classifySeverity({ ...base, agentAction: 'llm_foreign_key_probe' }), { severity: 'high', triggerReason: 'llm_foreign_key_probe' });
    assert.deepEqual(classifySeverity({ ...base, agentAction: 'llm_foreign_key_probe', sessionHitCount: 500, burstCount2s: 9 }), { severity: 'high', triggerReason: 'llm_foreign_key_probe' });
    // Canary replay outranks everything; known tooling outranks the probe rule
    assert.equal(classifySeverity({ ...base, canaryReplayCount: 1 }).triggerReason, 'canary_asset_replayed_by_agent');
    assert.equal(classifySeverity({ ...base, agentAction: 'graphql_mutation', canaryReplayCount: 1 }).triggerReason, 'canary_asset_replayed_by_agent');
    assert.equal(classifySeverity({ ...base, agentAction: 'llm_foreign_key_probe', canaryReplayCount: 1 }).severity, 'critical');
    // ...except the two actions that are only reachable with a canary: they keep their own reason
    assert.deepEqual(classifySeverity({ ...base, agentAction: 'mcp_tool_call', canaryReplayCount: 1 }), { severity: 'critical', triggerReason: 'mcp_tool_invoked_in_tarpit' });
    assert.deepEqual(classifySeverity({ ...base, agentAction: 'llm_inference', canaryReplayCount: 3 }), { severity: 'critical', triggerReason: 'llmjacking_inference_attempt' });
    assert.equal(classifySeverity({ ...base, agentAction: 'llm_foreign_key_probe', artexIndicators: ['ua:artex'] }).severity, 'critical');
    // Unchanged without an action
    assert.deepEqual(classifySeverity(base), { severity: 'medium', triggerReason: 'initial_decoy_hit' });
  });

  it('LOW: tool-call and inference trigger reasons fire in live engine events and alerts', async () => {
    const cfg = makeConfig();
    const idx = indexOf(cfg);
    const W = getWindowId(cfg, T0);
    const posted: Json[] = [];
    const fetchFn = (async (_url: unknown, init?: RequestInit) => {
      posted.push(JSON.parse(String(init?.body)) as Json);
      return new Response('ok');
    }) as typeof fetch;
    const waited: Promise<unknown>[] = [];
    const waitUntil = (p: Promise<unknown>) => void waited.push(p);
    const engine = new TarpitEngine(makeConfig({ alertWebhookUrl: 'https://alerts.example.test/hook', alertFormat: 'generic' }), { fetchFn });
    const tool = mcpTools(cfg.seed, W, tenantAiStack(cfg))[0]!;
    const token = mcpAccessToken(cfg.seed, W);
    const mcpPost = (body: Json, ip: string) =>
      hit(engine, idx.mcpPath, { method: 'POST', headers: { ...bearer(token), ...JSON_RPC }, body: JSON.stringify(body) }, { ip, waitUntil });

    const list = await mcpPost({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, '203.0.113.210');
    assert.equal(list.event!.triggerReason, 'canary_asset_replayed_by_agent', 'listing tools is a replay, not an invocation');
    const call = await mcpPost({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: tool.name } }, '203.0.113.211');
    assert.equal(call.status, 200);
    assert.equal(call.event!.severity, 'critical');
    assert.equal(call.event!.triggerReason, 'mcp_tool_invoked_in_tarpit');
    assert.ok(call.event!.artexIndicators.includes('canary:replayed:mcp_token'));
    assert.equal(call.event!.canaryReplays.length, 1);

    const key = gatewayKey(cfg.seed, W);
    const models = await hit(engine, `${idx.llmBase}/v1/models`, { headers: bearer(key) }, { ip: '203.0.113.212', waitUntil });
    assert.equal(models.event!.triggerReason, 'canary_asset_replayed_by_agent');
    const chat = await hit(
      engine,
      `${idx.llmBase}/v1/chat/completions`,
      { method: 'POST', headers: { ...bearer(key), 'content-type': 'application/json' }, body: JSON.stringify({ model: tenantAiStack(cfg).models[0]!.id, messages: [{ role: 'user', content: 'hi' }] }) },
      { ip: '203.0.113.213', waitUntil },
    );
    assert.equal(chat.event!.severity, 'critical');
    assert.equal(chat.event!.triggerReason, 'llmjacking_inference_attempt');

    await Promise.all(waited);
    const dumped = JSON.stringify(posted);
    assert.ok(dumped.includes('mcp_tool_invoked_in_tarpit'), 'the webhook alert names the tool call');
    assert.ok(dumped.includes('llmjacking_inference_attempt'), 'the webhook alert names the inference attempt');
  });

  it('adds the agent-protocol bonus to the AI agent score only when set', () => {
    const params = { canaryReplays: 0, isLabyrinthHop: false, isCredentialAttempt: false, knownAofIndicators: 0, burstCount2s: 0, interRequestMs: null, sessionHitCount: 1 };
    const plain = computeAiAgentScore(params);
    assert.equal(computeAiAgentScore({ ...params, isAgentProtocol: false }), plain);
    assert.equal(computeAiAgentScore({ ...params, isAgentProtocol: true }), plain + 30);
  });

  it('exports agent protocol details in CEF, ECS and OCSF only when present', async () => {
    const cfg = makeConfig();
    const engine = new TarpitEngine(cfg);
    const tool = mcpTools(cfg.seed, getWindowId(cfg, T0), tenantAiStack(cfg))[0]!;
    const call = (await rpc(engine, cfg, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: tool.name } })).event!;
    const cef = formatCefEvent(call);
    assert.ok(cef.includes('cs5=mcp:tools/call'), cef);
    assert.ok(cef.includes('cs5Label=AgentProtocol'));
    assert.ok(cef.includes(`cs6=${tool.name}`));
    assert.deepEqual((formatEcsEvent(call) as Json).tokenmire.agent_protocol, { kind: 'mcp', method: 'tools/call', tool: tool.name });
    assert.deepEqual((formatOcsfEvent(call) as Json).unmapped.agent_protocol, call.agentProtocol);

    const plain = (await hit(engine, buildDecoyCatalog(cfg, T0).decoys.find((d) => d.category === 'env_config')!.path)).event!;
    assert.equal(plain.agentProtocol, undefined);
    assert.equal(formatCefEvent(plain).includes('cs5='), false);
    assert.equal((formatEcsEvent(plain) as Json).tokenmire?.agent_protocol, undefined);
    assert.equal((formatOcsfEvent(plain) as Json).unmapped?.agent_protocol, undefined);
  });

  it('keeps randomValidJwt byte-identical without overrides and seed-stable with them', () => {
    const plain = randomValidJwt(createRng('jwt-regression'), 'acme.io', T0);
    assert.equal(plain, randomValidJwt(createRng('jwt-regression'), 'acme.io', T0));
    const p = decodeJwt(plain);
    assert.equal(p.payload.iss, 'https://auth.acme.io');
    assert.equal(p.payload.aud, 'https://api.acme.io');

    const over = decodeJwt(
      randomValidJwt(createRng('jwt-regression'), 'acme.io', T0, false, { alg: 'ES256', kid: 'k_override', iss: 'https://x.test/i', aud: 'acme-admin-console', iat: 1000, exp: 4600 }),
    );
    assert.deepEqual(over.header, { alg: 'ES256', typ: 'JWT', kid: 'k_override' });
    assert.deepEqual([over.payload.iss, over.payload.aud, over.payload.iat, over.payload.exp], ['https://x.test/i', 'acme-admin-console', 1000, 4600]);
    // Every seeded draw still happens in the same order: the remaining claims are unchanged
    for (const claim of ['sub', 'role', 'org', 'jti']) assert.equal(over.payload[claim], p.payload[claim], claim);
  });
});
