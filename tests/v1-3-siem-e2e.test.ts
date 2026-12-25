/**
 * v1.3 SIEM / alerting end-to-end: a live createTarpitServer on 127.0.0.1:0 pushes real HTTP requests to local
 * collectors (Splunk HEC / ECS, OCSF, CEF, Slack, Discord, PagerDuty), and its pull STIX 2.1 bundle is checked
 * for full referential integrity after a multi-surface attack. BYO honey credentials are configured everywhere
 * and must never appear raw in any outbound payload.
 */
import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createTarpitServer } from '../src/adapters/node.ts';
import { mcpAccessToken } from '../src/core/ai-canaries.ts';
import { getWindowAkiaPool } from '../src/core/hmac-canaries.ts';
import { k8sServiceAccountToken } from '../src/core/k8s-lure.ts';
import { lureIndexFor } from '../src/core/lure-paths.ts';
import { buildDecoyCatalog, getWindowId, makeLabyrinthHopUrl } from '../src/core/path-generator.ts';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { TarpitConfig } from '../src/core/types.ts';

const SEED = 'v1-3-siem-e2e-seed-0123456789abcdef';
const BROWSER_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
const TECHNIQUE_RE = /^T\d{4}(\.\d{3})?$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** BYO honey values built at runtime (base32 alphabet, deterministic) so no secret-shaped literal is committed. */
function honeyValues(): { accessKeyId: string; secretAccessKey: string } {
  const b32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const alnum = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let id = 'AKIA';
  for (let i = 0; i < 16; i++) id += b32[(i * 7 + 3) % 32];
  let secret = '';
  for (let i = 0; i < 40; i++) secret += alnum[(i * 11 + 5) % alnum.length];
  return { accessKeyId: id, secretAccessKey: secret };
}
const HONEY = honeyValues();

function makeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  return {
    ...DEFAULT_CONFIG,
    seed: SEED,
    organizationHint: 'acme',
    baseTtfbMs: 0,
    dripDelayMs: 0,
    dripChunks: 1,
    epochRefreshCooldownMin: 0,
    trustedProxy: 'xff',
    trustedProxyHops: 1,
    honeyAwsAccessKeyId: HONEY.accessKeyId,
    honeyAwsSecretAccessKey: HONEY.secretAccessKey,
    ...overrides,
  };
}

interface Captured {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

interface Collector {
  url: (path: string) => string;
  received: Captured[];
  waitFor: (count: number, timeoutMs?: number) => Promise<Captured[]>;
  close: () => Promise<void>;
}

/** A real HTTP collector bound to 127.0.0.1:0 that records every request it receives. */
async function startCollector(): Promise<Collector> {
  const received: Captured[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      received.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"text":"Success","code":0}');
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    url: (path) => `http://127.0.0.1:${port}${path}`,
    received,
    async waitFor(count, timeoutMs = 5000) {
      const deadline = Date.now() + timeoutMs;
      while (received.length < count && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
      assert.ok(received.length >= count, `collector expected ${count} requests, got ${received.length}`);
      return received.slice(0, count);
    },
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

interface Tarpit {
  origin: string;
  close: () => Promise<void>;
}

async function startTarpit(cfg: TarpitConfig): Promise<Tarpit> {
  const server = createTarpitServer(cfg);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

async function send(origin: string, path: string, ip: string, init: RequestInit = {}): Promise<{ status: number; text: string }> {
  const headers = new Headers(init.headers);
  headers.set('x-forwarded-for', ip);
  if (!headers.has('user-agent')) headers.set('user-agent', BROWSER_UA);
  const res = await fetch(`${origin}${path}`, { ...init, headers });
  return { status: res.status, text: await res.text() };
}

/** Throws if any raw BYO honey value appears anywhere in the text (or its JSON-escaped form). */
function assertNoHoneyLeak(text: string, where: string): void {
  for (const v of [HONEY.accessKeyId, HONEY.secretAccessKey]) {
    assert.equal(text.includes(v), false, `raw BYO honey value leaked into ${where}`);
  }
}

/** First non-labyrinth catalog decoy of a category, for the live window. */
function decoyPath(cfg: TarpitConfig, category: string): string {
  const d = buildDecoyCatalog(cfg, Date.now(), 0).decoys.find((x) => x.category === category);
  assert.ok(d, `no ${category} decoy`);
  return d.path;
}

/** A labyrinth hop that is not auth-gated (no /secrets/ or /credentials/ segment), so it answers 200. */
function openHop(cfg: TarpitConfig): string {
  for (let i = 0; i < 5000; i++) {
    const hop = makeLabyrinthHopUrl(cfg, `siem-e2e:${i}`, 1);
    const p = `${new URL(hop, 'http://x').pathname.toLowerCase()}/`;
    if (!p.includes('/secrets/') && !p.includes('/credentials/')) return hop;
  }
  throw new Error('no open hop found');
}

/**
 * Drives one attacker IP through medium -> high -> critical: a decoy, a labyrinth hop, then the same decoy
 * replaying the BYO honey AWS pair (header, query and Basic auth) so every outbound path sees the raw values.
 */
async function escalate(origin: string, cfg: TarpitConfig, ip: string): Promise<void> {
  const env = decoyPath(cfg, 'env_config');
  assert.equal((await send(origin, env, ip)).status, 200);
  const hop = await send(origin, openHop(cfg), ip);
  assert.ok(hop.status === 200, `hop status ${hop.status}`);
  const basic = Buffer.from(`${HONEY.accessKeyId}:${HONEY.secretAccessKey}`).toString('base64');
  await send(origin, `${env}?aws_access_key_id=${HONEY.accessKeyId}&secret=${encodeURIComponent(HONEY.secretAccessKey)}`, ip, {
    headers: { 'x-api-key': HONEY.accessKeyId, authorization: `Basic ${basic}` },
  });
}

const cleanups: Array<() => Promise<void>> = [];
after(async () => {
  for (const c of cleanups.reverse()) await c();
});

async function siemScenario(format: 'ecs' | 'ocsf' | 'cef', token: string): Promise<Captured[]> {
  const collector = await startCollector();
  cleanups.push(collector.close);
  const cfg = makeConfig({ siemPushUrl: collector.url('/services/collector/event'), siemPushToken: token, siemPushFormat: format });
  const tarpit = await startTarpit(cfg);
  cleanups.push(tarpit.close);
  await escalate(tarpit.origin, cfg, '198.51.100.40');
  const pushes = await collector.waitFor(3);
  for (const p of pushes) {
    assert.equal(p.method, 'POST');
    assert.equal(p.url, '/services/collector/event');
    assertNoHoneyLeak(p.body, `${format} SIEM push`);
    assertNoHoneyLeak(JSON.stringify(p.headers), `${format} SIEM push headers`);
  }
  return pushes;
}

describe('v1.3 SIEM E2E: push forwarding to real local collectors', () => {
  it('Splunk HEC: Authorization: Splunk <token>, valid JSON, strict ECS 8.11 schema', async () => {
    const pushes = await siemScenario('ecs', 'Splunk hec-test-token-123');
    for (const p of pushes) {
      assert.equal(p.headers.authorization, 'Splunk hec-test-token-123');
      assert.match(String(p.headers['content-type']), /^application\/json/);
      const doc = JSON.parse(p.body) as {
        '@timestamp': string;
        ecs: { version: string };
        source: { ip: string };
        http: { request: { method: string } };
        threat: { framework: string; technique: { id: string[] }; tactic: { name: string[] } };
      };
      assert.match(doc['@timestamp'], /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$/);
      assert.equal(new Date(doc['@timestamp']).toISOString(), doc['@timestamp'], 'ISO-8601 round trip');
      assert.equal(doc.ecs.version, '8.11.0');
      assert.equal(doc.source.ip, '198.51.100.40');
      assert.equal(doc.http.request.method, 'GET');
      assert.equal(doc.threat.framework, 'MITRE ATT&CK');
      assert.ok(Array.isArray(doc.threat.technique.id) && doc.threat.technique.id.length > 0);
      for (const id of doc.threat.technique.id) assert.match(id, TECHNIQUE_RE);
      assert.ok(doc.threat.tactic.name.length > 0 && doc.threat.tactic.name.every((n) => typeof n === 'string' && n.length > 0));
    }
  });

  it('OCSF v1.3 / AWS Security Lake: Detection Finding 2004, severity, versions, attacks, src_endpoint', async () => {
    const pushes = await siemScenario('ocsf', 'ocsf-bearer-token-456');
    const severities = new Set<number>();
    for (const p of pushes) {
      assert.equal(p.headers.authorization, 'Bearer ocsf-bearer-token-456');
      const doc = JSON.parse(p.body) as {
        class_uid: number;
        category_uid: number;
        severity_id: number;
        metadata: { version: string; product: { version: string } };
        finding_info: { attacks: Array<{ technique: { uid: string }; sub_technique?: { uid: string }; tactic: { name: string } }> };
        evidences: Array<{ src_endpoint?: { ip: string } }>;
      };
      assert.equal(doc.class_uid, 2004);
      assert.equal(doc.category_uid, 2);
      assert.ok(Number.isInteger(doc.severity_id) && doc.severity_id >= 1 && doc.severity_id <= 6, String(doc.severity_id));
      severities.add(doc.severity_id);
      assert.equal(doc.metadata.version, '1.3.0');
      assert.equal(doc.metadata.product.version, '1.3.0');
      assert.ok(doc.finding_info.attacks.length > 0);
      for (const a of doc.finding_info.attacks) {
        assert.match(a.technique.uid, TECHNIQUE_RE);
        if (a.sub_technique) assert.match(a.sub_technique.uid, TECHNIQUE_RE);
        assert.ok(a.tactic.name.length > 0);
      }
      assert.equal(doc.evidences[0]!.src_endpoint!.ip, '198.51.100.40');
    }
    assert.deepEqual([...severities].sort(), [3, 4, 5], 'medium -> high -> critical map to OCSF 3 / 4 / 5');
  });

  it('CEF: product header, cs4 MitreAttack, zero raw honey secrets', async () => {
    const pushes = await siemScenario('cef', 'cef-token-789');
    for (const p of pushes) {
      assert.match(String(p.headers['content-type']), /^text\/plain/);
      // Established CEF contract since v1.0: device vendor TokenMire, device product TarpitEngine
      assert.ok(p.body.startsWith('CEF:0|TokenMire|TarpitEngine|1.3.0|'), p.body.slice(0, 80));
      const cs4 = p.body.match(/(?:^| )cs4=(\S+) cs4Label=MitreAttack(?: |$)/);
      assert.ok(cs4, 'cs4 / cs4Label=MitreAttack present');
      for (const id of cs4[1]!.split(',')) assert.match(id, TECHNIQUE_RE);
      assert.match(p.body, /\|src=198\.51\.100\.40 /);
    }
    // Pushes are independent HTTP requests, so compare severities as a set rather than by arrival order
    assert.deepEqual(pushes.map((p) => p.body.split('|')[6]).sort(), ['4', '7', '9'], 'medium / high / critical CEF severities');
  });
});

describe('v1.3 SIEM E2E: alert webhooks on medium -> high -> critical escalation', () => {
  async function alertScenario(format: 'slack' | 'discord' | 'pagerduty', extra: Partial<TarpitConfig> = {}): Promise<Array<Record<string, unknown>>> {
    const collector = await startCollector();
    cleanups.push(collector.close);
    const cfg = makeConfig({ alertWebhookUrl: collector.url(`/hook/${format}`), alertFormat: format, alertCooldownSec: 3600, ...extra });
    const tarpit = await startTarpit(cfg);
    cleanups.push(tarpit.close);
    await escalate(tarpit.origin, cfg, '203.0.113.50');
    const posts = await collector.waitFor(3);
    // Escalation bypasses the (1 h) cooldown exactly three times, and then stays quiet
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(collector.received.length, 3, 'one alert per severity step, no more');
    return posts.map((p) => {
      assert.equal(p.method, 'POST');
      assert.equal(p.url, `/hook/${format}`);
      assert.match(String(p.headers['content-type']), /^application\/json/);
      assertNoHoneyLeak(p.body, `${format} webhook`);
      return JSON.parse(p.body) as Record<string, unknown>;
    });
  }

  it('Slack Block Kit: header + section blocks, severity escalates', async () => {
    const payloads = await alertScenario('slack');
    const headers: string[] = [];
    for (const p of payloads) {
      assert.equal(typeof p.text, 'string');
      const blocks = p.blocks as Array<{ type: string; text?: { type: string; text: string }; fields?: Array<{ type: string; text: string }> }>;
      assert.ok(Array.isArray(blocks));
      assert.deepEqual(blocks.map((b) => b.type), ['header', 'section', 'context']);
      assert.equal(blocks[0]!.text!.type, 'plain_text');
      assert.ok(blocks[0]!.text!.text.length <= 150);
      assert.ok(blocks[1]!.fields!.every((f) => f.type === 'mrkdwn'));
      headers.push(blocks[0]!.text!.text);
    }
    assert.deepEqual(headers.map((h) => h.match(/\[(MEDIUM|HIGH|CRITICAL)\]/)?.[1]).sort(), ['CRITICAL', 'HIGH', 'MEDIUM']);
  });

  it('Discord Embeds: embeds[] with title, color, ISO timestamp, fields; mentions disabled', async () => {
    const payloads = await alertScenario('discord');
    const colors: number[] = [];
    for (const p of payloads) {
      assert.deepEqual(p.allowed_mentions, { parse: [] });
      const embeds = p.embeds as Array<{ title: string; color: number; timestamp: string; fields: Array<{ name: string; value: string; inline: boolean }> }>;
      assert.ok(Array.isArray(embeds) && embeds.length === 1);
      const e = embeds[0]!;
      assert.ok(e.title.length > 0 && e.title.length <= 256);
      assert.ok(Number.isInteger(e.color));
      assert.equal(new Date(e.timestamp).toISOString(), e.timestamp);
      assert.ok(e.fields.length > 0 && e.fields.every((f) => f.name && f.value && typeof f.inline === 'boolean'));
      colors.push(e.color);
    }
    assert.deepEqual(colors.sort((a, b) => a - b), [0x2563eb, 0xdc2626, 0xf59e0b].sort((a, b) => a - b), 'blue / amber / red');
  });

  it('PagerDuty Events v2: routing_key, event_action=trigger, payload.severity escalates', async () => {
    const routingKey = ['e2e', 'routing', String(SEED.length)].join('-');
    const payloads = await alertScenario('pagerduty', { pagerDutyRoutingKey: routingKey });
    const severities: string[] = [];
    for (const p of payloads) {
      assert.equal(p.routing_key, routingKey);
      assert.equal(p.event_action, 'trigger');
      assert.match(String(p.dedup_key), /^tokenmire:203\.0\.113\.50:\d+$/);
      const payload = p.payload as { summary: string; severity: string; source: string; timestamp: string };
      assert.ok(payload.summary.length > 0 && payload.summary.length <= 1024);
      assert.equal(payload.source, 'tokenmire');
      assert.ok(['critical', 'error', 'warning', 'info'].includes(payload.severity));
      severities.push(payload.severity);
    }
    assert.deepEqual(severities.sort(), ['critical', 'error', 'warning']);
  });
});

describe('v1.3 SIEM E2E: strict STIX 2.1 bundle referential integrity', () => {
  it('after a decoy + MCP + S3 + K8s + canary-replay attack, /siem/stix is a fully consistent bundle', async () => {
    const dashboardToken = ['stix', 'e2e', 'dashboard', 'token'].join('-');
    const cfg = makeConfig({ dashboardToken });
    const tarpit = await startTarpit(cfg);
    cleanups.push(tarpit.close);
    const o = tarpit.origin;
    const windowId = getWindowId(cfg, Date.now());
    const live = lureIndexFor(cfg, windowId);
    assert.ok(live, 'AI lures enabled');
    const pool = await getWindowAkiaPool(SEED, windowId);

    const IPS = { decoy: '198.51.100.61', mcp: '198.51.100.62', s3: '2001:db8::63', k8s: '198.51.100.64', replay: '198.51.100.65', honey: '198.51.100.66' };

    // 1. Decoy
    assert.equal((await send(o, decoyPath(cfg, 'env_config'), IPS.decoy)).status, 200);
    // 2. MCP: initialize + tools/list + tools/call on the root /mcp lure
    const mcpHeaders = { authorization: `Bearer ${mcpAccessToken(SEED, windowId)}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
    const init = await send(o, '/mcp', IPS.mcp, { method: 'POST', headers: mcpHeaders, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'e2e', version: '1' } } }) });
    assert.equal(init.status, 200, init.text);
    const list = await send(o, '/mcp', IPS.mcp, { method: 'POST', headers: mcpHeaders, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) });
    const tools = (JSON.parse(list.text) as { result: { tools: Array<{ name: string }> } }).result.tools;
    assert.ok(tools.length > 0);
    await send(o, '/mcp', IPS.mcp, { method: 'POST', headers: mcpHeaders, body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: tools[0]!.name, arguments: {} } }) });
    // 3. S3 over IPv6: a pool AKIA in a SigV4 header (bad signature) is a canary replay too
    const s3 = await send(o, `${live.s3BasePath}/${live.s3Bucket}`, IPS.s3, {
      headers: { authorization: `AWS4-HMAC-SHA256 Credential=${pool[1]!.accessKeyId}/20261225/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=${'0'.repeat(64)}`, 'x-amz-date': '20261225T000000Z' },
    });
    assert.ok(s3.status === 403 || s3.status === 200, `s3 ${s3.status}`);
    // 4. K8s secrets with the window's service-account token
    const k8s = await send(o, `${live.k8sBasePath}/api/v1/namespaces/prod/secrets`, IPS.k8s, { headers: { authorization: `Bearer ${k8sServiceAccountToken(cfg, windowId)}` } });
    assert.equal(k8s.status, 200);
    // 5. Canary replay: a stateless HMAC AKIA presented on another decoy
    await send(o, decoyPath(cfg, 'admin_portal'), IPS.replay, { headers: { 'x-api-key': pool[4]!.accessKeyId } });
    // 6. BYO honey replay (must be scrubbed out of the bundle)
    await send(o, `${decoyPath(cfg, 'env_config')}?k=${HONEY.accessKeyId}`, IPS.honey, { headers: { 'x-api-key': HONEY.secretAccessKey } });

    const unauth = await fetch(`${o}/_tarpit/siem/stix`);
    assert.equal(unauth.status, 404, 'stealth without the token');
    await unauth.body?.cancel();
    const res = await fetch(`${o}/_tarpit/siem/stix`, { headers: { authorization: `Bearer ${dashboardToken}` } });
    assert.equal(res.status, 200);
    const raw = await res.text();
    assertNoHoneyLeak(raw, 'STIX bundle');
    const bundle = JSON.parse(raw) as { type: string; id: string; objects: Array<Record<string, unknown>> };

    assert.equal(bundle.type, 'bundle');
    assert.match(bundle.id, /^bundle--/);
    assert.match(bundle.id.slice('bundle--'.length), UUID_RE);
    assert.ok(Array.isArray(bundle.objects) && bundle.objects.length > 0);

    const ids = new Set<string>();
    for (const obj of bundle.objects) {
      const type = obj.type as string;
      const id = obj.id as string;
      assert.equal(obj.spec_version, '2.1', id);
      assert.match(type, /^[a-z][a-z0-9-]*$/);
      assert.ok(id.startsWith(`${type}--`), `${id} prefixed by its type`);
      assert.match(id.slice(type.length + 2), UUID_RE, id);
      assert.equal(ids.has(id), false, `duplicate id ${id}`);
      ids.add(id);
    }

    const byType = (t: string) => bundle.objects.filter((x) => x.type === t);
    const indicators = byType('indicator');
    const patterns = new Set<string>();
    for (const ind of indicators) {
      const pattern = ind.pattern as string;
      assert.equal(ind.pattern_type, 'stix');
      assert.match(pattern, /^\[(ipv4-addr:value = '(\d{1,3}\.){3}\d{1,3}'|ipv6-addr:value = '[0-9a-fA-F:]+')\]$/, pattern);
      patterns.add(pattern);
      if (ind.created_by_ref) assert.ok(ids.has(ind.created_by_ref as string), 'created_by_ref resolves');
    }
    for (const ip of Object.values(IPS)) {
      const expected = ip.includes(':') ? `[ipv6-addr:value = '${ip}']` : `[ipv4-addr:value = '${ip}']`;
      assert.ok(patterns.has(expected), `indicator for ${ip}`);
    }

    const relationships = byType('relationship');
    assert.ok(relationships.length >= indicators.length, 'every indicator indicates at least one technique');
    const objById = new Map(bundle.objects.map((x) => [x.id as string, x]));
    const related = new Set<string>();
    for (const rel of relationships) {
      const src = rel.source_ref as string;
      const tgt = rel.target_ref as string;
      assert.ok(objById.has(src), `source_ref ${src} resolves`);
      assert.ok(objById.has(tgt), `target_ref ${tgt} resolves`);
      assert.equal(rel.relationship_type, 'indicates');
      assert.equal(objById.get(src)!.type, 'indicator');
      assert.equal(objById.get(tgt)!.type, 'attack-pattern');
      related.add(src);
    }
    for (const ind of indicators) assert.ok(related.has(ind.id as string), `${ind.id as string} has a relationship`);

    const attackPatterns = byType('attack-pattern');
    assert.ok(attackPatterns.length >= 3);
    for (const ap of attackPatterns) {
      const refs = ap.external_references as Array<{ source_name: string; external_id: string }>;
      const mitre = refs.find((r) => r.source_name === 'mitre-attack');
      assert.ok(mitre, `${ap.id as string} has a mitre-attack reference`);
      assert.match(mitre.external_id, TECHNIQUE_RE);
    }
  });
});
