import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { CanaryType, DecoyCategory, KvNamespaceLike, TarpitConfig, TarpitEvent } from '../src/core/types.ts';
import { classifyMitre, MITRE_TACTIC_IDS, MITRE_TECHNIQUES, mitreOf, parentTechniqueId, techniqueUrl } from '../src/core/mitre.ts';
import type { MitreClassifierInput } from '../src/core/mitre.ts';
import {
  formatCefEvent,
  formatEcsEvent,
  formatIocBlocklist,
  formatOcsfEvent,
  formatStixBundle,
  MAX_IOC_TTL_SEC,
  parseIocQuery,
  PRODUCT_VERSION,
} from '../src/core/siem.ts';
import { buildJobLureResponse, JOB_MAX_AGE_SEC, JOB_TOKEN_PURPOSE, pollExportJob } from '../src/core/job-lure.ts';
import { signTimedToken } from '../src/core/hmac-canaries.ts';
import { buildDecoyCatalog, getWindowId, matchDecoyUrl } from '../src/core/path-generator.ts';
import { lureIndexFor, matchInfraPrefix } from '../src/core/lure-paths.ts';
import { generateDecoyPayload } from '../src/core/decoy-responses.ts';
import { k8sServiceAccountToken } from '../src/core/k8s-lure.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';
import { SessionAndAlertManager } from '../src/core/alerting.ts';

type Json = any; // eslint-disable-line @typescript-eslint/no-explicit-any

const BASE = 'https://app.example.com';
const T0 = Date.UTC(2026, 11, 24, 9, 0, 0);
const SEC = 1000;
const SEED = 'v1-2-phase5-mitre-jobs-seed-0123456789';
const TOKEN = 'soc-phase5-token-0123456789';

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
  gets = 0;
  puts = 0;
  async get(): Promise<string | null> {
    this.gets++;
    return null;
  }
  async put(): Promise<void> {
    this.puts++;
  }
}

interface Hit {
  status: number;
  text: string;
  headers: Headers;
  matched: boolean;
  event?: TarpitEvent;
}

async function hit(engine: TarpitEngine, target: string, init: RequestInit = {}, nowMs = T0, ip = '203.0.113.55'): Promise<Hit> {
  const pending: Array<Promise<unknown>> = [];
  const res = await engine.handle(new Request(new URL(target, BASE), init), { nowMs, remoteAddress: ip, waitUntil: (p) => pending.push(p) });
  const text = res.response ? await res.response.text() : '';
  await Promise.all(pending);
  return { status: res.response?.status ?? 0, text, headers: res.response?.headers ?? new Headers(), matched: res.matched, event: res.event };
}

const ids = (c: { mitreAttack: Array<{ id: string }> }) => c.mitreAttack.map((t) => t.id);
const replay = (type: CanaryType) => ({ type, value: `v-${type}`, originallyIssuedToIp: '198.51.100.1' });
const input = (o: Partial<MitreClassifierInput> & { category: DecoyCategory }): MitreClassifierInput => ({
  triggerReason: 'initial_decoy_hit',
  canaryReplays: [],
  agentProtocol: undefined,
  ...o,
});

describe('v1.2 Phase 5: MITRE ATT&CK / Engage classification table', () => {
  it('every mapped technique is a well-formed ATT&CK id with a known tactic, and T1087 is never mapped', () => {
    for (const [key, t] of Object.entries(MITRE_TECHNIQUES)) {
      assert.equal(key, t.id);
      assert.match(t.id, /^T\d{4}(\.\d{3})?$/);
      assert.ok(MITRE_TACTIC_IDS[t.tactic], `${t.id} tactic ${t.tactic}`);
      assert.match(MITRE_TACTIC_IDS[t.tactic]!, /^TA\d{4}$/);
      if (t.id.includes('.')) assert.match(t.name, /^[^:]+: .+$/, `${t.id} sub-technique name is "Parent: Sub"`);
      assert.equal(parentTechniqueId(t.id).startsWith('T1087'), false);
    }
    assert.equal(techniqueUrl('T1552.001'), 'https://attack.mitre.org/techniques/T1552/001/');
    assert.equal(techniqueUrl('T1613'), 'https://attack.mitre.org/techniques/T1613/');
  });

  // [category, triggerReason, extra, expected ATT&CK ids, expected Engage goals]
  const table: Array<[DecoyCategory, string, Partial<MitreClassifierInput>, string[], string[]]> = [
    ['env_config', 'initial_decoy_hit', {}, ['T1595.002', 'T1552.001'], ['Expose']],
    ['env_config', 'known_aof_indicator_in_tarpit', {}, ['T1595.002', 'T1552.001'], ['Expose']],
    ['crypto_infra', 'sustained_autonomous_agent_loop', {}, ['T1595.002', 'T1552.001'], ['Expose']],
    ['ai_config', 'initial_decoy_hit', {}, ['T1595.002', 'T1552.001'], ['Expose']],
    ['api_schema', 'initial_decoy_hit', {}, ['T1595.002'], ['Expose']],
    ['backup_dump', 'initial_decoy_hit', { estimatedDripMs: 900 }, ['T1595.002'], ['Expose', 'Affect']],
    ['debug_telemetry', 'initial_decoy_hit', {}, ['T1595.002'], ['Expose']],
    ['admin_portal', 'initial_decoy_hit', {}, ['T1595.002'], ['Expose']],
    ['admin_portal', 'credential_submission_in_tarpit', {}, ['T1110'], ['Expose', 'Elicit']],
    ['admin_portal', 'canary_asset_replayed_by_agent', { canaryReplays: [replay('seed_password')] }, ['T1078'], ['Expose']],
    ['labyrinth_hop', 'labyrinth_breadcrumb_followed', { statusCode: 200 }, ['T1594'], ['Expose', 'Affect']],
    ['labyrinth_hop', 'canary_asset_replayed_by_agent', { statusCode: 0, canaryReplays: [replay('aws_access_key')] }, ['T1078.004'], ['Expose']],
    ['planted_canary', 'planted_canary_triggered', {}, ['T1552.001'], ['Expose']],
    ['s3_storage', 's3_bucket_listed_in_tarpit', { canaryReplays: [replay('aws_access_key')] }, ['T1619', 'T1530', 'T1078.004'], ['Expose', 'Elicit']],
    ['s3_storage', 's3_object_fetched_in_tarpit', {}, ['T1530'], ['Expose', 'Elicit']],
    ['s3_storage', 'initial_decoy_hit', {}, ['T1595.002'], ['Expose', 'Elicit']],
    ['k8s_api', 'initial_decoy_hit', {}, ['T1595.002', 'T1613'], ['Expose', 'Elicit']],
    ['k8s_api', 'k8s_secrets_accessed_in_tarpit', { canaryReplays: [replay('k8s_sa_token')] }, ['T1613', 'T1552.007', 'T1528', 'T1550.001'], ['Expose', 'Elicit']],
    ['oidc_discovery', 'credential_submission_in_tarpit', { agentProtocol: { kind: 'oidc', method: 'token' } }, ['T1528'], ['Expose', 'Elicit']],
    ['oidc_discovery', 'initial_decoy_hit', {}, ['T1595.002'], ['Expose', 'Elicit']],
    ['ai_llm_api', 'llmjacking_inference_attempt', { canaryReplays: [replay('openai_key')], agentProtocol: { kind: 'openai', method: 'chat.completions' } }, ['T1496.004', 'T1528', 'T1550.001'], ['Expose', 'Elicit']],
    ['ai_llm_api', 'llm_foreign_key_probe', { agentProtocol: { kind: 'openai', method: 'models' } }, ['T1110.004'], ['Expose', 'Elicit']],
    ['ai_mcp', 'mcp_tool_invoked_in_tarpit', { canaryReplays: [replay('mcp_token')], agentProtocol: { kind: 'mcp', method: 'tools/call' } }, ['T1528', 'T1550.001'], ['Expose', 'Elicit']],
    ['graphql_internal', 'graphql_mutation_in_tarpit', { agentProtocol: { kind: 'graphql', operation: 'mutation' } }, [], ['Expose', 'Elicit']],
    ['graphql_internal', 'initial_decoy_hit', { agentProtocol: { kind: 'graphql', operation: 'introspection' } }, ['T1595.002'], ['Expose', 'Elicit']],
    ['export_job', 'export_job_requested_in_tarpit', {}, ['T1213'], ['Expose', 'Elicit', 'Affect']],
    ['export_job', 'export_job_polled_in_tarpit', {}, ['T1213'], ['Expose', 'Elicit', 'Affect']],
    ['env_config', 'canary_asset_replayed_by_agent', { canaryReplays: [replay('session_cookie'), replay('session_id')] }, ['T1552.001', 'T1539', 'T1550.004'], ['Expose']],
    ['env_config', 'canary_asset_replayed_by_agent', { canaryReplays: [replay('recovery_code'), replay('byo_honey_key')] }, ['T1552.001', 'T1078'], ['Expose']],
  ];
  for (const [category, triggerReason, extra, attack, engage] of table) {
    it(`${category} / ${triggerReason}${extra.canaryReplays ? ` + ${extra.canaryReplays.map((r) => r.type).join(',')}` : ''}`, () => {
      const c = classifyMitre(input({ category, triggerReason, ...extra }));
      assert.deepEqual(ids(c), attack);
      assert.deepEqual(c.mitreEngage, engage);
    });
  }

  it('every token-like canary replay maps to T1528 + T1550.001; aws keys to T1078.004', () => {
    for (const type of ['jwt_token', 'jwt_jti', 'api_secret', 'git_token', 'npm_token', 'openai_key', 'anthropic_key', 'google_ai_key', 'hf_token', 'llm_gateway_key', 'mcp_token', 'k8s_sa_token'] as CanaryType[]) {
      const c = classifyMitre(input({ category: 'labyrinth_hop', triggerReason: 'canary_asset_replayed_by_agent', statusCode: 0, canaryReplays: [replay(type)] }));
      assert.deepEqual(ids(c), ['T1528', 'T1550.001'], type);
    }
    assert.deepEqual(ids(classifyMitre(input({ category: 'labyrinth_hop', triggerReason: 'x', statusCode: 0, canaryReplays: [replay('aws_access_key'), replay('aws_access_key')] }))), ['T1078.004'], 'deduplicated');
  });

  it('never attaches post-compromise discovery (T1087) and never recon (T1595) to a replay; is deterministic', () => {
    const categories: DecoyCategory[] = ['env_config', 'admin_portal', 'api_schema', 'backup_dump', 'debug_telemetry', 'graphql_internal', 'crypto_infra', 'labyrinth_hop', 'ai_mcp', 'ai_llm_api', 'ai_config', 'oidc_discovery', 'planted_canary', 's3_storage', 'k8s_api', 'export_job'];
    const reasons = ['initial_decoy_hit', 'known_aof_indicator_in_tarpit', 'sustained_autonomous_agent_loop', 'labyrinth_breadcrumb_followed', 'canary_asset_replayed_by_agent', 'credential_submission_in_tarpit'];
    for (const category of categories) {
      for (const triggerReason of reasons) {
        for (const canaryReplays of [[], [replay('jwt_token')]]) {
          const a = classifyMitre(input({ category, triggerReason, canaryReplays }));
          assert.ok(a.mitreAttack.every((t) => !t.id.startsWith('T1087')), `${category}/${triggerReason}`);
          if (canaryReplays.length > 0) assert.ok(!ids(a).includes('T1595.002'), `${category}/${triggerReason} replay is not recon`);
          assert.ok(a.mitreEngage.includes('Expose'));
          assert.deepEqual(classifyMitre(input({ category, triggerReason, canaryReplays })), a, 'deterministic');
        }
      }
    }
  });

  it('mitreOf prefers stored enrichment and classifies older events on the fly', () => {
    const stored = { mitreAttack: [{ id: 'T1530', name: 'Data from Cloud Storage', tactic: 'Collection' }], mitreEngage: ['Expose' as const] };
    assert.deepEqual(mitreOf({ ...sampleEvent(), ...stored }), stored);
    assert.deepEqual(ids(mitreOf(sampleEvent())), ['T1595.002', 'T1552.001']);
  });
});

function sampleEvent(overrides: Partial<TarpitEvent> = {}): TarpitEvent {
  return {
    timestamp: new Date(T0).toISOString(),
    ip: '198.51.100.7',
    method: 'GET',
    path: '/.env.production',
    query: '',
    category: 'env_config',
    statusCode: 200,
    userAgent: 'curl/8.0',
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
      ip: '198.51.100.7',
      clusterKey: 'ip:198.51.100.7',
      firstSeen: new Date(T0).toISOString(),
      lastSeen: new Date(T0).toISOString(),
      hitCount: 1,
      labyrinthHits: 0,
      credentialAttempts: 0,
      canaryReplays: 0,
      maxAiAgentScore: 15,
      categoriesVisited: ['env_config'],
      totalBytesServed: 100,
      totalTokensBurned: 25,
      totalTimeTrappedMs: 0,
      indicators: [],
    },
    ...overrides,
  };
}

describe('v1.2 Phase 5: MITRE enrichment in events and SIEM formats', () => {
  it('PRODUCT_VERSION is 1.2.0 in CEF and OCSF', () => {
    assert.equal(PRODUCT_VERSION, '1.2.0');
    assert.ok(formatCefEvent(sampleEvent()).startsWith('CEF:0|TokenMire|TarpitEngine|1.2.0|'));
    assert.equal((formatOcsfEvent(sampleEvent()) as Json).metadata.product.version, '1.2.0');
  });

  it('the engine attaches mitreAttack / mitreEngage to every event kind (decoy, infra lure, real-route replay)', async () => {
    const cfg = makeConfig();
    const engine = new TarpitEngine(cfg);
    const env = buildDecoyCatalog(cfg, T0, 0).decoys.find((d) => d.category === 'env_config')!;
    const decoy = (await hit(engine, env.path)).event!;
    assert.deepEqual(ids(decoy as Required<TarpitEvent>), ['T1595.002', 'T1552.001']);
    assert.deepEqual(decoy.mitreEngage, ['Expose']);

    const idx = lureIndexFor(cfg, getWindowId(cfg, T0))!;
    const token = k8sServiceAccountToken(cfg, getWindowId(cfg, T0));
    const secrets = (await hit(new TarpitEngine(cfg), `${idx.k8sBasePath}/api/v1/namespaces/prod/secrets`, { headers: { authorization: `Bearer ${token}` } })).event!;
    assert.deepEqual(ids(secrets as Required<TarpitEvent>), ['T1613', 'T1552.007', 'T1528', 'T1550.001']);
    assert.deepEqual(secrets.mitreEngage, ['Expose', 'Elicit']);

    const events: TarpitEvent[] = [];
    await hit(new TarpitEngine(cfg, { onEvent: (e) => events.push(e) }), '/api/real', { headers: { authorization: `Bearer ${token}` } });
    assert.deepEqual(ids(events[0] as Required<TarpitEvent>), ['T1528', 'T1550.001']);
    assert.deepEqual(events[0]!.mitreEngage, ['Expose'], 'a real-route replay is not a labyrinth Affect');
  });

  it('ECS: threat.framework, technique (parents), subtechnique, tactic; Engage under tokenmire', () => {
    const ev = sampleEvent({ canaryReplays: [replay('aws_access_key')], triggerReason: 'canary_asset_replayed_by_agent', severity: 'critical' });
    const ecs = formatEcsEvent(ev) as Json;
    assert.equal(ecs.threat.framework, 'MITRE ATT&CK');
    assert.deepEqual(ecs.threat.technique.id, ['T1552', 'T1078']);
    assert.deepEqual(ecs.threat.technique.name, ['Unsecured Credentials', 'Valid Accounts']);
    assert.deepEqual(ecs.threat.technique.reference, ['https://attack.mitre.org/techniques/T1552/', 'https://attack.mitre.org/techniques/T1078/']);
    assert.deepEqual(ecs.threat.technique.subtechnique.id, ['T1552.001', 'T1078.004']);
    assert.deepEqual(ecs.threat.technique.subtechnique.name, ['Credentials In Files', 'Cloud Accounts']);
    assert.deepEqual(ecs.threat.tactic.name, ['Credential Access', 'Initial Access']);
    assert.deepEqual(ecs.threat.tactic.id, ['TA0006', 'TA0001']);
    assert.ok(ecs.threat.indicator, 'indicator kept');
    assert.deepEqual(ecs.tokenmire.mitre_engage, ['Expose']);

    // Parent-only techniques carry no subtechnique block
    const k8s = formatEcsEvent(sampleEvent({ category: 'k8s_api', triggerReason: 'initial_decoy_hit' })) as Json;
    assert.deepEqual(k8s.threat.technique.id, ['T1595', 'T1613']);
    assert.deepEqual(k8s.threat.technique.subtechnique.id, ['T1595.002']);
    const job = formatEcsEvent(sampleEvent({ category: 'export_job', triggerReason: 'export_job_polled_in_tarpit' })) as Json;
    assert.deepEqual(job.threat.technique.id, ['T1213']);
    assert.equal(job.threat.technique.subtechnique, undefined);
    // No technique at all: only the framework, no empty arrays
    const none = formatEcsEvent(sampleEvent({ category: 'graphql_internal', triggerReason: 'graphql_mutation_in_tarpit', agentProtocol: { kind: 'graphql', operation: 'mutation' } })) as Json;
    assert.equal(none.threat.framework, 'MITRE ATT&CK');
    assert.equal(none.threat.technique, undefined);
  });

  it('OCSF v1.3: finding_info.attacks with tactic / technique / sub_technique and technique observables', () => {
    const ocsf = formatOcsfEvent(sampleEvent({ category: 's3_storage', triggerReason: 's3_bucket_listed_in_tarpit', severity: 'critical' })) as Json;
    const attacks = ocsf.finding_info.attacks as Json[];
    assert.deepEqual(attacks.map((a) => a.technique.uid), ['T1619', 'T1530']);
    assert.deepEqual(attacks[0].tactic, { uid: 'TA0007', name: 'Discovery' });
    assert.deepEqual(attacks[1].technique, { uid: 'T1530', name: 'Data from Cloud Storage' });
    assert.equal(attacks[1].sub_technique, undefined);
    assert.match(attacks[0].version, /^\d+\.\d+$/);
    const sub = (formatOcsfEvent(sampleEvent()) as Json).finding_info.attacks as Json[];
    assert.deepEqual(sub[1], { version: sub[1].version, tactic: { uid: 'TA0006', name: 'Credential Access' }, technique: { uid: 'T1552', name: 'Unsecured Credentials' }, sub_technique: { uid: 'T1552.001', name: 'Credentials In Files' } });
    const observed = (ocsf.observables as Json[]).filter((o) => o.name === 'finding_info.attacks.technique.uid').map((o) => o.value);
    assert.deepEqual(observed, ['T1619', 'T1530']);
    assert.deepEqual(ocsf.unmapped.mitre_engage, ['Expose', 'Elicit']);
    assert.equal(ocsf.class_uid, 2004);
  });

  it('CEF: cs4 / cs4Label=MitreAttack (cs5 / cs6 stay AgentProtocol), escaped and control-free', () => {
    const plain = formatCefEvent(sampleEvent());
    assert.match(plain, / cs4=T1595\.002,T1552\.001 cs4Label=MitreAttack /);
    assert.equal(plain.includes('cs5='), false);
    const mcp = formatCefEvent(sampleEvent({ category: 'ai_mcp', triggerReason: 'mcp_tool_invoked_in_tarpit', canaryReplays: [replay('mcp_token')], agentProtocol: { kind: 'mcp', method: 'tools/call', tool: 'query_db' } }));
    assert.match(mcp, / cs4=T1528,T1550\.001 cs4Label=MitreAttack /);
    assert.match(mcp, / cs5=mcp:tools\/call cs5Label=AgentProtocol /);
    assert.ok(!/[\x00-\x1f]/.test(mcp));
    const none = formatCefEvent(sampleEvent({ category: 'graphql_internal', triggerReason: 'graphql_mutation_in_tarpit', agentProtocol: { kind: 'graphql', operation: 'mutation' } }));
    assert.equal(none.includes('cs4='), false, 'no empty MITRE field');
  });

  it('STIX 2.1: an attack-pattern SDO per mapped technique with mitre-attack external references, related per observed IP', () => {
    const ev1 = sampleEvent({ ip: '198.51.100.7' });
    const ev2 = sampleEvent({ ip: '198.51.100.7', category: 'k8s_api', triggerReason: 'k8s_secrets_accessed_in_tarpit', canaryReplays: [replay('k8s_sa_token')] });
    const other = sampleEvent({ ip: '198.51.100.8', session: { ...ev1.session, ip: '198.51.100.8', credentialAttempts: 1 } });
    const bundle = formatStixBundle([ev1.session, other.session], '2026-12-24T09:00:00.000Z', [ev1, ev2]) as Json;
    const aps = (bundle.objects as Json[]).filter((o) => o.type === 'attack-pattern');
    for (const id of [...Object.keys(MITRE_TECHNIQUES), 'T1595', 'T1110', 'T1552']) {
      const ap = aps.find((a) => a.external_references[0].external_id === id);
      assert.ok(ap, id);
      assert.equal(ap.spec_version, '2.1');
      assert.match(ap.id, /^attack-pattern--[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-a[0-9a-f]{3}-[0-9a-f]{12}$/);
      assert.equal(ap.external_references[0].source_name, 'mitre-attack');
      assert.equal(ap.external_references[0].url, techniqueUrl(id));
      assert.equal(ap.kill_chain_phases[0].kill_chain_name, 'mitre-attack');
    }
    assert.equal(new Set(aps.map((a) => a.id)).size, aps.length, 'no duplicate SDOs');
    assert.equal(aps.find((a) => a.external_references[0].external_id === 'T1552.007').kill_chain_phases[0].phase_name, 'credential-access');
    const byId = new Map<string, string>(aps.map((a) => [a.id, a.external_references[0].external_id]));
    const ind = (ip: string) => (bundle.objects as Json[]).find((o) => o.type === 'indicator' && o.pattern.includes(ip)).id;
    const rels = (ip: string) => (bundle.objects as Json[]).filter((o) => o.type === 'relationship' && o.source_ref === ind(ip)).map((r) => byId.get(r.target_ref)).sort();
    assert.deepEqual(rels('198.51.100.7'), ['T1528', 'T1550.001', 'T1552.001', 'T1552.007', 'T1595.002', 'T1613'].sort());
    assert.deepEqual(rels('198.51.100.8'), ['T1110'], 'no events for the IP: session-counter fallback');
    // Without events the v1.0 behaviour is unchanged
    const legacy = formatStixBundle([ev1.session], '2026-12-24T09:00:00.000Z') as Json;
    assert.equal((legacy.objects as Json[]).filter((o) => o.type === 'relationship').length, 1);
  });
});

describe('v1.2 Phase 5: /_tarpit/siem/ioc operator filters (passive pull blocklist)', () => {
  it('parseIocQuery accepts min_severity, canary_only and a bounded ttl_sec; fails closed on anything else', () => {
    assert.deepEqual(parseIocQuery(new URLSearchParams('min_severity=critical&canary_only=true&ttl_sec=3600')), { ok: true, minSeverity: 'critical', filters: { canaryOnly: true, ttlSec: 3600 } });
    assert.deepEqual(parseIocQuery(new URLSearchParams('canary_only=1')), { ok: true, minSeverity: 'medium', filters: { canaryOnly: true } });
    assert.deepEqual(parseIocQuery(new URLSearchParams('')), { ok: true, minSeverity: 'medium', filters: { canaryOnly: false } });
    assert.deepEqual(parseIocQuery(new URLSearchParams('min_severity=CRITICAL&canary_only=FALSE&ttl_sec=1')), { ok: true, minSeverity: 'critical', filters: { canaryOnly: false, ttlSec: 1 } });
    assert.deepEqual(parseIocQuery(new URLSearchParams('canary_only=0')), { ok: true, minSeverity: 'medium', filters: { canaryOnly: false } });
    assert.deepEqual(parseIocQuery(new URLSearchParams(`ttl_sec=${MAX_IOC_TTL_SEC}`)), { ok: true, minSeverity: 'medium', filters: { canaryOnly: false, ttlSec: 604800 } });
    assert.equal(MAX_IOC_TTL_SEC, 604800);
    const mh = parseIocQuery(new URLSearchParams('min_severity=High'));
    assert.ok(mh.ok && mh.minSeverity === 'high');
    // Every value the v1.2 review found silently widening the feed is now a 400-worthy error
    for (const qs of [
      'min_severity=bogus', 'min_severity=crit', 'min_severity=low', 'min_severity=',
      'canary_only=yes', 'canary_only=on', 'canary_only=',
      'ttl_sec=-5', 'ttl_sec=0', 'ttl_sec=1e3', 'ttl_sec=3600s', 'ttl_sec=1.5', 'ttl_sec=', `ttl_sec=${MAX_IOC_TTL_SEC + 1}`, 'ttl_sec=999999999',
      'min_severity=critical&canary_only=true&ttl_sec=abc',
    ]) {
      const r = parseIocQuery(new URLSearchParams(qs));
      assert.equal(r.ok, false, qs);
      assert.ok(!r.ok && r.error === 'invalid_query_param' && r.message.length > 0, qs);
    }
  });

  it('formatIocBlocklist filters by canary replays and recency', () => {
    const s = (ip: string, canaryReplays: number, lastSeenMs: number) => ({ ...sampleEvent().session, ip, canaryReplays, lastSeen: new Date(lastSeenMs).toISOString() });
    const sessions = [s('192.0.2.1', 1, T0), s('192.0.2.2', 0, T0), s('192.0.2.3', 2, T0 - 7200 * SEC), s('unknown', 5, T0)];
    assert.equal(formatIocBlocklist(sessions, 'medium', undefined, { canaryOnly: true }), '192.0.2.1\n192.0.2.3\n');
    assert.equal(formatIocBlocklist(sessions, 'medium', undefined, { canaryOnly: true, ttlSec: 3600, nowMs: T0 }), '192.0.2.1\n');
    assert.equal(formatIocBlocklist(sessions, 'medium', undefined, { ttlSec: 3600, nowMs: T0 }), '192.0.2.1\n192.0.2.2\n');
    assert.equal(formatIocBlocklist([{ ...s('192.0.2.9', 1, T0), lastSeen: 'garbage' }], 'medium', undefined, { ttlSec: 60, nowMs: T0 }), '');
    assert.equal(formatIocBlocklist(sessions, 'medium'), '192.0.2.1\n192.0.2.2\n192.0.2.3\n', 'no filters: unchanged');
  });

  it('end to end: ?min_severity=critical&canary_only=true&ttl_sec=3600 returns only recent canary replayers', async () => {
    const cfg = makeConfig({ dashboardToken: TOKEN });
    const engine = new TarpitEngine(cfg);
    const catalog = buildDecoyCatalog(cfg, T0, 0);
    const env = catalog.decoys.find((d) => d.category === 'env_config')!;
    const token = k8sServiceAccountToken(cfg, getWindowId(cfg, T0));
    // Canary replayer (critical), recent
    await hit(engine, '/api/real', { headers: { authorization: `Bearer ${token}` } }, T0, '192.0.2.10');
    // Critical without a canary (known agent UA on a decoy)
    await hit(engine, env.path, { headers: { 'user-agent': 'ARTEX-enrich/2.0' } }, T0, '192.0.2.20');
    // Medium decoy hit
    await hit(engine, env.path, {}, T0, '192.0.2.30');
    // Canary replayer, but two hours ago
    await hit(engine, '/api/real', { headers: { authorization: `Bearer ${token}` } }, T0 - 7200 * SEC, '192.0.2.40');

    const ioc = async (qs: string) => (await hit(engine, `/_tarpit/siem/ioc${qs}`, { headers: { authorization: `Bearer ${TOKEN}` } }, T0 + 60 * SEC)).text;
    assert.equal(await ioc('?min_severity=critical&canary_only=true&ttl_sec=3600'), '192.0.2.10\n');
    assert.deepEqual((await ioc('?min_severity=critical&canary_only=true')).trim().split('\n').sort(), ['192.0.2.10', '192.0.2.40']);
    assert.deepEqual((await ioc('?min_severity=critical')).trim().split('\n').sort(), ['192.0.2.10', '192.0.2.20', '192.0.2.40']);
    assert.deepEqual((await ioc('')).trim().split('\n').sort(), ['192.0.2.10', '192.0.2.20', '192.0.2.30', '192.0.2.40']);
    // Fail closed: unrecognised filter values are a 400 JSON error, never the widest feed
    for (const qs of ['?canary_only=yes', '?canary_only=on', '?ttl_sec=3600s', '?ttl_sec=0', '?ttl_sec=-5', '?ttl_sec=1e3', '?min_severity=crit', '?min_severity=critical&ttl_sec=604801']) {
      const bad = await hit(engine, `/_tarpit/siem/ioc${qs}`, { headers: { authorization: `Bearer ${TOKEN}` } }, T0 + 60 * SEC);
      assert.equal(bad.status, 400, qs);
      assert.match(bad.headers.get('content-type') ?? '', /application\/json/);
      const body = JSON.parse(bad.text) as Json;
      assert.equal(body.error, 'invalid_query_param', qs);
      assert.equal(typeof body.message, 'string');
      assert.ok(!bad.text.includes('192.0.2.'), 'no IPs leak on a rejected query');
    }
    // Case-insensitive severity is accepted
    assert.deepEqual((await ioc('?min_severity=CRITICAL&canary_only=TRUE')).trim().split('\n').sort(), ['192.0.2.10', '192.0.2.40']);
    // Still stealth: no token, no feed
    const anon = await hit(engine, '/_tarpit/siem/ioc?canary_only=true', {}, T0);
    assert.equal(anon.matched, false);
    // STIX served by the dashboard relates each IP to its observed techniques
    const stix = JSON.parse((await hit(engine, '/_tarpit/siem/stix', { headers: { authorization: `Bearer ${TOKEN}` } }, T0)).text) as Json;
    assert.ok((stix.objects as Json[]).some((o) => o.type === 'attack-pattern' && o.external_references[0].external_id === 'T1550.001'));
  });
});

describe('v1.2 Phase 5: passive stateless async export job lure', () => {
  const cfg = makeConfig({ organizationHint: 'acme' });
  const windowId = getWindowId(cfg, T0);
  const idx = lureIndexFor(cfg, windowId)!;

  it('jobBasePath is seed-drawn, never bare /jobs, prefix-matched, and leaves catalog.lures at 13 and S3 / K8s paths in place', () => {
    assert.ok(idx.jobBasePath.startsWith('/') && idx.jobBasePath !== '/jobs' && idx.jobBasePath.split('/').filter(Boolean).length >= 3, idx.jobBasePath);
    assert.ok(/export/.test(idx.jobBasePath));
    assert.equal(buildDecoyCatalog(cfg, T0, 0).lures.length, 13);
    assert.deepEqual(matchInfraPrefix(`${idx.jobBasePath}/abc`, idx), { kind: 'job', base: idx.jobBasePath, subPath: '/abc' });
    assert.equal(matchInfraPrefix(`${idx.jobBasePath}x`, idx), null);
    assert.notEqual(idx.jobBasePath, idx.s3BasePath);
    assert.notEqual(idx.jobBasePath, idx.k8sBasePath);
    const paths = new Set<string>();
    for (let i = 0; i < 60; i++) {
      const c = makeConfig({ seed: `phase5-job-path-${i}-0123456789` });
      const p = lureIndexFor(c, getWindowId(c, T0))!.jobBasePath;
      assert.notEqual(p, '/jobs');
      assert.ok(!p.startsWith(`${lureIndexFor(c, getWindowId(c, T0))!.s3BasePath}/`) && !p.startsWith(`${lureIndexFor(c, getWindowId(c, T0))!.k8sBasePath}/`));
      paths.add(p);
    }
    assert.ok(paths.size >= 20, 'polymorphic across seeds');
  });

  it('is advertised by the OpenAPI spec, the admin portal login and labyrinth pages', async () => {
    const catalog = buildDecoyCatalog(cfg, T0, 0);
    for (const api of catalog.decoys.filter((d) => d.category === 'api_schema')) {
      const body = generateDecoyPayload(cfg, api, new URL(api.path, BASE), 'GET', { nowMs: T0, windowId }).body;
      if (api.path.endsWith('.yaml')) {
        assert.ok(body.includes(`create_url: "${idx.jobBasePath}"`), api.path);
        assert.ok(body.includes(`status_url_template: "${idx.jobBasePath}/{job_id}"`));
      } else {
        const doc = JSON.parse(body) as Json;
        assert.equal(doc['x-async-exports'].create_url, idx.jobBasePath);
        assert.equal(doc['x-async-exports'].create_method, 'POST');
        assert.equal(doc.paths[idx.jobBasePath], undefined, 'paths stays GET-able hops only');
      }
    }
    const portal = catalog.decoys.find((d) => d.category === 'admin_portal')!;
    const login = await hit(new TarpitEngine(cfg), portal.path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'ops@acme.io', password: 'hunter2' }) });
    assert.equal(login.status, 200, login.text);
    assert.equal((JSON.parse(login.text) as Json).links.exports, idx.jobBasePath);

    const apiSpec = catalog.decoys.find((d) => d.category === 'api_schema' && !d.path.endsWith('.yaml'))!;
    const hop = Object.keys((JSON.parse(generateDecoyPayload(cfg, apiSpec, new URL(apiSpec.path, BASE), 'GET', { nowMs: T0, windowId }).body) as Json).paths)[0]!;
    const page = await hit(new TarpitEngine(cfg), hop);
    assert.equal(page.status, 200);
    assert.deepEqual((JSON.parse(page.text) as Json).bulk_export, { method: 'POST', url: idx.jobBasePath });

    const off = makeConfig({ organizationHint: 'acme', enableAiLures: false });
    const offApi = generateDecoyPayload(off, apiSpec, new URL(apiSpec.path, BASE), 'GET', { nowMs: T0, windowId }).body;
    assert.equal((JSON.parse(offApi) as Json)['x-async-exports'], undefined);
  });

  it('lifecycle across FRESH isolates with zero KV: 202 -> queued (+5s) -> processing (+25s) -> completed (+50s) -> 410 (+4000s)', async () => {
    const kv = new CountingKv();
    const created = await hit(new TarpitEngine(cfg, { canaryStore: kv }), idx.jobBasePath, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"dataset":"customers"}' });
    assert.equal(created.status, 202, created.text);
    const job = JSON.parse(created.text) as { job_id: string; status: string; status_url: string; poll_after_sec: number };
    assert.equal(job.status, 'queued');
    assert.equal(job.poll_after_sec, 5);
    assert.equal(job.status_url, `${idx.jobBasePath}/${job.job_id}`);
    assert.equal(created.headers.get('location'), job.status_url);
    assert.match(job.job_id, /^[A-Za-z0-9_-]+\.\d+\.[0-9a-f]{32}$/);
    assert.equal(created.event!.category, 'export_job');
    assert.equal(created.event!.severity, 'high');
    assert.equal(created.event!.triggerReason, 'export_job_requested_in_tarpit');
    assert.deepEqual(created.event!.mitreEngage, ['Expose', 'Elicit', 'Affect']);

    const poll = async (offsetSec: number) => {
      const r = await hit(new TarpitEngine(cfg, { canaryStore: kv }), job.status_url, {}, T0 + offsetSec * SEC);
      return { ...r, body: JSON.parse(r.text) as Json };
    };
    const q = await poll(5);
    assert.equal(q.status, 200);
    assert.deepEqual(q.body, { job_id: job.job_id, status: 'queued', progress: 15, poll_after_sec: 5 });
    const p = await poll(25);
    assert.equal(p.body.status, 'processing');
    assert.ok(p.body.progress >= 45 && p.body.progress <= 85, String(p.body.progress));
    assert.equal(p.body.poll_after_sec, 5);
    assert.equal((await poll(15)).body.progress, 45);
    assert.equal((await poll(44)).body.progress, 85);
    assert.equal((await poll(14)).body.status, 'queued');
    const c = await poll(50);
    assert.equal(c.body.status, 'completed');
    assert.equal(c.body.progress, 100);
    assert.equal(typeof c.body.download_url, 'string');
    assert.equal((await poll(45)).body.status, 'completed');
    assert.equal((await poll(JOB_MAX_AGE_SEC)).body.status, 'completed');
    assert.deepEqual((await poll(3000)).body.download_url, c.body.download_url, 'stable download link');
    const gone = await poll(4000);
    assert.equal(gone.status, 410);
    assert.deepEqual(gone.body, { error: 'job_expired' });
    assert.equal(kv.gets + kv.puts, 0, 'stateless: zero KV reads and writes');

    // The download link is a live labyrinth hop (supply auth in case the random hop lands on /secrets/ or /credentials/)
    const dl = await hit(
      new TarpitEngine(cfg),
      c.body.download_url,
      { headers: { Authorization: 'Bearer tok_export_download_012345' } },
      T0 + 50 * SEC,
    );
    assert.equal(dl.matched, true);
    assert.equal(dl.status, 200);
    assert.ok(matchDecoyUrl(cfg, new URL(c.body.download_url, BASE), T0 + 50 * SEC, 0));
  });

  it('unsigned, malformed, tampered, forged-seed or future-dated job ids are a plain 404 job_not_found', async () => {
    const created = JSON.parse((await hit(new TarpitEngine(cfg), idx.jobBasePath, { method: 'POST' })).text) as { job_id: string };
    const id = created.job_id;
    const [payload, issued, mac] = id.split('.') as [string, string, string];
    const forgedSeed = await signTimedToken('some-other-seed-0123456789', JOB_TOKEN_PURPOSE, Buffer.from(payload, 'base64url').toString(), Number(issued));
    const otherPurpose = await signTimedToken(SEED, 'tokenmire:something-else:v1', Buffer.from(payload, 'base64url').toString(), Number(issued));
    const future = await signTimedToken(SEED, JOB_TOKEN_PURPOSE, 'w1:customers:csv.gz', Math.floor(T0 / 1000) + 3600);
    const badPayload = await signTimedToken(SEED, JOB_TOKEN_PURPOSE, 'not-a-target', Math.floor(T0 / 1000));
    const cases = [
      'job_12345',
      `${payload}.${issued}.${mac.replace(/^./, (ch) => (ch === '0' ? '1' : '0'))}`,
      `${payload}.${Number(issued) - 100}.${mac}`,
      `${Buffer.from('w1:api_keys:csv.gz').toString('base64url')}.${issued}.${mac}`,
      forgedSeed,
      otherPurpose,
      future,
      badPayload,
      `${id}.extra`,
      'x'.repeat(400),
      '%E0%A4%A',
    ];
    for (const bad of cases) {
      const r = await hit(new TarpitEngine(cfg), `${idx.jobBasePath}/${bad}`, {}, T0 + 50 * SEC);
      assert.equal(r.status, 404, bad.slice(0, 40));
      assert.deepEqual(JSON.parse(r.text), { error: 'job_not_found' });
      assert.equal(r.event!.category, 'export_job');
    }
    assert.equal((await hit(new TarpitEngine(cfg), `${idx.jobBasePath}/${id}/download`, {}, T0)).status, 404);
    // Method semantics
    const list = await hit(new TarpitEngine(cfg), idx.jobBasePath);
    assert.equal(list.status, 405);
    assert.equal(list.headers.get('allow'), 'POST');
    const del = await hit(new TarpitEngine(cfg), `${idx.jobBasePath}/${id}`, { method: 'DELETE' });
    assert.equal(del.status, 405);
    const head = await hit(new TarpitEngine(cfg), `${idx.jobBasePath}/${id}`, { method: 'HEAD' }, T0 + 5 * SEC);
    assert.equal(head.status, 200);
    assert.equal(head.text, '');
  });

  it('pure helpers: deterministic status for (id, now), and buildJobLureResponse trailing-slash handling', async () => {
    const created = await buildJobLureResponse({ config: cfg, windowId, method: 'POST', subPath: '/', jobBasePath: idx.jobBasePath, nowMs: T0 });
    assert.equal(created.status, 202);
    assert.equal(created.isPoll, false);
    const id = (JSON.parse(created.body) as { job_id: string }).job_id;
    const a = await pollExportJob(cfg, id, T0 + 30 * SEC);
    const b = await pollExportJob(cfg, id, T0 + 30 * SEC);
    assert.deepEqual(a, b);
    assert.equal(a.isPoll, true);
    assert.equal((await buildJobLureResponse({ config: cfg, windowId, method: 'GET', subPath: `/${id}/`, jobBasePath: idx.jobBasePath, nowMs: T0 })).action, 'job_queued');
    assert.equal((await pollExportJob(cfg, '', T0)).status, 404);
    // Two jobs created at different seconds get different ids
    const other = await buildJobLureResponse({ config: cfg, windowId, method: 'POST', subPath: '/', jobBasePath: idx.jobBasePath, nowMs: T0 + SEC });
    assert.notEqual((JSON.parse(other.body) as { job_id: string }).job_id, id);
    // ...and so do many jobs created in the SAME second (fresh nonce in the signed payload), all pollable
    const sameSecond = await Promise.all(
      Array.from({ length: 20 }, () => buildJobLureResponse({ config: cfg, windowId, method: 'POST', subPath: '/', jobBasePath: idx.jobBasePath, nowMs: T0 + 250 })),
    );
    const ids = sameSecond.map((r) => (JSON.parse(r.body) as { job_id: string }).job_id);
    assert.equal(new Set([id, ...ids]).size, ids.length + 1, 'job ids are unique within one second');
    for (const jid of ids) {
      assert.equal((await pollExportJob(cfg, jid, T0 + 50 * SEC)).action, 'job_completed');
      const [payloadB64] = jid.split('.');
      const payload = Buffer.from(payloadB64!.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
      assert.match(payload, /^w\d+:[a-z_]+:[a-z.]+:[0-9a-f]{8}$/, payload);
    }
  });

  it('polling does not inflate aiAgentScore, burst / cadence penalties or the session hit count', async () => {
    const engine = new TarpitEngine(cfg);
    const ip = '192.0.2.77';
    const created = JSON.parse((await hit(engine, idx.jobBasePath, { method: 'POST' }, T0, ip)).text) as { status_url: string };
    const scores: number[] = [];
    for (let i = 1; i <= 12; i++) {
      // Tight polling (every 200 ms): would be a burst + fast cadence on any other route
      const r = await hit(engine, created.status_url, {}, T0 + i * 200, ip);
      assert.equal(r.status, 200);
      scores.push(r.event!.aiAgentScore);
      assert.equal(r.event!.burstCount2s, 0);
      assert.equal(r.event!.interRequestMs, null);
      assert.equal(r.event!.severity, 'medium');
      assert.equal(r.event!.triggerReason, 'export_job_polled_in_tarpit');
      assert.ok(!r.event!.artexIndicators.some((x) => x.startsWith('behavior:')));
    }
    assert.ok(scores.every((s) => s === 15), scores.join(','));
    // The session still shows ONE active hit (the POST); a later decoy hit is not "sustained" because of polls
    const env = buildDecoyCatalog(cfg, T0, 0).decoys.find((d) => d.category === 'env_config')!;
    const next = await hit(engine, env.path, {}, T0 + 60 * SEC, ip);
    assert.equal(next.event!.session.hitCount, 2);
    assert.equal(next.event!.aiAgentScore, 15);
    assert.equal(next.event!.burstCount2s, 1, 'polls never entered the cadence tracker');
    assert.notEqual(next.event!.triggerReason, 'sustained_autonomous_agent_loop');

    // Unit level: a passive hit on a fresh session still counts once, never again
    const mgr = new SessionAndAlertManager();
    const base = { ip: '192.0.2.99', nowIso: new Date(T0).toISOString(), category: 'export_job' as const, artexIndicators: [], isCredentialAttempt: false, canaryReplayCount: 0, aiAgentScore: 15, burstCount2s: 0, bytesServed: 0, tokensBurned: 0, dripMs: 0 };
    assert.equal(mgr.recordHit({ ...base, passive: true }).session.hitCount, 1);
    assert.equal(mgr.recordHit({ ...base, passive: true }).session.hitCount, 1);
    assert.equal(mgr.recordHit(base).session.hitCount, 2);
  });

  it('a canary replayed on a poll is still classified as a CRITICAL replay', async () => {
    const created = JSON.parse((await hit(new TarpitEngine(cfg), idx.jobBasePath, { method: 'POST' })).text) as { status_url: string };
    const token = k8sServiceAccountToken(cfg, windowId);
    const r = await hit(new TarpitEngine(cfg), created.status_url, { headers: { authorization: `Bearer ${token}` } }, T0 + 5 * SEC);
    assert.equal(r.status, 200);
    assert.equal(r.event!.severity, 'critical');
    assert.ok(r.event!.artexIndicators.includes('canary:replayed:k8s_sa_token'));
  });

  it('job lure classification is a floor: bursty / known-agent POSTs and forged-id probes escalate to critical', async () => {
    const engine = new TarpitEngine(cfg);
    const ip = '192.0.2.123';
    const ua = { 'user-agent': 'artex-enrich/2.0' };
    const sevs: string[] = [];
    const reasons: string[] = [];
    let statusUrl = '';
    for (let i = 0; i < 12; i++) {
      const post = await hit(engine, idx.jobBasePath, { method: 'POST', headers: ua }, T0 + i * 100, ip);
      assert.equal(post.status, 202);
      statusUrl ||= (JSON.parse(post.text) as { status_url: string }).status_url;
      sevs.push(post.event!.severity);
      reasons.push(post.event!.triggerReason);
      const forged = await hit(engine, `${idx.jobBasePath}/job_${i}`, { headers: ua }, T0 + i * 100 + 50, ip);
      assert.equal(forged.status, 404);
      sevs.push(forged.event!.severity);
      reasons.push(forged.event!.triggerReason);
    }
    assert.ok(sevs.every((s) => s === 'critical'), sevs.join(','));
    assert.ok(!reasons.includes('export_job_requested_in_tarpit') && !reasons.includes('export_job_probe'), reasons.join(','));

    // Bursty plain POSTs (no agent UA) also escalate past the 'high' floor
    const burstEngine = new TarpitEngine(cfg);
    let last = '';
    for (let i = 0; i < 12; i++) last = (await hit(burstEngine, idx.jobBasePath, { method: 'POST' }, T0 + i * 50, '192.0.2.124')).event!.severity;
    assert.equal(last, 'critical');

    // A single quiet POST keeps the floor (high) and a single forged-id probe keeps medium
    const quiet = await hit(new TarpitEngine(cfg), idx.jobBasePath, { method: 'POST' }, T0, '192.0.2.125');
    assert.equal(quiet.event!.severity, 'high');
    assert.equal(quiet.event!.triggerReason, 'export_job_requested_in_tarpit');
    const probe = await hit(new TarpitEngine(cfg), `${idx.jobBasePath}/job_1`, {}, T0, '192.0.2.126');
    assert.equal(probe.event!.severity, 'medium');
    assert.equal(probe.event!.triggerReason, 'export_job_probe');

    // Valid polls stay pinned medium even from a known agent UA
    const poll = await hit(engine, statusUrl, { headers: ua }, T0 + 5 * SEC, ip);
    assert.equal(poll.status, 200);
    assert.equal(poll.event!.severity, 'medium');
    assert.equal(poll.event!.triggerReason, 'export_job_polled_in_tarpit');
  });

  it('an expired job id is not a passive poll: it feeds cadence and the session hit count', async () => {
    const created = await buildJobLureResponse({ config: cfg, windowId, method: 'POST', subPath: '/', jobBasePath: idx.jobBasePath, nowMs: T0 });
    const id = (JSON.parse(created.body) as { job_id: string }).job_id;
    const expired = await pollExportJob(cfg, id, T0 + (JOB_MAX_AGE_SEC + 10) * SEC);
    assert.equal(expired.status, 410);
    assert.equal(expired.isPoll, false);
    const engine = new TarpitEngine(cfg);
    const ip = '192.0.2.130';
    const at = T0 + (JOB_MAX_AGE_SEC + 10) * SEC;
    let r: Hit | undefined;
    for (let i = 0; i < 4; i++) r = await hit(engine, `${idx.jobBasePath}/${id}`, {}, at + i * 100, ip);
    assert.equal(r!.status, 410);
    assert.equal(r!.event!.session.hitCount, 4);
    assert.ok(r!.event!.burstCount2s > 0);
  });

  it('ENABLE_AI_LURES=false: job paths are plain misses, never decoy candidates, and nothing advertises them', async () => {
    const off = makeConfig({ organizationHint: 'acme', enableAiLures: false });
    const engine = new TarpitEngine(off, { standalone: true });
    const created = JSON.parse((await hit(new TarpitEngine(cfg), idx.jobBasePath, { method: 'POST' })).text) as { status_url: string };
    for (const [p, method] of [[idx.jobBasePath, 'POST'], [created.status_url, 'GET']] as const) {
      assert.equal(engine.isDecoyCandidate(new URL(p, BASE), method, T0), false, p);
      const r = await hit(engine, p, { method }, T0 + 5 * SEC);
      assert.equal(r.matched, false, p);
      assert.equal(r.status, 0);
    }
    assert.equal(lureIndexFor(off, windowId), null);
    assert.equal(buildDecoyCatalog(off, T0, 0).lures.length, 0);
    assert.equal(new TarpitEngine(cfg).isDecoyCandidate(new URL(idx.jobBasePath, BASE), 'POST', T0), true);
  });
});
