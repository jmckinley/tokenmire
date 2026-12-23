import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { AlertSeverity, DecoyCategory, TarpitConfig, TarpitEvent } from '../src/core/types.ts';
import {
  formatCanaryFeed,
  formatCefEvent,
  formatEcsEvent,
  formatIocBlocklist,
  formatOcsfEvent,
  formatStixBundle,
} from '../src/core/siem.ts';
import { formatAlertPayload } from '../src/core/alerting.ts';

const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ISO_8601_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

const ALL_CATEGORIES: DecoyCategory[] = [
  'env_config',
  'admin_portal',
  'api_schema',
  'backup_dump',
  'debug_telemetry',
  'graphql_internal',
  'crypto_infra',
  'labyrinth_hop',
];

function makeSampleEvent(overrides: Partial<TarpitEvent> = {}): TarpitEvent {
  const ip = overrides.ip ?? '203.0.113.77';
  const severity: AlertSeverity = overrides.severity ?? 'critical';
  return {
    timestamp: '2026-12-22T15:30:00.000Z',
    ip,
    method: 'GET',
    path: '/config/payments_prod.env',
    query: '?cursor=abc123&page=2',
    category: 'env_config',
    statusCode: 200,
    userAgent: 'Mozilla/5.0 (compatible; ArtexBot/1.0)',
    artexIndicators: ['ua:artex', 'canary:replayed:aws_access_key'],
    aiAgentScore: 90,
    interRequestMs: 140,
    burstCount2s: 4,
    canaryReplays: [{ type: 'aws_access_key', value: 'AKIATEST1234567890AB', originallyIssuedToIp: '198.51.100.1' }],
    fingerprint: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', asn: 14061, asOrg: 'DigitalOcean, LLC', country: 'US' },
    estimatedBytesServed: 1200,
    estimatedTokensBurned: 300,
    estimatedDripMs: 850,
    windowId: 20810,
    epoch: 2,
    severity,
    triggerReason: 'canary_asset_replayed_by_agent',
    session: {
      ip,
      clusterKey: 'ja4:t13d1516h2_8daaf6152771_e5627efa2ab1',
      firstSeen: '2026-12-22T15:29:00.000Z',
      lastSeen: '2026-12-22T15:30:00.000Z',
      hitCount: 4,
      labyrinthHits: 2,
      credentialAttempts: 1,
      canaryReplays: 1,
      maxAiAgentScore: 90,
      categoriesVisited: ['env_config', 'labyrinth_hop'],
      totalBytesServed: 4800,
      totalTokensBurned: 1200,
      totalTimeTrappedMs: 3400,
      indicators: ['ua:artex', 'canary:replayed:aws_access_key'],
      fingerprint: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', asn: 14061, asOrg: 'DigitalOcean, LLC', country: 'US' },
    },
    ...overrides,
  };
}

describe('Strict Data Standards & Schema Conformance Validator Suite', () => {
  it('validates ArcSight CEF v0 format across all categories, severities, and injection characters', () => {
    for (const category of ALL_CATEGORIES) {
      for (const severity of ['medium', 'high', 'critical'] as const) {
        const ev = makeSampleEvent({
          category,
          severity,
          path: '/a|b\\c=d\r\n\x00',
          userAgent: 'UA|pipe=eq\r\n\x07',
        });
        const cef = formatCefEvent(ev);
        assert.ok(!/[\x00-\x1f\x7f]/.test(cef), 'CEF must contain zero control characters');
        // Validate the 7-pipe CEF header followed by the extension field
        const hdrMatch = cef.match(/^CEF:0\|(TokenMire)\|(TarpitEngine)\|(1\.0\.0)\|([^|]+)\|([^|]+)\|([479])\|(.+)$/);
        assert.ok(hdrMatch, `Invalid CEF header structure: ${cef}`);
        assert.ok(hdrMatch![7]!.includes('src='), 'CEF extension must include src=');
      }
    }
  });

  it('validates Elastic Common Schema (ECS 8.11.0) across IPv4, IPv6, and unknown IPs', () => {
    for (const ip of ['203.0.113.10', '2001:db8::abcd', 'unknown']) {
      const ecs = formatEcsEvent(makeSampleEvent({ ip })) as Record<string, unknown>;
      assert.match(String(ecs['@timestamp']), ISO_8601_RE);
      assert.deepEqual(ecs.ecs, { version: '8.11.0' });

      const threat = ecs.threat as { indicator: { type?: string; ip?: string } };
      if (ip === 'unknown') {
        assert.equal('source' in ecs, false, 'ECS must omit source.ip for unknown IP');
        assert.equal('ip' in threat.indicator, false);
        assert.equal('type' in threat.indicator, false);
      } else {
        assert.deepEqual(ecs.source, { ip });
        assert.equal(threat.indicator.ip, ip);
        assert.equal(threat.indicator.type, ip.includes(':') ? 'ipv6-addr' : 'ipv4-addr');
      }
    }
  });

  it('validates OCSF v1.3.0 Detection Finding (class_uid 2004) schema strictly', () => {
    const ALLOWED_TOP_LEVEL = new Set([
      'metadata',
      'class_uid',
      'class_name',
      'category_uid',
      'category_name',
      'activity_id',
      'activity_name',
      'type_uid',
      'severity_id',
      'severity',
      'status_id',
      'status',
      'time',
      'confidence_id',
      'confidence_score',
      'message',
      'finding_info',
      'evidences',
      'observables',
      'unmapped',
    ]);

    for (const severity of ['medium', 'high', 'critical'] as const) {
      const ocsf = formatOcsfEvent(makeSampleEvent({ severity })) as Record<string, unknown>;
      for (const k of Object.keys(ocsf)) {
        assert.ok(ALLOWED_TOP_LEVEL.has(k), `Unexpected top-level OCSF key: ${k}`);
      }
      assert.equal(ocsf.class_uid, 2004);
      assert.equal(ocsf.category_uid, 2);
      assert.equal(ocsf.type_uid, 200401);
      assert.ok(['Medium', 'High', 'Critical'].includes(String(ocsf.severity)));
      assert.ok([3, 4, 5].includes(Number(ocsf.severity_id)));
      assert.ok([1, 2, 3].includes(Number(ocsf.confidence_id)));
      assert.equal(typeof ocsf.time, 'number');
      assert.ok(Number.isInteger(ocsf.time));
      const evidences = ocsf.evidences as Array<{ src_endpoint?: { ip?: string }; http_request?: Record<string, unknown> }>;
      assert.equal(evidences.length, 1);
      assert.ok(evidences[0]!.http_request);
      assert.equal(evidences[0]!.src_endpoint?.ip, '203.0.113.77');
    }
  });

  it('validates STIX 2.1 bundle referential integrity, UUIDv4 IDs, ISO timestamps, and IPv4/IPv6 patterns', () => {
    const s1 = makeSampleEvent({ ip: '198.51.100.44' }).session;
    const s2 = makeSampleEvent({ ip: '2001:db8::99', canaryReplays: [], triggerReason: 'initial_decoy_hit' }).session;
    const sUnknown = makeSampleEvent({ ip: 'unknown' }).session;

    const bundle = formatStixBundle([s1, s2, sUnknown], '2026-12-22T16:00:00.000Z') as {
      type: string;
      id: string;
      objects: Array<Record<string, unknown>>;
    };

    assert.equal(bundle.type, 'bundle');
    assert.ok(bundle.id.startsWith('bundle--'));
    assert.match(bundle.id.slice('bundle--'.length), UUID_V4_RE);

    const ids = new Set<string>();
    for (const obj of bundle.objects) {
      assert.equal(obj.spec_version, '2.1');
      const id = String(obj.id);
      const [, uuid] = id.split('--');
      assert.match(uuid!, UUID_V4_RE, `Invalid STIX UUIDv4: ${id}`);
      assert.match(String(obj.created), ISO_8601_RE);
      assert.match(String(obj.modified), ISO_8601_RE);
      ids.add(id);
    }

    // Referential integrity: every relationship source_ref & target_ref must exist in bundle
    const relationships = bundle.objects.filter((o) => o.type === 'relationship');
    assert.equal(relationships.length, 2, 'unknown IP must be skipped from STIX indicators');
    for (const rel of relationships) {
      assert.ok(ids.has(String(rel.source_ref)), `Missing source_ref ${rel.source_ref}`);
      assert.ok(ids.has(String(rel.target_ref)), `Missing target_ref ${rel.target_ref}`);
    }

    const indicators = bundle.objects.filter((o) => o.type === 'indicator');
    assert.ok(indicators.some((i) => String(i.pattern).startsWith("[ipv4-addr:value = '198.51.100.44']")));
    assert.ok(indicators.some((i) => String(i.pattern).startsWith("[ipv6-addr:value = '2001:db8::99']")));
  });

  it('validates Slack, Discord, PagerDuty, Canary Watchlist, and IOC Blocklist payload constraints', () => {
    const longEvent = makeSampleEvent({
      path: '/' + 'p'.repeat(400),
      triggerReason: 'r'.repeat(200),
      artexIndicators: ['<!channel>', '<https://evil.test|click>'],
    });

    const baseCfg: TarpitConfig = { ...DEFAULT_CONFIG, seed: 'std-alert-seed', pagerDutyRoutingKey: 'pd-key-123' };

    const slack = formatAlertPayload({ ...baseCfg, alertFormat: 'slack' }, longEvent) as {
      text: string;
      blocks: Array<{ type: string; text?: { text: string }; fields?: Array<{ text: string }> }>;
    };
    assert.ok(slack.blocks[0]!.text!.text.length <= 150, 'Slack header text must be <= 150 chars');
    assert.ok(!JSON.stringify(slack).includes('<!channel>'), 'Slack mrkdwn must escape < and >');

    const discord = formatAlertPayload({ ...baseCfg, alertFormat: 'discord' }, longEvent) as {
      content: string;
      allowed_mentions: { parse: string[] };
      embeds: Array<{ fields: unknown[] }>;
    };
    assert.deepEqual(discord.allowed_mentions, { parse: [] });
    assert.ok(discord.content.length <= 2000);
    assert.ok(discord.embeds[0]!.fields.length <= 25);

    const pd = formatAlertPayload({ ...baseCfg, alertFormat: 'pagerduty' }, longEvent) as {
      routing_key: string;
      event_action: string;
      payload: { summary: string; severity: string };
    };
    assert.equal(pd.routing_key, 'pd-key-123');
    assert.equal(pd.event_action, 'trigger');
    assert.ok(pd.payload.summary.length <= 1024);
    assert.ok(['critical', 'error', 'warning', 'info'].includes(pd.payload.severity));

    const canaryFeed = formatCanaryFeed([
      { type: 'aws_access_key', value: 'AKIATEST1234567890AB', issuedToIp: '198.51.100.1', issuedPath: '/.env', issuedAt: '2026-12-22T00:00:00.000Z' },
    ]) as { schema: string; total_canaries: number; watchlists: { aws_access_key_ids: string[] } };
    assert.equal(canaryFeed.schema, 'tokenmire.canaries.v1');
    assert.equal(canaryFeed.total_canaries, 1);
    assert.deepEqual(canaryFeed.watchlists.aws_access_key_ids, ['AKIATEST1234567890AB']);

    const ioc = formatIocBlocklist([longEvent.session], 'critical');
    assert.equal(ioc.trim(), '203.0.113.77');
  });
});
