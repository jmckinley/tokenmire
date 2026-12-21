import type { AlertSeverity, AttackerSessionSummary, CanaryArtifact, TarpitConfig, TarpitEvent } from './types.ts';
import { createRng, randHex } from './prng.ts';

export type SiemFormat = 'ndjson' | 'cef' | 'ecs' | 'ocsf';

const SEVERITY_RANK: Record<AlertSeverity, number> = {
  medium: 1,
  high: 2,
  critical: 3,
};

function cefEscape(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function cefExtEscape(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/=/g, '\\=').replace(/\r?\n/g, ' ');
}

/**
 * Formats a TarpitEvent as ArcSight Common Event Format (CEF) for Splunk, QRadar, Sentinel, ArcSight.
 */
export function formatCefEvent(event: TarpitEvent): string {
  const cefSeverity = event.severity === 'critical' ? 9 : event.severity === 'high' ? 7 : 4;
  const sigId = cefEscape(event.triggerReason);
  const name = cefEscape(`TokenMire Trap Hit (${event.category})`);

  const extensions = [
    `src=${cefExtEscape(event.ip)}`,
    `request=${cefExtEscape(event.path + event.query)}`,
    `requestMethod=${cefExtEscape(event.method)}`,
    `requestClientApplication=${cefExtEscape(event.userAgent || 'unknown')}`,
    `out=${event.estimatedBytesServed}`,
    `cn1=${event.estimatedTokensBurned}`,
    `cn1Label=EstimatedTokensBurned`,
    `cn2=${event.session.hitCount}`,
    `cn2Label=SessionHitCount`,
    `cn3=${event.session.labyrinthHits}`,
    `cn3Label=SessionLabyrinthHops`,
    `cs1=${cefExtEscape(event.category)}`,
    `cs1Label=DecoyCategory`,
    `cs2=${cefExtEscape(event.artexIndicators.join(',') || 'none')}`,
    `cs2Label=ArtexIndicators`,
    `rt=${Date.parse(event.timestamp)}`,
  ].join(' ');

  return `CEF:0|TokenMire|TarpitEngine|2.0|${sigId}|${name}|${cefSeverity}|${extensions}`;
}

/**
 * Formats a TarpitEvent as Elastic Common Schema (ECS) JSON for Elastic, Datadog, Chronicle, Sentinel.
 */
export function formatEcsEvent(event: TarpitEvent): Record<string, unknown> {
  return {
    '@timestamp': event.timestamp,
    ecs: { version: '8.11.0' },
    event: {
      kind: 'alert',
      category: ['intrusion_detection', 'web'],
      type: ['indicator', 'access'],
      action: event.triggerReason,
      severity: event.severity === 'critical' ? 90 : event.severity === 'high' ? 70 : 40,
      risk_score: event.severity === 'critical' ? 95 : event.severity === 'high' ? 75 : 50,
      outcome: 'success',
    },
    source: { ip: event.ip },
    http: {
      request: { method: event.method },
      response: { status_code: event.statusCode, bytes: event.estimatedBytesServed },
    },
    url: { path: event.path, query: event.query.replace(/^\?/, '') },
    user_agent: { original: event.userAgent },
    threat: {
      framework: 'ARTEX / Agentic Offensive Framework',
      indicator: {
        type: 'ipv4-addr',
        ip: event.ip,
        description: event.artexIndicators.join(', ') || 'Polymorphic decoy path hit',
      },
    },
    artex_tarpit: {
      category: event.category,
      window_id: event.windowId,
      estimated_tokens_burned: event.estimatedTokensBurned,
      estimated_drip_ms: event.estimatedDripMs,
      indicators: event.artexIndicators,
      session: event.session,
    },
  };
}

export function formatNdjson(events: readonly TarpitEvent[]): string {
  if (events.length === 0) return '';
  return events.map((e) => JSON.stringify(e)).join('\n') + '\n';
}

export function formatEcsNdjson(events: readonly TarpitEvent[]): string {
  if (events.length === 0) return '';
  return events.map((e) => JSON.stringify(formatEcsEvent(e))).join('\n') + '\n';
}

export function formatCefFeed(events: readonly TarpitEvent[]): string {
  if (events.length === 0) return '';
  return events.map((e) => formatCefEvent(e)).join('\n') + '\n';
}

/**
 * Formats a TarpitEvent as OCSF v1.3 Detection Finding (class_uid: 2004, category_uid: 2)
 * for AWS Security Lake, Splunk, Datadog, and CrowdStrike.
 */
export function formatOcsfEvent(event: TarpitEvent): Record<string, unknown> {
  const severityId = event.severity === 'critical' ? 5 : event.severity === 'high' ? 4 : 3;
  return {
    metadata: {
      version: '1.3.0',
      product: { name: 'TokenMire', vendor_name: 'TokenMire', version: '2.0' },
    },
    class_uid: 2004,
    class_name: 'Detection Finding',
    category_uid: 2,
    category_name: 'Findings',
    activity_id: 1,
    activity_name: 'Create',
    type_uid: 200401,
    severity_id: severityId,
    severity: event.severity,
    status_id: 1,
    status: 'New',
    time: Date.parse(event.timestamp),
    confidence_score: event.aiAgentScore,
    message: `Autonomous agent trapped in ARTEX Tarpit (${event.triggerReason}): ${event.ip} -> ${event.method} ${event.path}`,
    finding_info: {
      uid: `artex-tarpit:${event.ip}:${Date.parse(event.timestamp)}`,
      title: `ARTEX Tarpit Hit (${event.category})`,
      types: [event.triggerReason, ...event.artexIndicators],
      analytic: {
        name: 'ARTEX Polymorphic Tarpit Engine',
        type_id: 1,
        type: 'Rule',
      },
    },
    src_endpoint: {
      ip: event.ip,
      ...(event.fingerprint?.asn ? { autonomous_system: { number: event.fingerprint.asn, name: event.fingerprint.asOrg } } : {}),
    },
    http_request: {
      http_method: event.method,
      url: { path: event.path, query_string: event.query.replace(/^\?/, '') },
      user_agent: event.userAgent,
    },
    observables: [
      { name: 'src_endpoint.ip', type_id: 2, type: 'IP Address', value: event.ip },
      ...(event.fingerprint?.ja4 ? [{ name: 'tls.ja4', type_id: 30, type: 'Fingerprint', value: event.fingerprint.ja4 }] : []),
    ],
    unmapped: {
      ai_agent_score: event.aiAgentScore,
      canary_replays: event.canaryReplays,
      inter_request_ms: event.interRequestMs,
      burst_count_2s: event.burstCount2s,
      session: event.session,
    },
  };
}

export function formatOcsfNdjson(events: readonly TarpitEvent[]): string {
  if (events.length === 0) return '';
  return events.map((e) => JSON.stringify(formatOcsfEvent(e))).join('\n') + '\n';
}

function deterministicUuid(seed: string): string {
  const rng = createRng(`stix:${seed}`);
  return `${randHex(rng, 8)}-${randHex(rng, 4)}-4${randHex(rng, 3)}-a${randHex(rng, 3)}-${randHex(rng, 12)}`;
}

/**
 * Generates a STIX 2.1 Threat Intelligence Bundle containing Indicators (IPv4 + JA4),
 * MITRE ATT&CK Attack Patterns (T1595, T1110, T1552), and Relationships for MISP, OpenCTI, Sentinel TI.
 */
export function formatStixBundle(
  sessions: readonly AttackerSessionSummary[],
  nowIso = new Date().toISOString(),
): Record<string, unknown> {
  const objects: Array<Record<string, unknown>> = [];

  const identityId = `identity--${deterministicUuid('artex-tarpit-producer')}`;
  objects.push({
    type: 'identity',
    spec_version: '2.1',
    id: identityId,
    created: nowIso,
    modified: nowIso,
    name: 'TokenMire Sensor',
    identity_class: 'system',
  });

  const attackPatterns = [
    { key: 'T1595', name: 'Active Scanning (Autonomous AI Recon)' },
    { key: 'T1110', name: 'Brute Force / Credential Submission' },
    { key: 'T1552', name: 'Unsecured Credentials (Canary Replay)' },
  ];
  const apIds = new Map<string, string>();
  for (const ap of attackPatterns) {
    const apId = `attack-pattern--${deterministicUuid(ap.key)}`;
    apIds.set(ap.key, apId);
    objects.push({
      type: 'attack-pattern',
      spec_version: '2.1',
      id: apId,
      created: nowIso,
      modified: nowIso,
      name: ap.name,
      external_references: [{ source_name: 'mitre-attack', external_id: ap.key }],
    });
  }

  for (const s of sessions) {
    if (s.ip === 'unknown') continue;
    const indId = `indicator--${deterministicUuid(`ip:${s.ip}`)}`;
    const isIpv6 = s.ip.includes(':');
    const escapedIp = s.ip.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
    const ipPattern = isIpv6 ? `[ipv6-addr:value = '${escapedIp}']` : `[ipv4-addr:value = '${escapedIp}']`;
    const validUntil = new Date(Date.parse(s.lastSeen) + 7 * 86_400_000).toISOString();

    objects.push({
      type: 'indicator',
      spec_version: '2.1',
      id: indId,
      created_by_ref: identityId,
      created: s.firstSeen,
      modified: s.lastSeen,
      name: `TokenMire Attacker IP ${s.ip}`,
      description: `Trapped in polymorphic tarpit (${s.hitCount} hits, ${s.labyrinthHits} labyrinth hops, ${s.canaryReplays} canary replays, AI score ${s.maxAiAgentScore}/100).`,
      indicator_types: ['malicious-activity', 'anomalous-activity'],
      pattern: ipPattern,
      pattern_type: 'stix',
      valid_from: s.firstSeen,
      valid_until: validUntil,
      confidence: s.maxAiAgentScore,
      labels: ['artex', 'agentic-offensive-framework', ...s.indicators],
    });

    const targetTechnique = s.canaryReplays > 0 ? 'T1552' : s.credentialAttempts > 0 ? 'T1110' : 'T1595';
    const targetApId = apIds.get(targetTechnique)!;
    objects.push({
      type: 'relationship',
      spec_version: '2.1',
      id: `relationship--${deterministicUuid(`${indId}:${targetApId}`)}`,
      created: s.firstSeen,
      modified: s.lastSeen,
      relationship_type: 'indicates',
      source_ref: indId,
      target_ref: targetApId,
    });
  }

  return {
    type: 'bundle',
    id: `bundle--${deterministicUuid(nowIso)}`,
    objects,
  };
}

/**
 * Exports all synthetic canary assets handed out by this tarpit, along with ready-to-use
 * AWS CloudTrail / SIEM watchlist queries so SOCs catch cross-channel credential use.
 */
export function formatCanaryFeed(canaries: readonly CanaryArtifact[]): Record<string, unknown> {
  const awsKeys = [...new Set(canaries.filter((c) => c.type === 'aws_access_key').map((c) => c.value))];
  const jwtJtis = [...new Set(canaries.filter((c) => c.type === 'jwt_jti').map((c) => c.value))];

  return {
    schema: 'tokenmire.canaries.v1',
    generated_at: new Date().toISOString(),
    total_canaries: canaries.length,
    watchlists: {
      aws_access_key_ids: awsKeys,
      jwt_jtis: jwtJtis,
    },
    detection_queries: {
      aws_cloudtrail_kql: awsKeys.length
        ? `AWSCloudTrail | where UserIdentityAccessKeyId in (${awsKeys.slice(0, 50).map((k) => `"${k}"`).join(', ')})`
        : '// No AWS canary keys issued yet',
      splunk_cloudtrail: awsKeys.length
        ? `index=aws_cloudtrail userIdentity.accessKeyId IN (${awsKeys.slice(0, 50).map((k) => `"${k}"`).join(', ')})`
        : '| makeresults | eval note="No AWS canary keys issued yet"',
    },
    artifacts: canaries,
  };
}

export function formatIocBlocklist(
  sessions: readonly AttackerSessionSummary[],
  minSeverity: AlertSeverity = 'medium',
  eventsByIp?: ReadonlyMap<string, AlertSeverity>,
): string {
  const minRank = SEVERITY_RANK[minSeverity];
  const ips: string[] = [];
  for (const s of sessions) {
    if (s.ip === 'unknown') continue;
    const sev = eventsByIp?.get(s.ip) ?? (s.hitCount >= 3 || s.credentialAttempts > 0 ? 'critical' : s.labyrinthHits > 0 ? 'high' : 'medium');
    if (SEVERITY_RANK[sev] >= minRank) {
      ips.push(s.ip);
    }
  }
  return ips.join('\n') + (ips.length > 0 ? '\n' : '');
}

/**
 * Bounded in-memory event ring buffer + aggregate counters for live dashboard & pull SIEM feeds.
 */
export class TelemetryStore {
  private readonly events: TarpitEvent[] = [];
  private readonly maxEvents: number;
  private readonly maxTrackedIps = 2000;
  private readonly maxSeverityByIp = new Map<string, AlertSeverity>();
  private totalHits = 0;
  private totalTokensBurned = 0;
  private totalTimeTrappedMs = 0;
  private totalCritical = 0;

  constructor(maxEvents = 1000) {
    this.maxEvents = maxEvents;
  }

  record(event: TarpitEvent): void {
    this.totalHits += 1;
    this.totalTokensBurned += event.estimatedTokensBurned;
    this.totalTimeTrappedMs += event.estimatedDripMs;
    if (event.severity === 'critical') this.totalCritical += 1;

    const prevSev = this.maxSeverityByIp.get(event.ip);
    if (prevSev) {
      this.maxSeverityByIp.delete(event.ip);
    } else if (this.maxSeverityByIp.size >= this.maxTrackedIps) {
      const oldest = this.maxSeverityByIp.keys().next().value;
      if (oldest) this.maxSeverityByIp.delete(oldest);
    }
    const nextSev = !prevSev || SEVERITY_RANK[event.severity] > SEVERITY_RANK[prevSev] ? event.severity : prevSev;
    this.maxSeverityByIp.set(event.ip, nextSev);

    this.events.push(event);
    if (this.events.length > this.maxEvents) {
      this.events.shift();
    }
  }

  getEvents(sinceIso?: string, limit = 200): TarpitEvent[] {
    let filtered = this.events;
    if (sinceIso) {
      const sinceMs = Date.parse(sinceIso);
      if (Number.isFinite(sinceMs)) {
        filtered = filtered.filter((e) => Date.parse(e.timestamp) > sinceMs);
      }
    }
    return filtered.slice(-Math.max(1, Math.min(limit, this.maxEvents)));
  }

  getMaxSeverityMap(): ReadonlyMap<string, AlertSeverity> {
    return this.maxSeverityByIp;
  }

  getTotals() {
    return {
      totalHits: this.totalHits,
      totalTokensBurned: this.totalTokensBurned,
      totalTimeTrappedMs: this.totalTimeTrappedMs,
      totalCritical: this.totalCritical,
      bufferedEvents: this.events.length,
    };
  }
}

/**
 * Push-based SIEM forwarder (Splunk HEC, Sentinel DCR, Datadog Logs, Cribl, generic HTTP).
 * Sends every trapped event independently of human Slack/PagerDuty cooldowns.
 */
export class SiemPushForwarder {
  private readonly fetchFn: typeof fetch;

  constructor(options?: { fetchFn?: typeof fetch }) {
    this.fetchFn = options?.fetchFn ?? fetch;
  }

  async push(config: TarpitConfig, event: TarpitEvent): Promise<boolean> {
    if (!config.siemPushUrl) return false;

    const headers: Record<string, string> = {};
    if (config.siemPushToken) {
      // Support both "Splunk <token>" (HEC) and standard "Bearer <token>"
      headers.Authorization = config.siemPushToken.includes(' ')
        ? config.siemPushToken
        : `Bearer ${config.siemPushToken}`;
    }

    let body: string;
    if (config.siemPushFormat === 'cef') {
      headers['Content-Type'] = 'text/plain; charset=utf-8';
      body = formatCefEvent(event);
    } else if (config.siemPushFormat === 'ecs') {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(formatEcsEvent(event));
    } else if (config.siemPushFormat === 'ocsf') {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(formatOcsfEvent(event));
    } else {
      headers['Content-Type'] = 'application/x-ndjson';
      body = JSON.stringify(event);
    }

    try {
      const res = await this.fetchFn(config.siemPushUrl, {
        method: 'POST',
        headers,
        signal: AbortSignal.timeout(5000),
        body,
      });
      return res.ok;
    } catch {
      return false;
    }
  }
}
