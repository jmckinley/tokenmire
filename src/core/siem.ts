import type { AlertSeverity, AttackerSessionSummary, CanaryArtifact, SiemFormat, TarpitConfig, TarpitEvent } from './types.ts';
import { createRng, hashString, randHex } from './prng.ts';
import { fetchWithRetry, SIEM_BREAKER_THRESHOLD } from './http-retry.ts';
import { isValidIp } from './client-ip.ts';
import type { RetryOptions } from './http-retry.ts';
import {
  MITRE_ATTACK_VERSION,
  MITRE_TACTIC_IDS,
  MITRE_TECHNIQUES,
  mitreOf,
  parentTechniqueId,
  parentTechniqueName,
  subTechniqueName,
  techniqueUrl,
} from './mitre.ts';
import type { MitreAttackTechnique } from './types.ts';

export type { SiemFormat };

/** Product version stamped into CEF headers and OCSF metadata (matches package.json from v1.2.0). */
export const PRODUCT_VERSION = '1.5.0';
const STIX_STATIC_CREATED = '2026-01-01T00:00:00.000Z';

const SEVERITY_RANK: Record<AlertSeverity, number> = {
  medium: 1,
  high: 2,
  critical: 3,
};

/**
 * Everything a line-oriented collector may treat as a record break: C0 and C1 controls (0x85 NEL arrives as a
 * raw header byte) and the Unicode line / paragraph separators. Flattened so one event is always one CEF line.
 */
const CEF_LINE_BREAKS = /[\x00-\x1f\x7f-\x9f\u2028\u2029]+/g;

function cefEscape(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(CEF_LINE_BREAKS, ' ');
}

function cefExtEscape(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/=/g, '\\=').replace(CEF_LINE_BREAKS, ' ');
}

/**
 * Formats a TarpitEvent as ArcSight Common Event Format (CEF) for Splunk, QRadar, Sentinel, ArcSight.
 */
export function formatCefEvent(event: TarpitEvent): string {
  const cefSeverity = event.severity === 'critical' ? 9 : event.severity === 'high' ? 7 : 4;
  const sigId = cefEscape(event.triggerReason);
  const name = cefEscape(`TokenMire Trap Hit (${event.category})`);
  const mitre = mitreOf(event).mitreAttack;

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
    // cs5 / cs6 stay AgentProtocol (their established contract); MITRE ATT&CK ids ride in cs4
    ...(mitre.length > 0 ? [`cs4=${cefExtEscape(mitre.map((t) => t.id).join(','))}`, `cs4Label=MitreAttack`] : []),
    ...(event.agentProtocol
      ? [
          `cs5=${cefExtEscape(`${event.agentProtocol.kind}:${event.agentProtocol.method ?? event.agentProtocol.operation ?? '-'}`)}`,
          `cs5Label=AgentProtocol`,
          `cs6=${cefExtEscape(event.agentProtocol.tool ?? event.agentProtocol.model ?? event.agentProtocol.foreignKeyHint ?? '-')}`,
          `cs6Label=AgentProtocolDetail`,
        ]
      : []),
    `rt=${Date.parse(event.timestamp)}`,
  ].join(' ');

  return `CEF:0|TokenMire|TarpitEngine|${PRODUCT_VERSION}|${sigId}|${name}|${cefSeverity}|${extensions}`;
}

/**
 * Formats a TarpitEvent as Elastic Common Schema (ECS) JSON for Elastic, Datadog, Chronicle, Sentinel.
 */
export function formatEcsEvent(event: TarpitEvent): Record<string, unknown> {
  const hasIp = event.ip !== 'unknown';
  const mitre = mitreOf(event);
  const ipType = event.ip.includes(':') ? 'ipv6-addr' : 'ipv4-addr';
  return {
    '@timestamp': event.timestamp,
    ecs: { version: '8.11.0' },
    event: {
      kind: 'alert',
      category: ['intrusion_detection', 'web'],
      type: ['access'],
      action: event.triggerReason,
      severity: event.severity === 'critical' ? 90 : event.severity === 'high' ? 70 : 40,
      risk_score: event.severity === 'critical' ? 95 : event.severity === 'high' ? 75 : 50,
      outcome: 'success',
    },
    ...(hasIp ? { source: { ip: event.ip } } : {}),
    http: {
      request: { method: event.method },
      response: { status_code: event.statusCode, bytes: event.estimatedBytesServed },
    },
    url: { path: event.path, query: event.query.replace(/^\?/, '') },
    user_agent: { original: event.userAgent },
    threat: {
      framework: 'MITRE ATT&CK',
      ...ecsThreatFields(mitre.mitreAttack),
      indicator: {
        ...(hasIp ? { type: ipType, ip: event.ip } : {}),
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
    tokenmire: {
      ...(event.agentProtocol ? { agent_protocol: event.agentProtocol } : {}),
      mitre_engage: mitre.mitreEngage,
    },
  };
}

const unique = <T>(values: readonly T[]): T[] => [...new Set(values)];

/**
 * ECS 8.x threat.* technique fields: threat.technique.* holds parent techniques, threat.technique.subtechnique.*
 * the sub-techniques (ECS models them separately), threat.tactic.* the tactics. All are keyword arrays.
 */
function ecsThreatFields(techniques: readonly MitreAttackTechnique[]): Record<string, unknown> {
  if (techniques.length === 0) return {};
  const subs = techniques.filter((t) => t.id.includes('.'));
  const parents = unique(techniques.map((t) => parentTechniqueId(t.id)));
  const parentName = (id: string) => parentTechniqueName(techniques.find((t) => parentTechniqueId(t.id) === id)!.name);
  const tactics = unique(techniques.map((t) => t.tactic));
  return {
    technique: {
      id: parents,
      name: parents.map(parentName),
      reference: parents.map(techniqueUrl),
      ...(subs.length > 0
        ? {
            subtechnique: {
              id: subs.map((t) => t.id),
              name: subs.map((t) => subTechniqueName(t.name) ?? t.name),
              reference: subs.map((t) => techniqueUrl(t.id)),
            },
          }
        : {}),
    },
    tactic: {
      id: tactics.map((name) => MITRE_TACTIC_IDS[name] ?? ''),
      name: tactics,
      reference: tactics.map((name) => `https://attack.mitre.org/tactics/${MITRE_TACTIC_IDS[name] ?? ''}/`),
    },
  };
}

/** OCSF v1.3 MITRE ATT&CK objects (finding_info.attacks), one per technique. */
function ocsfAttacks(techniques: readonly MitreAttackTechnique[]): Array<Record<string, unknown>> {
  return techniques.map((t) => {
    const sub = t.id.includes('.');
    return {
      version: MITRE_ATTACK_VERSION,
      tactic: { uid: MITRE_TACTIC_IDS[t.tactic] ?? '', name: t.tactic },
      technique: { uid: parentTechniqueId(t.id), name: parentTechniqueName(t.name) },
      ...(sub ? { sub_technique: { uid: t.id, name: subTechniqueName(t.name) ?? t.name } } : {}),
    };
  });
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
  const severityCaption = event.severity === 'critical' ? 'Critical' : event.severity === 'high' ? 'High' : 'Medium';
  const confidenceId = event.aiAgentScore >= 70 ? 3 : event.aiAgentScore >= 40 ? 2 : 1;
  const hasIp = event.ip !== 'unknown';
  const mitre = mitreOf(event);
  const srcEndpoint: Record<string, unknown> = {
    ...(hasIp ? { ip: event.ip } : {}),
    ...(event.fingerprint?.asn ? { autonomous_system: { number: event.fingerprint.asn, name: event.fingerprint.asOrg } } : {}),
  };
  const httpRequest = {
    http_method: event.method,
    url: { path: event.path, query_string: event.query.replace(/^\?/, '') },
    user_agent: event.userAgent,
  };

  return {
    metadata: {
      version: '1.3.0',
      product: { name: 'TokenMire', vendor_name: 'TokenMire', version: PRODUCT_VERSION },
    },
    class_uid: 2004,
    class_name: 'Detection Finding',
    category_uid: 2,
    category_name: 'Findings',
    activity_id: 1,
    activity_name: 'Create',
    type_uid: 200401,
    severity_id: severityId,
    severity: severityCaption,
    status_id: 1,
    status: 'New',
    time: Date.parse(event.timestamp),
    confidence_id: confidenceId,
    confidence_score: event.aiAgentScore,
    message: `Autonomous agent trapped in TokenMire (${event.triggerReason}): ${event.ip} -> ${event.method} ${event.path}`,
    finding_info: {
      uid: `tokenmire:${event.ip}:${Date.parse(event.timestamp)}:${hashString(`${event.method}:${event.path}:${event.query}:${event.session.hitCount}:${event.category}`).toString(16)}`,
      title: `TokenMire Trap Hit (${event.category})`,
      types: [event.triggerReason, ...event.artexIndicators],
      analytic: {
        name: 'TokenMire Polymorphic Tarpit Engine',
        type_id: 1,
        type: 'Rule',
      },
      ...(mitre.mitreAttack.length > 0 ? { attacks: ocsfAttacks(mitre.mitreAttack) } : {}),
    },
    evidences: [
      {
        ...(Object.keys(srcEndpoint).length > 0 ? { src_endpoint: srcEndpoint } : {}),
        http_request: httpRequest,
      },
    ],
    observables: [
      ...(hasIp ? [{ name: 'evidences.src_endpoint.ip', type_id: 2, type: 'IP Address', value: event.ip }] : []),
      ...(event.fingerprint?.ja4 ? [{ name: 'tls.ja4', type_id: 30, type: 'Fingerprint', value: event.fingerprint.ja4 }] : []),
      // OCSF has no ATT&CK observable type: technique ids are carried as type_id 99 (Other)
      ...mitre.mitreAttack.map((t) => ({ name: 'finding_info.attacks.technique.uid', type_id: 99, type: 'Other', value: t.id })),
    ],
    unmapped: {
      ai_agent_score: event.aiAgentScore,
      canary_replays: event.canaryReplays,
      inter_request_ms: event.interRequestMs,
      burst_count_2s: event.burstCount2s,
      session: event.session,
      mitre_engage: mitre.mitreEngage,
      ...(event.agentProtocol ? { agent_protocol: event.agentProtocol } : {}),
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

/** STIX kill-chain phase name of an ATT&CK tactic ("Credential Access" -> "credential-access"). */
function killChainPhase(tactic: string): string {
  return tactic.toLowerCase().replace(/[^a-z]+/g, '-');
}

/** One STIX 2.1 attack-pattern SDO per ATT&CK technique, with its mitre-attack external reference. */
function attackPatternSdo(id: string, name: string, tactic?: string): Record<string, unknown> {
  return {
    type: 'attack-pattern',
    spec_version: '2.1',
    id: `attack-pattern--${deterministicUuid(id)}`,
    created: STIX_STATIC_CREATED,
    modified: STIX_STATIC_CREATED,
    name,
    ...(id.includes('.') ? { x_mitre_is_subtechnique: true } : {}),
    external_references: [{ source_name: 'mitre-attack', external_id: id, url: techniqueUrl(id) }],
    ...(tactic ? { kill_chain_phases: [{ kill_chain_name: 'mitre-attack', phase_name: killChainPhase(tactic) }] } : {}),
  };
}

/**
 * Generates a STIX 2.1 Threat Intelligence Bundle containing IPv4/IPv6 Indicators, MITRE ATT&CK
 * attack-pattern SDOs (every technique TokenMire maps, see mitre.ts, plus the T1595 / T1110 / T1552 parents)
 * and "indicates" Relationships for MISP, OpenCTI, Sentinel TI. With `events`, each indicator is related to
 * the techniques actually observed from its IP; otherwise to one parent technique from its session counters.
 */
export function formatStixBundle(
  sessions: readonly AttackerSessionSummary[],
  nowIso = new Date().toISOString(),
  events?: readonly TarpitEvent[],
): Record<string, unknown> {
  const objects: Array<Record<string, unknown>> = [];

  const identityId = `identity--${deterministicUuid('artex-tarpit-producer')}`;
  objects.push({
    type: 'identity',
    spec_version: '2.1',
    id: identityId,
    created: STIX_STATIC_CREATED,
    modified: STIX_STATIC_CREATED,
    name: 'TokenMire Sensor',
    identity_class: 'system',
  });

  // Parent techniques (stable ids since v1.0) followed by every mapped technique / sub-technique
  const parents: Array<[string, string, string]> = [
    ['T1595', 'Active Scanning', 'Reconnaissance'],
    ['T1110', 'Brute Force', 'Credential Access'],
    ['T1552', 'Unsecured Credentials', 'Credential Access'],
  ];
  const apIds = new Map<string, string>();
  for (const [id, name, tactic] of parents) {
    const sdo = attackPatternSdo(id, name, tactic);
    apIds.set(id, sdo.id as string);
    objects.push(sdo);
  }
  for (const t of Object.values(MITRE_TECHNIQUES)) {
    if (apIds.has(t.id)) continue;
    const sdo = attackPatternSdo(t.id, t.name, t.tactic);
    apIds.set(t.id, sdo.id as string);
    objects.push(sdo);
  }

  const observedByIp = new Map<string, Set<string>>();
  for (const e of events ?? []) {
    if (e.ip === 'unknown') continue;
    let set = observedByIp.get(e.ip);
    if (!set) observedByIp.set(e.ip, (set = new Set<string>()));
    for (const t of mitreOf(e).mitreAttack) set.add(t.id);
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

    const observed = [...(observedByIp.get(s.ip) ?? [])].filter((id) => apIds.has(id));
    const targets = observed.length > 0 ? observed : [s.canaryReplays > 0 ? 'T1552' : s.credentialAttempts > 0 ? 'T1110' : 'T1595'];
    for (const technique of targets) {
      const targetApId = apIds.get(technique)!;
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

/** Operator filters for the pull IOC blocklist (/_tarpit/siem/ioc). */
export interface IocFilterOptions {
  /**
   * Only canary-replayed sessions (use credential-bearing replays or WAF rate-limits; do not expose decoy
   * paths in public img tags).
   */
  canaryOnly?: boolean;
  /** Only IPs seen within the last ttlSec seconds (relative to nowMs). */
  ttlSec?: number;
  /** Clock for ttlSec (default Date.now()). */
  nowMs?: number;
}

/**
 * Only a strict IPv4 / IPv6 literal may enter an automated ban feed: rejects 'unknown', CR/LF/NUL and other
 * control characters, hostnames, CIDRs and anything a corrupted or restored global snapshot might carry.
 */
function isFeedableIp(ip: unknown): ip is string {
  return typeof ip === 'string' && isValidIp(ip);
}

/** ttlSec honoured only as an integer in 1..MAX_IOC_TTL_SEC (direct callers bypass parseIocQuery). */
function validTtlSec(ttlSec: number | undefined): number | undefined {
  return ttlSec !== undefined && Number.isInteger(ttlSec) && ttlSec >= 1 && ttlSec <= MAX_IOC_TTL_SEC ? ttlSec : undefined;
}

/**
 * Newline-separated attacker IPs for WAF / firewall pull blocklists. Strictly passive: the operator's tooling
 * pulls this feed; TokenMire never pushes a block anywhere.
 */
export function formatIocBlocklist(
  sessions: readonly AttackerSessionSummary[],
  minSeverity: AlertSeverity = 'medium',
  eventsByIp?: ReadonlyMap<string, AlertSeverity>,
  filters: IocFilterOptions = {},
): string {
  const minRank = SEVERITY_RANK[minSeverity];
  const nowMs = filters.nowMs ?? Date.now();
  const ttlSec = validTtlSec(filters.ttlSec);
  const ttlMs = ttlSec !== undefined ? ttlSec * 1000 : undefined;
  const ips: string[] = [];
  const seen = new Set<string>();
  for (const s of sessions) {
    if (!isFeedableIp(s.ip) || seen.has(s.ip)) continue;
    if (filters.canaryOnly && s.canaryReplays <= 0) continue;
    if (ttlMs !== undefined) {
      const last = Date.parse(s.lastSeen);
      if (!Number.isFinite(last) || nowMs - last > ttlMs) continue;
    }
    const hasStaticIndicator = s.indicators.some((i) => !i.startsWith('behavior:'));
    const fallbackSev: AlertSeverity =
      s.canaryReplays > 0 || s.credentialAttempts > 0 || hasStaticIndicator || s.hitCount >= 3 || s.labyrinthHits >= 2
        ? 'critical'
        : s.labyrinthHits > 0
          ? 'high'
          : 'medium';
    const sev = eventsByIp?.get(s.ip) ?? fallbackSev;
    if (SEVERITY_RANK[sev] >= minRank) {
      seen.add(s.ip);
      ips.push(s.ip);
    }
  }
  return ips.join('\n') + (ips.length > 0 ? '\n' : '');
}

/** CrowdSec LAPI / HTTP-list compatible decision object (strictly passive pull feed). */
export interface CrowdSecDecision {
  origin: 'tokenmire';
  type: 'ban';
  scope: 'Ip';
  value: string;
  duration: string;
  scenario: string;
  simulated: false;
}

/**
 * CrowdSec-compatible JSON decision feed (/_tarpit/siem/crowdsec). Uses the exact same fail-closed
 * min_severity, canary_only, and ttl_sec filters as formatIocBlocklist. Default decision duration is
 * ttlSec when supplied, otherwise 14400s (4 hours).
 */
export function formatCrowdSecDecisions(
  sessions: readonly AttackerSessionSummary[],
  minSeverity: AlertSeverity = 'medium',
  eventsByIp?: ReadonlyMap<string, AlertSeverity>,
  filters: IocFilterOptions = {},
): CrowdSecDecision[] {
  const minRank = SEVERITY_RANK[minSeverity];
  const nowMs = filters.nowMs ?? Date.now();
  const ttlSec = validTtlSec(filters.ttlSec);
  const ttlMs = ttlSec !== undefined ? ttlSec * 1000 : undefined;
  const durationSec = ttlSec ?? 14_400;
  const seen = new Set<string>();
  const decisions: CrowdSecDecision[] = [];
  for (const s of sessions) {
    if (!isFeedableIp(s.ip) || seen.has(s.ip)) continue;
    if (filters.canaryOnly && s.canaryReplays <= 0) continue;
    if (ttlMs !== undefined) {
      const last = Date.parse(s.lastSeen);
      if (!Number.isFinite(last) || nowMs - last > ttlMs) continue;
    }
    const hasStaticIndicator = s.indicators.some((i) => !i.startsWith('behavior:'));
    const fallbackSev: AlertSeverity =
      s.canaryReplays > 0 || s.credentialAttempts > 0 || hasStaticIndicator || s.hitCount >= 3 || s.labyrinthHits >= 2
        ? 'critical'
        : s.labyrinthHits > 0
          ? 'high'
          : 'medium';
    const sev = eventsByIp?.get(s.ip) ?? fallbackSev;
    if (SEVERITY_RANK[sev] >= minRank) {
      seen.add(s.ip);
      decisions.push({
        origin: 'tokenmire',
        type: 'ban',
        scope: 'Ip',
        value: s.ip,
        duration: `${durationSec}s`,
        scenario: s.canaryReplays > 0 ? `tokenmire/canary-replay-${sev}` : `tokenmire/ai-honeypot-${sev}`,
        simulated: false,
      });
    }
  }
  return decisions;
}

/** Upper bound accepted for ?ttl_sec= (7 days). */
export const MAX_IOC_TTL_SEC = 7 * 86_400;

/** Result of parsing the IOC feed query: the filters, or a 400-worthy validation error. */
export type IocQueryResult =
  | { ok: true; minSeverity: AlertSeverity; filters: IocFilterOptions }
  | { ok: false; error: 'invalid_query_param'; message: string };

const IOC_SEVERITIES: readonly AlertSeverity[] = ['medium', 'high', 'critical'];

/**
 * Parses the IOC feed query (?min_severity=, ?canary_only=, ?ttl_sec=). Fails closed: this feed is meant for
 * automated blocking, so any present-but-unrecognised value is an error (400), never a silently wider feed.
 * Absent params take their defaults (min_severity=medium, canary_only=false, no ttl); a filter given more than
 * once is an error too.
 *   min_severity: medium | high | critical (case-insensitive)
 *   canary_only:  true | false | 1 | 0 (case-insensitive)
 *   ttl_sec:      integer 1..MAX_IOC_TTL_SEC
 */
export function parseIocQuery(params: URLSearchParams): IocQueryResult {
  const invalid = (message: string): IocQueryResult => ({ ok: false, error: 'invalid_query_param', message });

  // A repeated filter is ambiguous (only the first value would be read, the rest silently ignored): reject it
  for (const name of ['min_severity', 'canary_only', 'ttl_sec']) {
    if (params.getAll(name).length > 1) return invalid(`${name} must be given at most once`);
  }

  let minSeverity: AlertSeverity = 'medium';
  const rawSev = params.get('min_severity');
  if (rawSev !== null) {
    const sev = rawSev.toLowerCase() as AlertSeverity;
    if (!IOC_SEVERITIES.includes(sev)) return invalid('min_severity must be one of: medium, high, critical');
    minSeverity = sev;
  }

  let canaryOnly = false;
  const rawCanary = params.get('canary_only');
  if (rawCanary !== null) {
    const c = rawCanary.toLowerCase();
    if (c === 'true' || c === '1') canaryOnly = true;
    else if (c !== 'false' && c !== '0') return invalid('canary_only must be one of: true, false, 1, 0');
  }

  const filters: IocFilterOptions = { canaryOnly };
  const rawTtl = params.get('ttl_sec');
  if (rawTtl !== null) {
    const ttl = /^\d{1,7}$/.test(rawTtl) ? Number(rawTtl) : NaN;
    if (!(ttl >= 1 && ttl <= MAX_IOC_TTL_SEC)) return invalid(`ttl_sec must be an integer from 1 to ${MAX_IOC_TTL_SEC}`);
    filters.ttlSec = ttl;
  }

  return { ok: true, minSeverity, filters };
}

/**
 * Bounded in-memory event ring buffer + aggregate counters for live dashboard & pull SIEM feeds.
 */
export class TelemetryStore {
  private readonly ring: Array<TarpitEvent | undefined>;
  private head = 0;
  private count = 0;
  private readonly maxEvents: number;
  private readonly maxTrackedIps = 2000;
  private readonly maxSeverityByIp = new Map<string, AlertSeverity>();
  private totalHits = 0;
  private totalTokensBurned = 0;
  private totalTimeTrappedMs = 0;
  private totalCritical = 0;

  constructor(maxEvents = 1000) {
    this.maxEvents = Math.max(1, maxEvents);
    this.ring = new Array<TarpitEvent | undefined>(this.maxEvents);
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

    this.ring[this.head] = event;
    this.head = (this.head + 1) % this.maxEvents;
    if (this.count < this.maxEvents) {
      this.count += 1;
    }
  }

  private orderedEvents(): TarpitEvent[] {
    const out: TarpitEvent[] = new Array(this.count);
    const start = this.count === this.maxEvents ? this.head : 0;
    for (let i = 0; i < this.count; i++) {
      out[i] = this.ring[(start + i) % this.maxEvents]!;
    }
    return out;
  }

  getEvents(sinceIso?: string, limit = 200): TarpitEvent[] {
    let filtered = this.orderedEvents();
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

  /**
   * Replaces the store's contents with persisted state (oldest event first). Totals never drop below what the
   * replayed events imply, so a trimmed persisted ring still restores the full running counters.
   */
  restore(
    events: readonly TarpitEvent[],
    totals: { totalHits: number; totalTokensBurned: number; totalTimeTrappedMs: number; totalCritical: number },
    maxSeverityByIp: Iterable<[string, AlertSeverity]> = [],
  ): void {
    this.ring.fill(undefined);
    this.head = 0;
    this.count = 0;
    this.maxSeverityByIp.clear();
    this.totalHits = 0;
    this.totalTokensBurned = 0;
    this.totalTimeTrappedMs = 0;
    this.totalCritical = 0;
    const seeded = [...maxSeverityByIp].slice(-this.maxTrackedIps);
    for (const [ip, sev] of seeded) this.maxSeverityByIp.set(ip, sev);
    for (const ev of events.slice(-this.maxEvents)) this.record(ev);
    this.totalHits = Math.max(this.totalHits, totals.totalHits);
    this.totalTokensBurned = Math.max(this.totalTokensBurned, totals.totalTokensBurned);
    this.totalTimeTrappedMs = Math.max(this.totalTimeTrappedMs, totals.totalTimeTrappedMs);
    this.totalCritical = Math.max(this.totalCritical, totals.totalCritical);
  }

  getTotals() {
    return {
      totalHits: this.totalHits,
      totalTokensBurned: this.totalTokensBurned,
      totalTimeTrappedMs: this.totalTimeTrappedMs,
      totalCritical: this.totalCritical,
      bufferedEvents: this.count,
    };
  }
}

/**
 * Push-based SIEM forwarder (Splunk HEC, Sentinel DCR, Datadog Logs, Cribl, generic HTTP).
 * Sends every trapped event independently of human Slack/PagerDuty cooldowns.
 *
 * A failed push is retried (at most twice, on 5xx / 429 / timeout / network error). After `breakerThreshold`
 * consecutive failed pushes the breaker opens: every event still gets its one attempt, but nothing is retried
 * until a push succeeds again, so a dead SIEM never triples outbound requests under a flood.
 */
export class SiemPushForwarder {
  private readonly fetchFn: typeof fetch;
  private readonly retry: RetryOptions | undefined;
  private readonly breakerThreshold: number;
  private consecutiveFailures = 0;
  private suppressedRetryPushes = 0;
  private inFlight = 0;

  constructor(options?: { fetchFn?: typeof fetch; retry?: RetryOptions; breakerThreshold?: number }) {
    this.fetchFn = options?.fetchFn ?? fetch;
    this.retry = options?.retry;
    this.breakerThreshold = Math.max(1, Math.floor(options?.breakerThreshold ?? SIEM_BREAKER_THRESHOLD));
  }

  /** Breaker state, for tests and diagnostics. `open` means pushes are sent once, without retries. */
  getBreakerState(): { open: boolean; consecutiveFailures: number; suppressedRetryPushes: number } {
    return {
      open: this.consecutiveFailures >= this.breakerThreshold,
      consecutiveFailures: this.consecutiveFailures,
      suppressedRetryPushes: this.suppressedRetryPushes,
    };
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

    const open = this.consecutiveFailures >= this.breakerThreshold || this.inFlight >= this.breakerThreshold;
    if (open) this.suppressedRetryPushes++;
    this.inFlight++;
    try {
      const { ok } = await fetchWithRetry(
        this.fetchFn,
        config.siemPushUrl,
        (signal) => ({ method: 'POST', headers, signal, body }),
        open ? { ...this.retry, maxRetries: 0 } : this.retry,
      );
      this.consecutiveFailures = ok ? 0 : this.consecutiveFailures + 1;
      return ok;
    } finally {
      this.inFlight = Math.max(0, this.inFlight - 1);
    }
  }
}
