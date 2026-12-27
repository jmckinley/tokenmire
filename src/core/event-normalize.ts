/**
 * Strict validation of untrusted TarpitEvents arriving at the TARPIT_DO ingest endpoint (v1.3). Every scalar is
 * coerced and clamped, every list capped, and nested objects (MITRE, fingerprint, canary replays, agent
 * protocol) are rebuilt from whitelisted fields only, so one malformed or hostile producer can neither break a
 * SIEM renderer nor overflow aggregate totals. Zero dependencies, Workers-safe.
 */
import type {
  AgentProtocolInfo,
  AlertSeverity,
  AttackerSessionSummary,
  CanaryType,
  ClientFingerprint,
  DecoyCategory,
  MitreAttackTechnique,
  MitreEngageGoal,
  TarpitEvent,
} from './types.ts';
import { isValidIp } from './client-ip.ts';

export const MAX_LIST_ITEMS = 64;
const MAX_STRING = 2048;
/** Upper bound for every ingested counter, so 1,000 events x 1e9 can never overflow totals to Infinity. */
export const MAX_INGEST_NUMBER = 1e9;
const MAX_NESTED_STRING = 128;
const MAX_MITRE_ATTACK = 12;
const MAX_CANARY_REPLAYS = 16;
/** Fits the longest canary TokenMire issues (the 925-char kubeconfig service-account token). */
const MAX_CANARY_STRING = 1024;
const MITRE_ENGAGE_GOALS: ReadonlySet<string> = new Set<MitreEngageGoal>(['Expose', 'Elicit', 'Affect']);
const AGENT_PROTOCOL_KINDS: ReadonlySet<string> = new Set<AgentProtocolInfo['kind']>(['mcp', 'openai', 'graphql', 'oidc']);
const AGENT_PROTOCOL_OPERATIONS: ReadonlySet<string> = new Set<NonNullable<AgentProtocolInfo['operation']>>([
  'query',
  'mutation',
  'subscription',
  'introspection',
]);

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function str(v: unknown, fallback = '', max = MAX_STRING): string {
  return typeof v === 'string' ? v.slice(0, max) : fallback;
}

/** Finite, non-negative and clamped to MAX_INGEST_NUMBER (1e308 becomes 1e9, never Infinity in totals). */
function num(v: unknown): number {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.min(v, MAX_INGEST_NUMBER) : 0;
}

function boundedString(v: unknown, max: number): string | undefined {
  return typeof v === 'string' && v.length <= max ? v : undefined;
}

/** Keeps only { id, name, tactic } entries whose three fields are strings of at most 128 chars. */
function mitreAttackList(v: unknown): MitreAttackTechnique[] {
  if (!Array.isArray(v)) return [];
  const out: MitreAttackTechnique[] = [];
  for (const item of v) {
    if (out.length >= MAX_MITRE_ATTACK) break;
    if (!isRecord(item)) continue;
    const id = boundedString(item.id, MAX_NESTED_STRING);
    const name = boundedString(item.name, MAX_NESTED_STRING);
    const tactic = boundedString(item.tactic, MAX_NESTED_STRING);
    if (id !== undefined && name !== undefined && tactic !== undefined) out.push({ id, name, tactic });
  }
  return out;
}

function mitreEngageList(v: unknown): MitreEngageGoal[] {
  if (!Array.isArray(v)) return [];
  const out = new Set<MitreEngageGoal>();
  for (const item of v) if (typeof item === 'string' && MITRE_ENGAGE_GOALS.has(item)) out.add(item as MitreEngageGoal);
  return [...out];
}

/** Whitelists ja4 / ja3 / asOrg (alias asnOrg) / country as strings <= 128 chars and asn as a bounded integer. */
function normalizeFingerprint(v: unknown): ClientFingerprint | undefined {
  if (!isRecord(v)) return undefined;
  const fp: ClientFingerprint = {};
  const ja4 = boundedString(v.ja4, MAX_NESTED_STRING);
  const ja3 = boundedString(v.ja3, MAX_NESTED_STRING);
  const asOrg = boundedString(v.asOrg, MAX_NESTED_STRING) ?? boundedString(v.asnOrg, MAX_NESTED_STRING);
  const country = boundedString(v.country, MAX_NESTED_STRING);
  if (ja4 !== undefined) fp.ja4 = ja4;
  if (ja3 !== undefined) fp.ja3 = ja3;
  const asnRaw = typeof v.asn === 'string' && /^\d{1,10}$/.test(v.asn) ? Number(v.asn) : v.asn;
  if (typeof asnRaw === 'number' && Number.isInteger(asnRaw) && asnRaw >= 0 && asnRaw <= 0xffffffff) fp.asn = asnRaw;
  if (asOrg !== undefined) fp.asOrg = asOrg;
  if (country !== undefined) fp.country = country;
  return Object.keys(fp).length > 0 ? fp : undefined;
}

/** Keeps only { type, value, originallyIssuedToIp } string triples (each <= 1024 chars), at most 16 entries. */
function canaryReplayList(v: unknown): TarpitEvent['canaryReplays'] {
  if (!Array.isArray(v)) return [];
  const out: TarpitEvent['canaryReplays'] = [];
  for (const item of v) {
    if (out.length >= MAX_CANARY_REPLAYS) break;
    if (!isRecord(item)) continue;
    const type = boundedString(item.type, MAX_CANARY_STRING);
    const value = boundedString(item.value, MAX_CANARY_STRING);
    const originallyIssuedToIp = boundedString(item.originallyIssuedToIp, MAX_CANARY_STRING);
    if (type !== undefined && value !== undefined && originallyIssuedToIp !== undefined) {
      out.push({ type: type as CanaryType, value, originallyIssuedToIp });
    }
  }
  return out;
}

/** Rebuilds agentProtocol from known fields only; drops it when `kind` is not one of the four protocols. */
function normalizeAgentProtocol(v: unknown): AgentProtocolInfo | undefined {
  if (!isRecord(v) || typeof v.kind !== 'string' || !AGENT_PROTOCOL_KINDS.has(v.kind)) return undefined;
  const out: AgentProtocolInfo = { kind: v.kind as AgentProtocolInfo['kind'] };
  for (const k of ['method', 'tool', 'model', 'client', 'foreignKeyHint'] as const) {
    const val = boundedString(v[k], MAX_NESTED_STRING);
    if (val !== undefined) out[k] = val;
  }
  if (typeof v.operation === 'string' && AGENT_PROTOCOL_OPERATIONS.has(v.operation)) {
    out.operation = v.operation as AgentProtocolInfo['operation'];
  }
  return out;
}

function strList(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  const out: string[] = [];
  for (const item of v) {
    if (typeof item === 'string') out.push(item.slice(0, 256));
    if (out.length >= MAX_LIST_ITEMS) break;
  }
  return out;
}

export function severityOf(v: unknown): AlertSeverity {
  return v === 'critical' || v === 'high' || v === 'medium' ? v : 'medium';
}

/**
 * Validates and bounds an untrusted event. Returns null when a required field (ip, path, timestamp) is missing;
 * an ip that is not a valid IPv4/IPv6 address is replaced by 'unknown'.
 * Scalars are coerced, lists capped, so one malformed or oversized producer cannot poison the aggregate.
 */
export function normalizeEvent(raw: unknown): TarpitEvent | null {
  if (!isRecord(raw)) return null;
  const rawIp = str(raw.ip, '', 128);
  const path = str(raw.path);
  const timestamp = str(raw.timestamp, '', 64);
  if (!rawIp || !path || !timestamp || !Number.isFinite(Date.parse(timestamp))) return null;
  // Only a syntactically valid address may reach IOC feeds (newline-joined): "1.2.3.4\n0.0.0.0/0" becomes 'unknown'
  const ip = isValidIp(rawIp) ? rawIp : 'unknown';

  const category = str(raw.category, 'labyrinth_hop', 64) as DecoyCategory;
  const artexIndicators = strList(raw.artexIndicators);
  const s = isRecord(raw.session) ? raw.session : {};
  const fingerprint = normalizeFingerprint(raw.fingerprint);
  const session: AttackerSessionSummary = {
    ip,
    clusterKey: str(s.clusterKey, ip, 256),
    firstSeen: str(s.firstSeen, timestamp, 64),
    lastSeen: str(s.lastSeen, timestamp, 64),
    hitCount: num(s.hitCount),
    labyrinthHits: num(s.labyrinthHits),
    credentialAttempts: num(s.credentialAttempts),
    canaryReplays: num(s.canaryReplays),
    maxAiAgentScore: Math.min(100, num(s.maxAiAgentScore)),
    categoriesVisited: strList(s.categoriesVisited) as DecoyCategory[],
    totalBytesServed: num(s.totalBytesServed),
    totalTokensBurned: num(s.totalTokensBurned),
    totalTimeTrappedMs: num(s.totalTimeTrappedMs),
    indicators: strList(s.indicators),
    ...(fingerprint ? { fingerprint } : {}),
  };

  const event: TarpitEvent = {
    timestamp,
    ip,
    method: str(raw.method, 'GET', 16),
    path,
    query: str(raw.query),
    category,
    statusCode: num(raw.statusCode),
    userAgent: str(raw.userAgent, '', 512),
    artexIndicators,
    aiAgentScore: Math.min(100, num(raw.aiAgentScore)),
    interRequestMs:
      typeof raw.interRequestMs === 'number' && Number.isFinite(raw.interRequestMs)
        ? Math.max(-MAX_INGEST_NUMBER, Math.min(MAX_INGEST_NUMBER, raw.interRequestMs))
        : null,
    burstCount2s: num(raw.burstCount2s),
    canaryReplays: canaryReplayList(raw.canaryReplays),
    estimatedBytesServed: num(raw.estimatedBytesServed),
    estimatedTokensBurned: num(raw.estimatedTokensBurned),
    estimatedDripMs: num(raw.estimatedDripMs),
    windowId: num(raw.windowId),
    epoch: num(raw.epoch),
    severity: severityOf(raw.severity),
    triggerReason: str(raw.triggerReason, '', 512),
    session,
  };
  if (fingerprint) event.fingerprint = fingerprint;
  if (typeof raw.capturedSnippet === 'string') event.capturedSnippet = raw.capturedSnippet.slice(0, 512);
  const agentProtocol = normalizeAgentProtocol(raw.agentProtocol);
  if (agentProtocol) event.agentProtocol = agentProtocol;
  if (Array.isArray(raw.mitreAttack)) event.mitreAttack = mitreAttackList(raw.mitreAttack);
  if (Array.isArray(raw.mitreEngage)) event.mitreEngage = mitreEngageList(raw.mitreEngage);
  return event;
}
