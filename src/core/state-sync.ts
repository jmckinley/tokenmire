/**
 * Optional centralized state (v1.3): one Cloudflare Durable Object (binding TARPIT_DO, class TokenMireStateDO)
 * aggregates the honey-scrubbed TarpitEvents of every Worker isolate, so the stealth /api/stats dashboard and
 * pull SIEM / IOC feeds show global sessions and totals instead of one isolate's view.
 *
 * Zero runtime dependencies and Workers-safe (no node:*, Buffer or process). The Durable Object binding types
 * are structural, so @cloudflare/workers-types is not needed. Every client call is fail-open: a missing,
 * slow or broken Durable Object never affects decoy responses, and feeds fall back to isolate-local state.
 * The aggregate is persisted to Durable Object storage by state-persist.ts so it survives eviction and deploys.
 */
import { TelemetryStore } from './siem.ts';
import type { TelemetryView } from './dashboard.ts';
import { isRecord, MAX_LIST_ITEMS, normalizeEvent, severityOf } from './event-normalize.ts';
import type { AlertSeverity, AttackerSessionSummary, TarpitEvent } from './types.ts';

export { MAX_INGEST_NUMBER, normalizeEvent } from './event-normalize.ts';

/** Session summaries as aggregated across isolates (same shape as the engine's per-isolate summaries). */
export type SessionSummary = AttackerSessionSummary;

export interface DurableObjectIdLike {
  toString(): string;
}

export interface DurableObjectStubLike {
  fetch(input: Request | string, init?: RequestInit): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): DurableObjectIdLike;
  get(id: DurableObjectIdLike): DurableObjectStubLike;
}

export interface AggregatedStateSnapshot {
  epoch: number;
  totals: {
    totalHits: number;
    totalTokensBurned: number;
    totalTimeTrappedMs: number;
    totalCritical: number;
    bufferedEvents: number;
  };
  sessions: SessionSummary[];
  recentEvents: TarpitEvent[];
  /**
   * Highest severity seen per IP (bounded like sessions). Optional: lets IOC feeds rank IPs whose events have
   * already rolled out of the 1,000-event buffer. Absent in snapshots from older producers.
   */
  maxSeverityByIp?: Record<string, AlertSeverity>;
}

export const MAX_INGEST_BYTES = 32_768;
export const MAX_AGGREGATED_EVENTS = 1000;
export const MAX_AGGREGATED_SESSIONS = 2000;
export const INTERNAL_INGEST_URL = 'https://do.internal/_internal/ingest';
export const INTERNAL_SNAPSHOT_URL = 'https://do.internal/_internal/snapshot';
const DO_OBJECT_NAME = 'global';
/** Circuit breaker: after this many consecutive push failures, pushes are skipped for the cooldown. */
export const PUSH_BREAKER_THRESHOLD = 5;
export const PUSH_BREAKER_COOLDOWN_MS = 15_000;

const SEVERITY_RANK: Record<AlertSeverity, number> = { medium: 1, high: 2, critical: 3 };

function maxIso(a: string, b: string): string {
  return Date.parse(b) > Date.parse(a) || !Number.isFinite(Date.parse(a)) ? b : a;
}

function minIso(a: string, b: string): string {
  return Date.parse(b) < Date.parse(a) || !Number.isFinite(Date.parse(a)) ? b : a;
}

function unionBounded<T>(a: readonly T[], b: readonly T[]): T[] {
  return [...new Set([...a, ...b])].slice(0, MAX_LIST_ITEMS);
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

/** Reads at most `max` bytes; returns null as soon as the body exceeds it (never buffers an unbounded body). */
async function readBodyCapped(request: Request, max: number): Promise<Uint8Array | null> {
  const declared = Number(request.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > max) return null;
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

/**
 * Global aggregate held by the Durable Object: bounded event ring (1,000) with running totals, plus an LRU of
 * per-IP sessions (2,000). Session counters merge per-event deltas with the producing isolate's own cumulative
 * counters (max of the two), so a replayed or re-sent event never double counts within one isolate's session.
 */
export class TokenMireStateAggregator {
  private readonly events = new TelemetryStore(MAX_AGGREGATED_EVENTS);
  private readonly sessions = new Map<string, SessionSummary>();
  private readonly maxSessions: number;
  private epoch = 0;

  constructor(options?: { maxSessions?: number }) {
    this.maxSessions = Math.max(1, options?.maxSessions ?? MAX_AGGREGATED_SESSIONS);
  }

  ingest(event: TarpitEvent): void {
    const ev = normalizeEvent(event);
    if (!ev) return;
    this.events.record(ev);
    if (ev.epoch > this.epoch) this.epoch = ev.epoch;
    this.mergeSession(ev);
  }

  private mergeSession(ev: TarpitEvent): void {
    const src = ev.session;
    const labyrinthDelta = ev.category === 'labyrinth_hop' ? 1 : 0;
    const prev = this.sessions.get(ev.ip);
    if (prev) {
      this.sessions.delete(ev.ip);
    } else if (this.sessions.size >= this.maxSessions) {
      const oldest = this.sessions.keys().next().value;
      if (oldest !== undefined) this.sessions.delete(oldest);
    }

    const base: SessionSummary = prev ?? {
      ip: ev.ip,
      clusterKey: src.clusterKey,
      firstSeen: minIso(src.firstSeen, ev.timestamp),
      lastSeen: ev.timestamp,
      hitCount: 0,
      labyrinthHits: 0,
      credentialAttempts: 0,
      canaryReplays: 0,
      maxAiAgentScore: 0,
      categoriesVisited: [],
      totalBytesServed: 0,
      totalTokensBurned: 0,
      totalTimeTrappedMs: 0,
      indicators: [],
    };
    const merged: SessionSummary = {
      ip: ev.ip,
      clusterKey: base.clusterKey || src.clusterKey,
      firstSeen: minIso(base.firstSeen, ev.timestamp),
      lastSeen: maxIso(base.lastSeen, ev.timestamp),
      hitCount: Math.max(base.hitCount + 1, src.hitCount),
      labyrinthHits: Math.max(base.labyrinthHits + labyrinthDelta, src.labyrinthHits),
      credentialAttempts: Math.max(base.credentialAttempts, src.credentialAttempts),
      canaryReplays: Math.max(base.canaryReplays + ev.canaryReplays.length, src.canaryReplays),
      maxAiAgentScore: Math.max(base.maxAiAgentScore, ev.aiAgentScore, src.maxAiAgentScore),
      categoriesVisited: unionBounded(base.categoriesVisited, [...src.categoriesVisited, ev.category]),
      totalBytesServed: Math.max(base.totalBytesServed + ev.estimatedBytesServed, src.totalBytesServed),
      totalTokensBurned: Math.max(base.totalTokensBurned + ev.estimatedTokensBurned, src.totalTokensBurned),
      totalTimeTrappedMs: Math.max(base.totalTimeTrappedMs + ev.estimatedDripMs, src.totalTimeTrappedMs),
      indicators: unionBounded(base.indicators, [...src.indicators, ...ev.artexIndicators]),
    };
    const fingerprint = ev.fingerprint ?? src.fingerprint ?? base.fingerprint;
    if (fingerprint) merged.fingerprint = fingerprint;
    this.sessions.set(ev.ip, merged);
  }

  /**
   * Replaces the aggregate with a persisted snapshot, re-validating every event and session (storage contents
   * are treated as untrusted). Returns false, leaving the aggregate untouched, when the value is not a snapshot.
   */
  restore(raw: unknown): boolean {
    if (!isSnapshot(raw)) return false;
    const events = raw.recentEvents.map(normalizeEvent).filter((e): e is TarpitEvent => e !== null);
    const severities = Object.entries(raw.maxSeverityByIp ?? {}).map(([ip, sev]): [string, AlertSeverity] => [ip, severityOf(sev)]);
    const t = raw.totals;
    const clamp = (n: number): number => Math.max(0, n);
    this.events.restore(
      events,
      {
        totalHits: clamp(t.totalHits),
        totalTokensBurned: clamp(t.totalTokensBurned),
        totalTimeTrappedMs: clamp(t.totalTimeTrappedMs),
        totalCritical: clamp(t.totalCritical),
      },
      severities,
    );
    this.sessions.clear();
    for (const s of raw.sessions.slice(-this.maxSessions)) {
      const session = restoreSession(s);
      if (session) this.sessions.set(session.ip, session);
    }
    this.epoch = Math.max(clamp(raw.epoch), ...events.map((e) => e.epoch));
    return true;
  }

  snapshot(): AggregatedStateSnapshot {
    const maxSeverityByIp: Record<string, AlertSeverity> = {};
    for (const [ip, sev] of this.events.getMaxSeverityMap()) maxSeverityByIp[ip] = sev;
    return {
      epoch: this.epoch,
      totals: this.events.getTotals(),
      sessions: [...this.sessions.values()],
      recentEvents: this.events.getEvents(undefined, MAX_AGGREGATED_EVENTS),
      maxSeverityByIp,
    };
  }

  async handleInternalRequest(request: Request): Promise<Response> {
    let pathname: string;
    try {
      pathname = new URL(request.url).pathname;
    } catch {
      return jsonResponse(404, { error: 'not_found' });
    }
    const method = request.method.toUpperCase();

    if (pathname === '/_internal/ingest') {
      if (method !== 'POST') return jsonResponse(405, { error: 'method_not_allowed' });
      let bytes: Uint8Array | null;
      try {
        bytes = await readBodyCapped(request, MAX_INGEST_BYTES);
      } catch {
        return jsonResponse(400, { error: 'unreadable_body' });
      }
      if (bytes === null) return jsonResponse(413, { error: 'payload_too_large' });
      let parsed: unknown;
      try {
        parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
      } catch {
        return jsonResponse(400, { error: 'invalid_json' });
      }
      const event = normalizeEvent(parsed);
      if (!event) return jsonResponse(400, { error: 'invalid_event' });
      this.ingest(event);
      return new Response(null, { status: 204 });
    }

    if (pathname === '/_internal/snapshot') {
      if (method !== 'GET') return jsonResponse(405, { error: 'method_not_allowed' });
      return jsonResponse(200, this.snapshot());
    }

    return jsonResponse(404, { error: 'not_found' });
  }
}

function isSnapshot(v: unknown): v is AggregatedStateSnapshot {
  if (!isRecord(v) || !isRecord(v.totals)) return false;
  const t = v.totals;
  return (
    typeof v.epoch === 'number' &&
    ['totalHits', 'totalTokensBurned', 'totalTimeTrappedMs', 'totalCritical', 'bufferedEvents'].every(
      (k) => typeof t[k] === 'number' && Number.isFinite(t[k]),
    ) &&
    Array.isArray(v.sessions) &&
    Array.isArray(v.recentEvents) &&
    (v.maxSeverityByIp === undefined || isRecord(v.maxSeverityByIp))
  );
}

/** Re-validates one persisted session through the event normalizer (same clamps and caps as ingest). */
function restoreSession(v: unknown): SessionSummary | null {
  if (!isRecord(v)) return null;
  const ev = normalizeEvent({ ip: v.ip, path: '/', timestamp: v.lastSeen, session: v, fingerprint: v.fingerprint });
  return ev && ev.ip !== 'unknown' ? ev.session : null;
}

const INGEST_ENCODER = new TextEncoder();

function fitsIngest(body: string): boolean {
  // UTF-16 length x 3 is an upper bound on the UTF-8 size: only bodies near the cap are actually encoded
  return body.length * 3 <= MAX_INGEST_BYTES || INGEST_ENCODER.encode(body).byteLength <= MAX_INGEST_BYTES;
}

/**
 * Serialises an event for the TARPIT_DO ingest endpoint, guaranteed to fit MAX_INGEST_BYTES. The engine already
 * bounds every field, so the full event normally passes untouched; anything larger (a custom producer, a future
 * field) is slimmed in two steps instead of being rejected with 413 and silently missing from the global IOC /
 * SIEM feeds: first the bulky optional fields go, then everything but the attribution core (who, what, when,
 * how severe, and the session counters).
 */
export function serializeEventForIngest(event: TarpitEvent): string {
  const full = JSON.stringify(event);
  if (fitsIngest(full)) return full;

  const cut = (v: unknown, max: number): string => (typeof v === 'string' ? v.slice(0, max) : '');
  const list = (v: unknown, max: number): string[] =>
    Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string').slice(0, max).map((x) => x.slice(0, 128)) : [];
  const { fingerprint: _sessionFingerprint, ...session } = event.session;
  const slim: TarpitEvent = {
    ...event,
    path: cut(event.path, 512),
    query: cut(event.query, 256),
    userAgent: cut(event.userAgent, 256),
    triggerReason: cut(event.triggerReason, 128),
    artexIndicators: list(event.artexIndicators, 16),
    canaryReplays: (Array.isArray(event.canaryReplays) ? event.canaryReplays : []).slice(0, 8).map((c) => ({
      type: c.type,
      value: cut(c.value, 256),
      originallyIssuedToIp: cut(c.originallyIssuedToIp, 64),
    })),
    session: {
      ...session,
      clusterKey: cut(session.clusterKey, 128),
      categoriesVisited: list(session.categoriesVisited, 16) as TarpitEvent['session']['categoriesVisited'],
      indicators: list(session.indicators, 16),
    },
  };
  delete slim.fingerprint;
  delete slim.capturedSnippet;
  delete slim.agentProtocol;
  delete slim.mitreAttack;
  delete slim.mitreEngage;
  const slimBody = JSON.stringify(slim);
  if (fitsIngest(slimBody)) return slimBody;

  return JSON.stringify({
    timestamp: cut(event.timestamp, 64),
    ip: cut(event.ip, 64),
    method: cut(event.method, 16),
    path: cut(event.path, 256),
    query: '',
    category: cut(event.category, 64),
    statusCode: event.statusCode,
    severity: event.severity,
    triggerReason: cut(event.triggerReason, 128),
    aiAgentScore: event.aiAgentScore,
    windowId: event.windowId,
    epoch: event.epoch,
    canaryReplays: slim.canaryReplays.map((c) => ({ ...c, value: c.value.slice(0, 64) })),
    session: {
      clusterKey: cut(session.clusterKey, 64),
      firstSeen: cut(session.firstSeen, 64),
      lastSeen: cut(session.lastSeen, 64),
      hitCount: session.hitCount,
      labyrinthHits: session.labyrinthHits,
      credentialAttempts: session.credentialAttempts,
      canaryReplays: session.canaryReplays,
      maxAiAgentScore: session.maxAiAgentScore,
    },
  });
}

/**
 * Runs `run` with an AbortSignal and a deadline: on timeout the signal is aborted (so the underlying stub.fetch
 * and any body read are cancelled instead of piling up) and the returned promise rejects.
 */
async function withAbortTimeout<T>(ms: number, run: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error('TARPIT_DO timeout');
      controller.abort(err);
      reject(err);
    }, ms);
  });
  try {
    return await Promise.race([run(controller.signal), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

export interface DurableStateClientOptions {
  timeoutMs?: number;
  /** Consecutive push failures that open the circuit (default 5). */
  breakerThreshold?: number;
  /** How long an open circuit skips pushes before one probe is let through (default 15 s). */
  breakerCooldownMs?: number;
  /** Clock override (tests). */
  now?: () => number;
}

/**
 * Fail-open client for the single global TokenMireStateDO instance. pushEvent is guarded by a circuit breaker:
 * after `breakerThreshold` consecutive failures (throw, timeout or 5xx) pushes are skipped for the cooldown, then
 * a single probe is let through; success closes the circuit, failure re-opens it for another cooldown.
 */
export class DurableStateClient {
  private readonly namespace: DurableObjectNamespaceLike;
  private readonly timeoutMs: number;
  private readonly breakerThreshold: number;
  private readonly breakerCooldownMs: number;
  private readonly now: () => number;
  private consecutiveFailures = 0;
  private openUntil = 0;
  private skippedPushes = 0;
  /** True while the single half-open probe is outstanding; every other push is skipped until it settles. */
  private probeInFlight = false;

  constructor(namespace: DurableObjectNamespaceLike, options?: DurableStateClientOptions) {
    this.namespace = namespace;
    this.timeoutMs = Math.max(1, options?.timeoutMs ?? 3000);
    this.breakerThreshold = Math.max(1, options?.breakerThreshold ?? PUSH_BREAKER_THRESHOLD);
    this.breakerCooldownMs = Math.max(0, options?.breakerCooldownMs ?? PUSH_BREAKER_COOLDOWN_MS);
    this.now = options?.now ?? Date.now;
  }

  private stub(): DurableObjectStubLike {
    return this.namespace.get(this.namespace.idFromName(DO_OBJECT_NAME));
  }

  /** Breaker state, for tests and diagnostics. */
  getBreakerState(): { open: boolean; consecutiveFailures: number; skippedPushes: number } {
    return { open: this.now() < this.openUntil, consecutiveFailures: this.consecutiveFailures, skippedPushes: this.skippedPushes };
  }

  private recordPushResult(ok: boolean): void {
    if (ok) {
      this.consecutiveFailures = 0;
      this.openUntil = 0;
      return;
    }
    this.consecutiveFailures++;
    if (this.consecutiveFailures >= this.breakerThreshold) this.openUntil = this.now() + this.breakerCooldownMs;
  }

  /** Forwards one (already honey-scrubbed) event. Never throws or rejects. */
  async pushEvent(event: TarpitEvent): Promise<void> {
    const halfOpen = this.consecutiveFailures >= this.breakerThreshold;
    if (this.now() < this.openUntil || (halfOpen && this.probeInFlight)) {
      this.skippedPushes++;
      return;
    }
    if (halfOpen) this.probeInFlight = true;
    let ok = false;
    try {
      await withAbortTimeout(this.timeoutMs, async (signal) => {
        const res = await this.stub().fetch(
          new Request(INTERNAL_INGEST_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            // Never above MAX_INGEST_BYTES: an oversized event is slimmed, not dropped by the DO's 413
            body: serializeEventForIngest(event),
            signal,
          }),
          // Also passed directly: a Request's own signal follows ours only weakly in some runtimes (undici)
          { signal },
        );
        await res.body?.cancel().catch(() => undefined);
        ok = res.status < 500;
      });
    } catch {
      // fail-open: global aggregation is best-effort; the isolate keeps its local telemetry
      ok = false;
    }
    if (halfOpen) this.probeInFlight = false;
    this.recordPushResult(ok);
  }

  /** Global snapshot, or null on any error, timeout, non-200 or malformed body (callers use local state). */
  async fetchSnapshot(): Promise<AggregatedStateSnapshot | null> {
    try {
      return await withAbortTimeout(this.timeoutMs, async (signal) => {
        const res = await this.stub().fetch(new Request(INTERNAL_SNAPSHOT_URL, { method: 'GET', signal }), { signal });
        if (res.status !== 200) {
          await res.body?.cancel().catch(() => undefined);
          return null;
        }
        const body: unknown = await res.json();
        return isSnapshot(body) ? body : null;
      });
    } catch {
      return null;
    }
  }
}

/** Renders a global snapshot through the same admin/SIEM handlers as isolate-local telemetry. */
export function snapshotTelemetryView(snapshot: AggregatedStateSnapshot): TelemetryView {
  const severities = new Map<string, AlertSeverity>();
  for (const [ip, sev] of Object.entries(snapshot.maxSeverityByIp ?? {})) severities.set(ip, severityOf(sev));
  for (const e of snapshot.recentEvents) {
    const prev = severities.get(e.ip);
    const sev = severityOf(e.severity);
    if (!prev || SEVERITY_RANK[sev] > SEVERITY_RANK[prev]) severities.set(e.ip, sev);
  }
  return {
    getTotals: () => ({ ...snapshot.totals }),
    getEvents(sinceIso?: string, limit = 200): TarpitEvent[] {
      let events = snapshot.recentEvents;
      if (sinceIso) {
        const sinceMs = Date.parse(sinceIso);
        if (Number.isFinite(sinceMs)) events = events.filter((e) => Date.parse(e.timestamp) > sinceMs);
      }
      return events.slice(-Math.max(1, Math.min(limit, MAX_AGGREGATED_EVENTS)));
    },
    getMaxSeverityMap: () => severities,
  };
}
