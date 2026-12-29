/**
 * Shared KV canary store (cross-isolate replay detection): hashed keys, strict entry parsing and the
 * LRU-bounded per-isolate miss cache, per-IP write budget and persisted-value set. Zero dependencies.
 */
import { STATELESS_CANARY_TYPES } from './ai-canaries.ts';
import { getRateLimitKey } from './client-ip.ts';
import { clampKvWriteBudget } from './config.ts';
import type { CanaryArtifact, CanaryType, KvNamespaceLike, TarpitConfig } from './types.ts';

const TEXT_ENCODER = new TextEncoder();

const KV_CANARY_PREFIX = 'canary:sha256:';
const KV_CANARY_TTL_SEC = 86_400;
const KV_MAX_PUTS_PER_REQUEST = 16;
const KV_MISS_CACHE_TTL_MS = 5_000;
const KV_MISS_CACHE_MAX = 2000;
const KV_WRITE_BUDGET_WINDOW_MS = 60_000;
const KV_WRITE_BUDGET_MAX_IPS = 2000;
/** Bound on the "already written to KV" value set; evicted values are simply offered to KV again. */
const KV_PERSISTED_MAX = 5000;
const KV_WARN_COOLDOWN_MS = 60_000;
const KV_DEGRADED_WINDOW_MS = 5 * 60_000;
const KV_QUOTA_DEGRADED_WINDOW_MS = 24 * 60 * 60_000;
const KV_QUOTA_ERROR_RE = /\b429\b|too many requests|quota|(?:rate|daily|write)\s+limit|limit exceeded/i;

export interface KvWriteFailureInfo {
  quotaExhausted: boolean;
  error: string;
  at: number;
  writeFailureCount: number;
  quotaExhaustedCount: number;
}

export interface KvHealthSnapshot {
  enabled: boolean;
  degraded: boolean;
  writeFailureCount: number;
  quotaExhaustedCount: number;
  lastErrorAt: string | null;
  lastError: string | null;
}

function sanitizeKvError(err: unknown): string {
  const raw = err instanceof Error ? `${err.name}: ${err.message}` : String(err ?? 'unknown error');
  return raw.replace(/[\r\n\t]+/g, ' ').replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 160) || 'unknown error';
}

export async function kvCanaryKey(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', TEXT_ENCODER.encode(value));
  const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  return `${KV_CANARY_PREFIX}${hex}`;
}

const VALID_CANARY_TYPES = new Set<CanaryType>([
  'aws_access_key', 'jwt_token', 'jwt_jti', 'api_secret', 'session_cookie', 'session_id',
  'git_token', 'npm_token', 'seed_password', 'recovery_code',
  'openai_key', 'anthropic_key', 'google_ai_key', 'hf_token', 'llm_gateway_key', 'mcp_token',
]);


export function parseKvCanary(raw: string, expectedValue: string): CanaryArtifact | null {
  try {
    const parsed = JSON.parse(raw) as Partial<CanaryArtifact>;
    if (
      parsed &&
      parsed.value === expectedValue &&
      typeof parsed.type === 'string' &&
      VALID_CANARY_TYPES.has(parsed.type) &&
      typeof parsed.issuedToIp === 'string' &&
      typeof parsed.issuedPath === 'string' &&
      typeof parsed.issuedAt === 'string'
    ) {
      return {
        type: parsed.type,
        value: parsed.value,
        issuedToIp: parsed.issuedToIp.slice(0, 64),
        issuedPath: parsed.issuedPath.slice(0, 512),
        issuedAt: parsed.issuedAt.slice(0, 64),
      };
    }
  } catch {
    // ignore corrupt KV entries
  }
  return null;
}

/**
 * Per-isolate bookkeeping around the optional shared KV canary store (e.g. Cloudflare TARPIT_KV): the
 * negative-lookup cache, the per-IP (IPv6 /64) per-minute write budget and the "already in KV" value set,
 * all LRU-bounded. Without a backing store every operation is a no-op and nothing is ever tracked.
 */
export class KvCanaryStore {
  private readonly config: TarpitConfig;
  private readonly store?: KvNamespaceLike;
  private readonly onKvWriteError?: (info: KvWriteFailureInfo) => void;
  readonly kvMissCache = new Map<string, number>();
  readonly kvWritesByIp = new Map<string, { windowMin: number; count: number }>();
  /** Canary values written (or queued) to KV by this isolate, tracked separately from the local registry. */
  readonly kvPersistedKeys = new Set<string>();
  private writeFailureCount = 0;
  private quotaExhaustedCount = 0;
  private lastErrorAtMs: number | null = null;
  private lastQuotaAtMs: number | null = null;
  private lastError: string | null = null;
  private lastWarnAtMs = -Infinity;

  /** `config` is read live: maxKvWritesPerIpPerMinute may change at runtime. */
  constructor(
    config: TarpitConfig,
    store?: KvNamespaceLike,
    options?: { onKvWriteError?: (info: KvWriteFailureInfo) => void },
  ) {
    this.config = config;
    this.store = store;
    this.onKvWriteError = options?.onKvWriteError;
  }

  /** True when a shared KV store backs this instance. */
  get enabled(): boolean {
    return this.store !== undefined;
  }

  /** Operational health summary for TARPIT_KV writes (surfaces quota exhaustion and recent write errors). */
  getHealth(nowMs = Date.now()): KvHealthSnapshot {
    const recentError = this.lastErrorAtMs !== null && nowMs - this.lastErrorAtMs <= KV_DEGRADED_WINDOW_MS;
    const recentQuota = this.lastQuotaAtMs !== null && nowMs - this.lastQuotaAtMs <= KV_QUOTA_DEGRADED_WINDOW_MS;
    return {
      enabled: this.enabled,
      degraded: this.enabled && (recentQuota || recentError),
      writeFailureCount: this.writeFailureCount,
      quotaExhaustedCount: this.quotaExhaustedCount,
      lastErrorAt: this.lastErrorAtMs !== null ? new Date(this.lastErrorAtMs).toISOString() : null,
      lastError: this.lastError,
    };
  }

  private recordWriteFailure(err: unknown, nowMs: number): void {
    const message = sanitizeKvError(err);
    const quotaExhausted = KV_QUOTA_ERROR_RE.test(message);
    this.writeFailureCount += 1;
    if (quotaExhausted) {
      this.quotaExhaustedCount += 1;
      this.lastQuotaAtMs = nowMs;
    }
    this.lastErrorAtMs = nowMs;
    this.lastError = message;
    const info: KvWriteFailureInfo = {
      quotaExhausted,
      error: message,
      at: nowMs,
      writeFailureCount: this.writeFailureCount,
      quotaExhaustedCount: this.quotaExhaustedCount,
    };
    if (this.onKvWriteError) {
      try {
        this.onKvWriteError(info);
      } catch {
        // Never allow a caller hook to disrupt canary persistence or request handling
      }
    }
    if (nowMs - this.lastWarnAtMs >= KV_WARN_COOLDOWN_MS) {
      this.lastWarnAtMs = nowMs;
      const reason = quotaExhausted ? 'quota exhausted' : 'write failed';
      console.warn(
        `[tokenmire] WARNING: TARPIT_KV ${reason} (${message}); cross-isolate canary replay detection may be degraded (failures=${this.writeFailureCount}, quota=${this.quotaExhaustedCount}).`,
      );
    }
  }

  isKvMissCached(token: string, nowMs: number): boolean {
    const expiry = this.kvMissCache.get(token);
    if (expiry === undefined) return false;
    if (expiry > nowMs) return true;
    this.kvMissCache.delete(token);
    return false;
  }

  rememberKvMiss(token: string, nowMs: number): void {
    if (this.kvMissCache.size >= KV_MISS_CACHE_MAX) {
      const oldest = this.kvMissCache.keys().next().value;
      if (oldest !== undefined) this.kvMissCache.delete(oldest);
    }
    this.kvMissCache.set(token, nowMs + KV_MISS_CACHE_TTL_MS);
  }

  /**
   * Reserves up to `wanted` KV writes from the client's per-minute budget and returns how many were granted.
   * IPv6 clients are bucketed by /64 (same key as the concurrency limiter) so one prefix shares one budget.
   * This is a per-isolate, per-IP rate limit: it curbs KV write volume but is not a global or daily quota.
   */
  reserveKvWrites(ip: string, wanted: number, nowMs: number): number {
    const cap = clampKvWriteBudget(this.config.maxKvWritesPerIpPerMinute);
    if (cap === 0 || wanted <= 0) return 0;
    const key = getRateLimitKey(ip);
    const windowMin = Math.floor(nowMs / KV_WRITE_BUDGET_WINDOW_MS);
    let entry = this.kvWritesByIp.get(key);
    // Always re-insert at the tail (delete + set) so Map order is least-recently-used first and an
    // exhausted client that keeps asking cannot be evicted into a fresh budget within the same minute
    this.kvWritesByIp.delete(key);
    if (!entry || entry.windowMin !== windowMin) {
      if (this.kvWritesByIp.size >= KV_WRITE_BUDGET_MAX_IPS) this.evictKvBudgetEntries(windowMin);
      entry = { windowMin, count: 0 };
    }
    this.kvWritesByIp.set(key, entry);
    // Never negative: the cap can drop at runtime below what was already spent this minute
    const granted = Math.min(wanted, Math.max(0, cap - entry.count));
    entry.count += granted;
    return granted;
  }

  /** Makes room in the budget map: drops every expired-window entry, else the least recently used active one. */
  private evictKvBudgetEntries(windowMin: number): void {
    let evicted = false;
    for (const [key, entry] of this.kvWritesByIp) {
      if (entry.windowMin !== windowMin) {
        this.kvWritesByIp.delete(key);
        evicted = true;
      }
    }
    if (evicted) return;
    const oldest = this.kvWritesByIp.keys().next().value;
    if (oldest !== undefined) this.kvWritesByIp.delete(oldest);
  }

  markKvPersisted(value: string): void {
    if (this.kvPersistedKeys.has(value)) return;
    if (this.kvPersistedKeys.size >= KV_PERSISTED_MAX) {
      const oldest = this.kvPersistedKeys.values().next().value;
      if (oldest !== undefined) this.kvPersistedKeys.delete(oldest);
    }
    this.kvPersistedKeys.add(value);
  }

  /**
   * One KV read per candidate (SHA-256 hashed keys, so plaintext tokens never reach KV), in candidate order.
   * A miss is cached briefly; a failed read or a corrupt entry yields null. Returns [] without a store.
   */
  async lookupCanaries(candidates: readonly string[], nowMs: number): Promise<Array<CanaryArtifact | null>> {
    const store = this.store;
    if (!store) return [];
    return Promise.all(
      candidates.map(async (token) => {
        try {
          const key = await kvCanaryKey(token);
          const raw = await store.get(key);
          if (raw === null) {
            this.rememberKvMiss(token, nowMs);
            return null;
          }
          return parseKvCanary(raw, token);
        } catch {
          return null;
        }
      }),
    );
  }

  /**
   * Persists emitted high-value canaries (not bulk AKIA keys) that are not in KV yet, using SHA-256 hashed
   * KV keys, within the client's per-minute KV write budget. "In KV" is tracked separately from the local
   * registry: a canary skipped over budget (or whose put failed) stays local-only for now and is offered
   * to KV again the next time any client is served it. `isRecomputable` flags values every isolate can
   * re-derive statelessly (e.g. the kubeconfig service-account token): those are never written.
   */
  persistCanaries(
    artifacts: readonly CanaryArtifact[],
    ip: string,
    nowMs: number,
    isRecomputable: (value: string) => boolean,
  ): Promise<unknown> | null {
    const store = this.store;
    if (!store) return null;
    const seen = new Set<string>();
    const candidates: CanaryArtifact[] = [];
    for (const c of artifacts) {
      // Seed-derived AI canaries are detected statelessly by every isolate: persisting them would only burn KV writes
      if (c.type === 'aws_access_key' || c.type === 'k8s_sa_token' || STATELESS_CANARY_TYPES.has(c.type)) continue;
      // The kubeconfig token is also scraped from the decoy body as a generic JWT: recomputable, so never written
      if (isRecomputable(c.value)) continue;
      if (seen.has(c.value) || this.kvPersistedKeys.has(c.value)) continue;
      seen.add(c.value);
      candidates.push(c);
      if (candidates.length >= KV_MAX_PUTS_PER_REQUEST) break;
    }
    const toWrite = candidates.slice(0, this.reserveKvWrites(ip, candidates.length, nowMs));
    if (toWrite.length === 0) return null;
    return Promise.allSettled(
      toWrite.map(async (c) => {
        // Marked when the write is queued (so concurrent requests do not double-spend budget on the same
        // value) and unmarked if the put fails, so only successful writes stay recorded as persisted
        this.markKvPersisted(c.value);
        try {
          const key = await kvCanaryKey(c.value);
          await store.put(key, JSON.stringify(c), { expirationTtl: KV_CANARY_TTL_SEC });
        } catch (err) {
          this.kvPersistedKeys.delete(c.value);
          this.recordWriteFailure(err, nowMs);
          throw err;
        }
      }),
    );
  }
}
