/**
 * Durable Object storage persistence for the global aggregate (v1.3): the TokenMireStateDO body hydrates its
 * TokenMireStateAggregator once from storage on cold start and writes the snapshot back after accepted
 * ingests, so idle eviction or a deploy never silently empties the global IOC / SIEM feeds.
 *
 * Writes are batched (v1.4) when the storage supports alarms: the first ingest after a quiet period is written
 * immediately (leading edge), later ingests inside FLUSH_INTERVAL_MS only mark the aggregate dirty and arm one
 * alarm, and alarm() writes the latest state once. Sparse traffic stays immediately durable; under a flood the
 * whole (up to ~1.8 MB) snapshot is rewritten at most once per interval instead of once per event, and a hard
 * kill loses at most one interval of the global aggregate. Storage without setAlarm keeps the write-through
 * behaviour. Zero runtime dependencies; storage types are structural (no @cloudflare/workers-types).
 */
import { TokenMireStateAggregator } from './state-sync.ts';
import type { AggregatedStateSnapshot } from './state-sync.ts';

/** Structural subset of DurableObjectStorage used for persistence (works with KV- and SQLite-backed objects). */
export interface DurableObjectStorageLike {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  /** Schedules the object's alarm() at an epoch-ms time. Optional: without it every ingest is written through. */
  setAlarm?(scheduledTimeMs: number): Promise<void>;
}

/** Structural subset of DurableObjectState: only `storage` is used, and it is optional (tests, in-memory). */
export interface DurableObjectStateLike {
  storage?: DurableObjectStorageLike;
}

/** Durable Object storage key holding the persisted aggregate. */
export const STATE_STORAGE_KEY = 'tm:state:v1';
/** Persisted snapshots are trimmed (oldest events, then oldest sessions) to stay under the 2 MB DO value limit. */
export const MAX_PERSISTED_BYTES = 1_800_000;
/** Minimum spacing between batched snapshot writes; also the worst-case loss window on a hard kill. */
export const FLUSH_INTERVAL_MS = 2_000;

function jsonBytes(v: unknown): number {
  return new TextEncoder().encode(JSON.stringify(v)).byteLength;
}

/**
 * Bounds a snapshot for storage: while it exceeds `maxBytes`, drops the oldest half of the event ring, then the
 * oldest half of the sessions. Totals and the severity map are always kept, so counters survive trimming.
 */
export function persistableSnapshot(snapshot: AggregatedStateSnapshot, maxBytes = MAX_PERSISTED_BYTES): AggregatedStateSnapshot {
  let out = snapshot;
  while (jsonBytes(out) > maxBytes && (out.recentEvents.length > 0 || out.sessions.length > 0)) {
    out =
      out.recentEvents.length > 0
        ? { ...out, recentEvents: out.recentEvents.slice(Math.ceil(out.recentEvents.length / 2)) }
        : { ...out, sessions: out.sessions.slice(Math.ceil(out.sessions.length / 2)) };
  }
  return out;
}

/**
 * Durable Object body: hydrates the aggregator once from storage on cold start and persists the snapshot after
 * accepted ingests (leading-edge write, then one alarm-driven write per FLUSH_INTERVAL_MS while ingests keep
 * arriving). Storage failures are fail-open: the aggregate keeps serving from memory and the write is retried.
 */
export class PersistentStateHost {
  readonly aggregator = new TokenMireStateAggregator();
  private readonly storage: DurableObjectStorageLike | undefined;
  private readonly now: () => number;
  private hydrated: Promise<void> | null = null;
  private persisting: Promise<void> | null = null;
  private flushing: Promise<boolean> | null = null;
  private dirty = false;
  private lastFlushAtMs = Number.NEGATIVE_INFINITY;
  private alarmArmed = false;

  constructor(state?: DurableObjectStateLike, options?: { now?: () => number }) {
    const storage = state?.storage;
    this.storage = storage && typeof storage.get === 'function' && typeof storage.put === 'function' ? storage : undefined;
    this.now = options?.now ?? Date.now;
  }

  private hydrate(): Promise<void> {
    this.hydrated ??= (async () => {
      if (!this.storage) return;
      try {
        const saved = await this.storage.get<unknown>(STATE_STORAGE_KEY);
        if (saved !== undefined) this.aggregator.restore(saved);
      } catch {
        // fail-open: unreadable storage means starting from an empty aggregate
      }
    })();
    return this.hydrated;
  }

  /** Legacy write-through (storage without alarms): concurrent ingests coalesce into back-to-back writes. */
  private persist(storage: DurableObjectStorageLike): Promise<void> {
    this.dirty = true;
    this.persisting ??= (async () => {
      try {
        while (this.dirty) {
          this.dirty = false;
          try {
            await storage.put(STATE_STORAGE_KEY, persistableSnapshot(this.aggregator.snapshot()));
          } catch {
            // fail-open: the in-memory aggregate stays authoritative until the next successful write
          }
        }
      } finally {
        this.persisting = null;
      }
    })();
    return this.persisting;
  }

  /**
   * One snapshot write (batched mode), queued behind any write in flight. Resolves false when the put failed;
   * the aggregate then stays dirty so a later alarm or ingest retries it.
   */
  private flushOnce(storage: DurableObjectStorageLike): Promise<boolean> {
    const run: Promise<boolean> = (this.flushing ?? Promise.resolve(true))
      .then(async () => {
        if (!this.dirty) return true;
        this.dirty = false;
        this.lastFlushAtMs = this.now();
        try {
          await storage.put(STATE_STORAGE_KEY, persistableSnapshot(this.aggregator.snapshot()));
          return true;
        } catch {
          this.dirty = true;
          return false;
        }
      })
      .finally(() => {
        if (this.flushing === run) this.flushing = null;
      });
    this.flushing = run;
    return run;
  }

  /** Arms a single alarm one flush interval after the last write. Resolves false when setAlarm failed. */
  private async armAlarm(storage: DurableObjectStorageLike): Promise<boolean> {
    if (this.alarmArmed) return true;
    this.alarmArmed = true;
    try {
      const now = this.now();
      await storage.setAlarm!(Math.max(now, Math.min(now, this.lastFlushAtMs) + FLUSH_INTERVAL_MS));
      return true;
    } catch {
      this.alarmArmed = false;
      return false;
    }
  }

  private async schedulePersist(storage: DurableObjectStorageLike): Promise<void> {
    if (typeof storage.setAlarm !== 'function') {
      await this.persist(storage);
      return;
    }
    this.dirty = true;
    if (!this.flushing && this.now() - this.lastFlushAtMs >= FLUSH_INTERVAL_MS) {
      // Leading edge. A failed put is retried from the alarm rather than on every following ingest.
      if (!(await this.flushOnce(storage))) await this.armAlarm(storage);
      return;
    }
    // Inside the interval: one alarm covers every ingest until it fires. No alarm means no batching.
    if (!(await this.armAlarm(storage))) await this.flushOnce(storage);
  }

  async fetch(request: Request): Promise<Response> {
    await this.hydrate();
    const res = await this.aggregator.handleInternalRequest(request);
    if (res.status === 204 && this.storage) await this.schedulePersist(this.storage);
    return res;
  }

  /**
   * Durable Object alarm handler: writes ingests batched since the last flush. With nothing dirty it is a
   * no-op, which is what keeps an alarm that wakes a freshly evicted (empty, un-hydrated) instance from
   * overwriting the stored aggregate. Never throws (the runtime retries a throwing alarm only a few times):
   * a failed put keeps the state dirty and re-arms.
   */
  async alarm(): Promise<void> {
    try {
      this.alarmArmed = false;
      const storage = this.storage;
      if (!storage || !this.dirty) return;
      if (!(await this.flushOnce(storage))) await this.armAlarm(storage);
    } catch {
      // fail-open: the in-memory aggregate stays authoritative
    }
  }
}
