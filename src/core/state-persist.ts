/**
 * Durable Object storage persistence for the global aggregate (v1.3): the TokenMireStateDO body hydrates its
 * TokenMireStateAggregator once from storage on cold start and writes the snapshot back after every accepted
 * ingest, so idle eviction or a deploy never silently empties the global IOC / SIEM feeds. Zero runtime
 * dependencies; storage types are structural (no @cloudflare/workers-types).
 */
import { TokenMireStateAggregator } from './state-sync.ts';
import type { AggregatedStateSnapshot } from './state-sync.ts';

/** Structural subset of DurableObjectStorage used for persistence (works with KV- and SQLite-backed objects). */
export interface DurableObjectStorageLike {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
}

/** Structural subset of DurableObjectState: only `storage` is used, and it is optional (tests, in-memory). */
export interface DurableObjectStateLike {
  storage?: DurableObjectStorageLike;
}

/** Durable Object storage key holding the persisted aggregate. */
export const STATE_STORAGE_KEY = 'tm:state:v1';
/** Persisted snapshots are trimmed (oldest events, then oldest sessions) to stay under the 2 MB DO value limit. */
export const MAX_PERSISTED_BYTES = 1_800_000;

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
 * every accepted ingest. Concurrent ingests coalesce into back-to-back writes of the latest state. Storage
 * failures are fail-open: the aggregate keeps serving from memory.
 */
export class PersistentStateHost {
  readonly aggregator = new TokenMireStateAggregator();
  private readonly storage: DurableObjectStorageLike | undefined;
  private hydrated: Promise<void> | null = null;
  private persisting: Promise<void> | null = null;
  private dirty = false;

  constructor(state?: DurableObjectStateLike) {
    const storage = state?.storage;
    this.storage = storage && typeof storage.get === 'function' && typeof storage.put === 'function' ? storage : undefined;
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

  async fetch(request: Request): Promise<Response> {
    await this.hydrate();
    const res = await this.aggregator.handleInternalRequest(request);
    if (res.status === 204 && this.storage) await this.persist(this.storage);
    return res;
  }
}
