/**
 * Bounded retry for outbound push deliveries (alert webhooks, push SIEM). Zero dependencies, runtime-neutral
 * (Node and workerd). A delivery is retried at most MAX_PUSH_RETRIES times on a 5xx, a 429, a thrown fetch or a
 * timeout, and never on any other 4xx (a rejected payload stays rejected). Every attempt gets a fresh
 * AbortSignal.timeout: a reused, already timed-out signal would abort each retry instantly.
 *
 * Retrying after a timeout means at-least-once delivery: a receiver that accepted the first attempt but
 * answered late sees the event twice. PagerDuty dedupes on dedup_key; Slack, Discord and Splunk HEC can
 * show a duplicate.
 */

/** Hard ceiling on retries after the first attempt. */
export const MAX_PUSH_RETRIES = 2;
/** Per-attempt timeouts in ms (first attempt, then each retry). Worst case with backoff stays near 12 s. */
export const PUSH_ATTEMPT_TIMEOUTS_MS: readonly number[] = [5_000, 3_000, 3_000];
/** Base backoff in ms before retry 1 and retry 2 (up to 20% jitter is added). */
export const PUSH_BACKOFF_MS: readonly number[] = [250, 750];
/** A Retry-After header is honoured only up to this many ms; a longer one falls back to the normal backoff. */
export const MAX_RETRY_AFTER_MS = 2_000;
/** Consecutive failed SIEM pushes after which the forwarder stops retrying (single attempts only). */
export const SIEM_BREAKER_THRESHOLD = 5;

export interface RetryOptions {
  /** Retries after the first attempt (default and maximum: MAX_PUSH_RETRIES; 0 disables retrying). */
  maxRetries?: number;
  /** Per-attempt timeouts in ms; the last entry repeats. */
  attemptTimeoutsMs?: readonly number[];
  /** Base backoff in ms before each retry; the last entry repeats. 0 retries immediately (no timer). */
  backoffMs?: readonly number[];
  /** Jitter source in [0, 1) (default Math.random). */
  random?: () => number;
  /** Sleep override (tests). The default timer is unref'd where the runtime supports it. */
  sleep?: (ms: number) => Promise<void>;
}

export interface RetryOutcome {
  /** True when an attempt got a 2xx. */
  ok: boolean;
  /** Status of the last response, or 0 when the last attempt threw or timed out. */
  status: number;
  /** Requests actually sent. */
  attempts: number;
}

function pick(list: readonly number[], index: number, fallback: number): number {
  const v = list.length > 0 ? list[Math.min(index, list.length - 1)] : undefined;
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : fallback;
}

/** Resolves after `ms`. The timer is unref'd (feature-detected) so a pending backoff never holds a process open. */
function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms) as unknown as { unref?: () => void };
    if (typeof timer === 'object' && timer !== null && typeof timer.unref === 'function') timer.unref();
  });
}

/** Retry-After in ms when it is a plain number of seconds within MAX_RETRY_AFTER_MS, else undefined. */
function shortRetryAfterMs(res: Response): number | undefined {
  const raw = res.headers?.get?.('retry-after')?.trim();
  if (!raw || !/^\d+(\.\d+)?$/.test(raw)) return undefined;
  const ms = Number(raw) * 1000;
  return ms <= MAX_RETRY_AFTER_MS ? ms : undefined;
}

function isRetryableStatus(status: unknown): boolean {
  return typeof status === 'number' && (status >= 500 || status === 429);
}

/**
 * POSTs (or otherwise fetches) `url` with bounded retries. `buildInit` is called once per attempt with that
 * attempt's own timeout signal and must return a fresh RequestInit (string bodies only: a stream cannot be
 * replayed). Never throws or rejects.
 */
export async function fetchWithRetry(
  fetchFn: typeof fetch,
  url: string,
  buildInit: (signal: AbortSignal) => RequestInit,
  options: RetryOptions = {},
): Promise<RetryOutcome> {
  const requested = options.maxRetries ?? MAX_PUSH_RETRIES;
  const maxRetries = Number.isFinite(requested) ? Math.min(MAX_PUSH_RETRIES, Math.max(0, Math.floor(requested))) : MAX_PUSH_RETRIES;
  const timeouts = options.attemptTimeoutsMs ?? PUSH_ATTEMPT_TIMEOUTS_MS;
  const backoffs = options.backoffMs ?? PUSH_BACKOFF_MS;
  const random = options.random ?? Math.random;
  const sleep = options.sleep ?? defaultSleep;

  let status = 0;
  for (let attempt = 0; ; attempt++) {
    let retryAfterMs: number | undefined;
    let retryable = true;
    try {
      const res = await fetchFn(url, buildInit(AbortSignal.timeout(Math.max(1, pick(timeouts, attempt, 5_000)))));
      status = typeof res.status === 'number' ? res.status : 0;
      if (res.ok) return { ok: true, status, attempts: attempt + 1 };
      retryable = isRetryableStatus(res.status);
      retryAfterMs = shortRetryAfterMs(res);
      // Free the connection: nobody reads a failed delivery's body
      try {
        await res.body?.cancel();
      } catch {
        // already consumed or not cancellable
      }
    } catch {
      // thrown fetch or per-attempt timeout: retryable
      status = 0;
    }
    if (!retryable || attempt >= maxRetries) return { ok: false, status, attempts: attempt + 1 };
    const base = pick(backoffs, attempt, 0);
    const waitMs = retryAfterMs ?? Math.round(base * (1 + 0.2 * random()));
    if (waitMs > 0) await sleep(waitMs);
  }
}
