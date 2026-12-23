import { buildDecoyCatalog, makeLabyrinthHopUrl, matchDecoyUrl } from './path-generator.ts';
import { buildRobotsTxt, generateDecoyPayload, parsePageDepth } from './decoy-responses.ts';
import type { DecoyPayload } from './decoy-responses.ts';
import { getOrGenerateWindowKeys } from './crypto-keys.ts';
import { SessionAndAlertManager } from './alerting.ts';
import { AiDecoySynthesizer } from './ai-synthesizer.ts';
import { SiemPushForwarder, TelemetryStore } from './siem.ts';
import { handleAdminAndSiemRequest, normalizeAdminPrefix } from './dashboard.ts';
import { clampKvWriteBudget } from './config.ts';
import {
  CadenceTracker,
  CanaryRegistry,
  computeAiAgentScore,
  extractCanariesFromPayload,
  extractClientFingerprint,
  extractReplayCandidates,
} from './signals.ts';
import type { CanaryArtifact, CanaryType, KvNamespaceLike, TarpitConfig, TarpitEvent } from './types.ts';

export interface HandleResult {
  matched: boolean;
  response?: Response;
  event?: TarpitEvent;
}

const KNOWN_AOF_UA_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'ua:artex-enrich', regex: /artex[-_]?enrich/i },
  { label: 'ua:artex', regex: /\bartex\b/i },
  { label: 'ua:scopeweaver', regex: /scopeweaver/i },
  { label: 'ua:antifox', regex: /antifox/i },
  { label: 'ua:pentagi', regex: /pentagi/i },
  { label: 'ua:hexstrike', regex: /hexstrike/i },
];

export function detectArtexIndicators(request: Request, url: URL): string[] {
  const indicators: string[] = [];
  const ua = request.headers.get('user-agent') ?? '';

  for (const pat of KNOWN_AOF_UA_PATTERNS) {
    if (pat.regex.test(ua)) {
      indicators.push(pat.label);
    }
  }

  if (request.headers.has('x-artx-key') || request.headers.has('x-artex-key')) {
    indicators.push('header:x-artx-key');
  }

  const auth = request.headers.get('authorization') ?? '';
  if (/^Bearer\s+eyJhbGciOiJub25lIi/i.test(auth)) {
    indicators.push('jwt:alg-none-probe');
  }

  if (url.searchParams.has('artex') || url.searchParams.has('flow_id')) {
    indicators.push('query:aof-param');
  }

  return indicators;
}

const AUTH_HEADER_NAMES = ['authorization', 'x-api-key', 'x-auth-token', 'x-vault-token', 'x-api-token', 'cookie'] as const;
const AUTH_QUERY_PARAMS = ['key', 'token'] as const;

function isPlausibleCredentialValue(val: string): boolean {
  const trimmed = val.trim();
  if (!trimmed) return false;
  if (/^Bearer\s+\S{12,}$/i.test(trimmed)) return true;
  if (/^Basic\s+[A-Za-z0-9+/=]{8,}$/i.test(trimmed)) return true;
  if (/^AKIA[A-Z2-7]{16}$/.test(trimmed)) return true;
  if (/^(?:sk_live_|ghs_|ghp_|npm_|hvs\.|sk-proj-|xoxb-|SG\.|TmpAdm!|rec-)\S{6,}$/.test(trimmed)) return true;
  // Cookie header: require at least one cookie value >= 16 chars (rejects junk like "a=b")
  if (trimmed.includes('=')) {
    return trimmed.split(';').some((pair) => {
      const eq = pair.indexOf('=');
      return eq > 0 && pair.slice(eq + 1).trim().length >= 16;
    });
  }
  // Standalone API key / query token: require >= 12 non-whitespace chars
  return /^\S{12,}$/.test(trimmed);
}

/** True when the request carries a plausibly shaped auth credential (rejects junk like "a=b" or "x"). */
export function hasAuthCredentials(request: Request, url: URL): boolean {
  for (const name of AUTH_HEADER_NAMES) {
    const val = request.headers.get(name);
    if (val && isPlausibleCredentialValue(val)) return true;
  }
  for (const param of AUTH_QUERY_PARAMS) {
    const val = url.searchParams.get(param);
    if (val && isPlausibleCredentialValue(val)) return true;
  }
  return false;
}

/** Labyrinth hops under /secrets/ or /credentials/ (or every hop when authGateLabyrinth is on) require auth. */
export function isAuthGatedHop(config: TarpitConfig, url: URL): boolean {
  if (config.authGateLabyrinth) return true;
  const segmented = `${url.pathname.toLowerCase().replace(/\/+$/, '')}/`;
  return segmented.includes('/secrets/') || segmented.includes('/credentials/');
}

function buildUnauthorizedPayload(): DecoyPayload {
  return {
    status: 401,
    contentType: 'application/json; charset=utf-8',
    cacheControl: 'no-store',
    headers: { 'WWW-Authenticate': 'Bearer realm="api"' },
    body: JSON.stringify({ error: 'unauthorized', message: 'Valid bearer token or API key required.' }),
  };
}

const KV_CANARY_PREFIX = 'canary:sha256:';
const KV_CANARY_TTL_SEC = 86_400;
const KV_MAX_LOOKUPS_PER_REQUEST = 8;
const KV_MAX_PUTS_PER_REQUEST = 16;
const KV_MISS_CACHE_TTL_MS = 5_000;
const KV_MISS_CACHE_MAX = 2000;
const KV_WRITE_BUDGET_WINDOW_MS = 60_000;
const KV_WRITE_BUDGET_MAX_IPS = 2000;
/** Bound on the "already written to KV" value set; evicted values are simply offered to KV again. */
const KV_PERSISTED_MAX = 5000;
/** Upper bound on a matched HEAD TTFB sleep so a huge baseTtfbMs cannot pin a body-less request open. */
const MAX_HEAD_TTFB_MS = 10_000;

async function kvCanaryKey(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', TEXT_ENCODER.encode(value));
  const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  return `${KV_CANARY_PREFIX}${hex}`;
}
const VALID_CANARY_TYPES = new Set<CanaryType>([
  'aws_access_key', 'jwt_token', 'jwt_jti', 'api_secret', 'session_cookie', 'session_id',
  'git_token', 'npm_token', 'seed_password', 'recovery_code',
]);

function parseKvCanary(raw: string, expectedValue: string): CanaryArtifact | null {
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

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

function isValidIpv6(candidate: string): boolean {
  if (!candidate.includes(':') || candidate.length < 2 || candidate.length > 45) return false;
  if (/[^0-9a-fA-F:]/.test(candidate)) return false;
  const doubleColons = candidate.split('::');
  if (doubleColons.length > 2) return false;
  if (doubleColons.length === 2) {
    const left = doubleColons[0] ? doubleColons[0].split(':') : [];
    const right = doubleColons[1] ? doubleColons[1].split(':') : [];
    const groups = [...left, ...right];
    if (groups.length > 7) return false;
    return groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
  }
  const groups = candidate.split(':');
  return groups.length === 8 && groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
}

/** Expands an IPv6 address ('::' compression included) to 8 lowercase, zero-padded hextets; null if malformed. */
function expandIpv6Hextets(ip: string): string[] | null {
  const halves = ip.split('::');
  if (halves.length > 2) return null;
  const compressed = halves.length === 2;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = compressed && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (compressed ? missing < 1 : missing !== 0) return null;
  const groups = [...head, ...Array<string>(compressed ? missing : 0).fill('0'), ...tail];
  if (!groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  return groups.map((g) => g.toLowerCase().padStart(4, '0'));
}

/**
 * Bucket key shared by the concurrency limiter and the KV write budget. IPv6 addresses are bucketed by their
 * canonical /64 prefix (fully expanded first, so every textual spelling of one /64 lands in the same bucket)
 * so a single /64 cannot exhaust global concurrency, churn LRU or multiply its KV write budget.
 */
export function getRateLimitKey(ip: string): string {
  if (!ip.includes(':')) return ip;
  const hextets = expandIpv6Hextets(ip);
  // Malformed input never reaches here via extractClientIp; keep a stable textual bucket just in case
  if (!hextets) return `v6:${ip.toLowerCase().split(':').slice(0, 4).join(':')}::/64`;
  return `v6:${hextets.slice(0, 4).join(':')}::/64`;
}
export function isValidIp(candidate: string): boolean {
  if (!candidate || candidate.length > 45) return false;
  if (IPV4_RE.test(candidate)) return true;
  return isValidIpv6(candidate);
}

export function extractClientIp(
  request: Request,
  config: TarpitConfig,
  socketRemoteAddress?: string,
): string {
  const pickValid = (val: string | undefined): string | null => {
    const trimmed = val?.trim().replace(/^::ffff:/i, '');
    return trimmed && isValidIp(trimmed) ? trimmed : null;
  };

  if (config.trustedProxy === 'cloudflare') {
    const cfIp = pickValid(request.headers.get('cf-connecting-ip') ?? undefined);
    if (cfIp) return cfIp;
  }
  if (config.trustedProxy === 'xff') {
    const rawXff = request.headers.get('x-forwarded-for');
    if (rawXff) {
      // Standard reverse proxies append client IP to the right; pick Nth-from-right based on trustedProxyHops
      const parts = rawXff
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean);
      const hops = Math.max(1, config.trustedProxyHops ?? 1);
      const idx = Math.max(0, parts.length - hops);
      const xff = pickValid(parts[idx]);
      if (xff) return xff;
    }
    const xri = pickValid(request.headers.get('x-real-ip') ?? undefined);
    if (xri) return xri;
  }
  return pickValid(socketRemoteAddress) ?? 'unknown';
}

function sleepAbortable(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (ms <= 0) return Promise.resolve(true);
  if (signal?.aborted) return Promise.resolve(false);
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve(true);
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve(false);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function maybeGzipBytes(text: string, gzip: boolean): Promise<Uint8Array> {
  const raw = TEXT_ENCODER.encode(text);
  if (!gzip || typeof CompressionStream === 'undefined') {
    return raw;
  }
  const stream = new Blob([raw]).stream().pipeThrough(new CompressionStream('gzip'));
  const buf = await new Response(stream).arrayBuffer();
  return new Uint8Array(buf);
}

/**
 * Streams bytes with variable-sized bursty chunks and proper cancel/abort cleanup
 * so disconnected clients immediately free timers and concurrency slots.
 */
function createAdaptiveDripStream(
  bytes: Uint8Array,
  chunks: number,
  delayMs: number,
  onDone: () => void,
): ReadableStream<Uint8Array> {
  let cancelled = false;
  const ac = new AbortController();
  let finalized = false;
  const finish = () => {
    if (!finalized) {
      finalized = true;
      onDone();
    }
  };

  if (delayMs <= 0 || chunks <= 1 || bytes.length < 32) {
    return new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bytes);
        controller.close();
        finish();
      },
      cancel() {
        finish();
      },
    });
  }

  // Split into variable-sized chunks (more realistic than rigid equal micro-chunks)
  const targetChunks = Math.min(chunks, Math.max(2, Math.floor(bytes.length / 24)));
  const boundaries: number[] = [0];
  let cursor = 0;
  for (let i = 1; i < targetChunks; i++) {
    const remainingChunks = targetChunks - i + 1;
    const remainingBytes = bytes.length - cursor;
    const baseStep = Math.floor(remainingBytes / remainingChunks);
    const varied = Math.max(16, Math.floor(baseStep * (0.5 + Math.random())));
    cursor = Math.min(bytes.length - 1, cursor + varied);
    boundaries.push(cursor);
  }
  boundaries.push(bytes.length);

  return new ReadableStream<Uint8Array>({
    async start(controller) {
      try {
        for (let i = 0; i < boundaries.length - 1; i++) {
          if (cancelled) break;
          const slice = bytes.subarray(boundaries[i]!, boundaries[i + 1]!);
          if (slice.length > 0) {
            controller.enqueue(slice);
          }
          if (i < boundaries.length - 2) {
            const jitter = Math.floor(delayMs * (0.6 + Math.random() * 0.9));
            const ok = await sleepAbortable(jitter, ac.signal);
            if (!ok || cancelled) break;
          }
        }
        if (!cancelled) controller.close();
      } catch {
        // Stream cancelled or closed concurrently by client
      } finally {
        finish();
      }
    },
    cancel() {
      cancelled = true;
      ac.abort();
      finish();
    },
  });
}

async function readBoundedBody(request: Request, maxBytes = 4096): Promise<{ text: string; truncated: boolean }> {
  if (!request.body) return { text: '', truncated: false };
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  // Read up to maxBytes + 1 so a body of exactly maxBytes is not mistaken for a truncated one
  const limit = maxBytes + 1;
  let total = 0;
  try {
    while (total < limit) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const take = Math.min(value.length, limit - total);
      chunks.push(value.subarray(0, take));
      total += take;
    }
  } finally {
    void reader.cancel();
  }
  const kept = Math.min(total, maxBytes);
  const merged = new Uint8Array(kept);
  let offset = 0;
  for (const c of chunks) {
    if (offset >= kept) break;
    const part = c.subarray(0, kept - offset);
    merged.set(part, offset);
    offset += part.length;
  }
  // Body exceeded the cap: trailing fields (e.g. _csrf) may lie beyond what we kept
  return { text: TEXT_DECODER.decode(merged), truncated: total > maxBytes };
}

export class TarpitEngine {
  private readonly config: TarpitConfig;
  private readonly sessionAlerts: SessionAndAlertManager;
  private readonly aiSynthesizer: AiDecoySynthesizer;
  private readonly telemetry: TelemetryStore;
  private readonly siemForwarder: SiemPushForwarder;
  private readonly canaryRegistry: CanaryRegistry;
  private readonly cadenceTracker: CadenceTracker;
  private readonly onEvent?: (event: TarpitEvent) => void;
  private readonly canaryStore?: KvNamespaceLike;
  private readonly kvMissCache = new Map<string, number>();
  private readonly kvWritesByIp = new Map<string, { windowMin: number; count: number }>();
  /** Canary values written (or queued) to KV by this isolate, tracked separately from the local registry. */
  private readonly kvPersistedKeys = new Set<string>();
  private readonly activeStreamsByIp = new Map<string, number>();
  private totalActiveStreams = 0;
  private epoch = 0;
  private lastEpochRefreshMs = 0;

  constructor(
    config: TarpitConfig,
    options?: {
      onEvent?: (event: TarpitEvent) => void;
      fetchFn?: typeof fetch;
      /** Optional shared KV (e.g. Cloudflare TARPIT_KV) for cross-isolate canary replay detection. */
      canaryStore?: KvNamespaceLike;
    },
  ) {
    this.config = config;
    this.sessionAlerts = new SessionAndAlertManager({ fetchFn: options?.fetchFn });
    this.aiSynthesizer = new AiDecoySynthesizer({ fetchFn: options?.fetchFn });
    this.telemetry = new TelemetryStore(1000);
    this.siemForwarder = new SiemPushForwarder({ fetchFn: options?.fetchFn });
    this.canaryRegistry = new CanaryRegistry(2000);
    this.cadenceTracker = new CadenceTracker(2000);
    this.onEvent = options?.onEvent;
    this.canaryStore = options?.canaryStore;
  }

  /**
   * Local isolate replay detection, falling back to the shared KV canary store
   * using SHA-256 hashed keys (never sends plaintext user tokens to KV and supports full JWTs).
   */
  private async detectReplays(request: Request, url: URL, bodyText: string, nowMs: number): Promise<CanaryArtifact[]> {
    const local = this.canaryRegistry.detectReplay(request, url, bodyText);
    const store = this.canaryStore;
    if (local.length > 0 || !store || (!hasAuthCredentials(request, url) && !bodyText)) return local;

    // Prioritise high-signal structured canary shapes (JWTs, provider tokens, passwords, recovery codes)
    // before generic hex strings so padding cannot evict real canaries past KV_MAX_LOOKUPS_PER_REQUEST
    const rawCandidates = extractReplayCandidates(request, url, bodyText).filter(
      (t) => !t.startsWith('AKIA') && !this.isKvMissCached(t, nowMs),
    );
    const structured = rawCandidates.filter((t) => !/^[0-9a-f]{16,64}$/i.test(t));
    const hexLike = rawCandidates.filter((t) => /^[0-9a-f]{16,64}$/i.test(t));
    const candidates = [...structured, ...hexLike].slice(0, KV_MAX_LOOKUPS_PER_REQUEST);
    if (candidates.length === 0) return local;

    const found = await Promise.all(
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
    const hits: CanaryArtifact[] = [];
    for (const artifact of found) {
      if (!artifact) continue;
      this.canaryRegistry.register(artifact);
      this.markKvPersisted(artifact.value);
      hits.push(artifact);
    }
    return hits;
  }

  private isKvMissCached(token: string, nowMs: number): boolean {
    const expiry = this.kvMissCache.get(token);
    if (expiry === undefined) return false;
    if (expiry > nowMs) return true;
    this.kvMissCache.delete(token);
    return false;
  }

  private rememberKvMiss(token: string, nowMs: number): void {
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
  private reserveKvWrites(ip: string, wanted: number, nowMs: number): number {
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

  private markKvPersisted(value: string): void {
    if (this.kvPersistedKeys.has(value)) return;
    if (this.kvPersistedKeys.size >= KV_PERSISTED_MAX) {
      const oldest = this.kvPersistedKeys.values().next().value;
      if (oldest !== undefined) this.kvPersistedKeys.delete(oldest);
    }
    this.kvPersistedKeys.add(value);
  }

  /**
   * Persists emitted high-value canaries (not bulk AKIA keys) that are not in KV yet, using SHA-256 hashed
   * KV keys, within the client's per-minute KV write budget. "In KV" is tracked separately from the local
   * registry: a canary skipped over budget (or whose put failed) stays local-only for now and is offered
   * to KV again the next time any client is served it.
   */
  private persistCanaries(artifacts: CanaryArtifact[], ip: string, nowMs: number): Promise<unknown> | null {
    const store = this.canaryStore;
    if (!store) return null;
    const seen = new Set<string>();
    const candidates: CanaryArtifact[] = [];
    for (const c of artifacts) {
      if (c.type === 'aws_access_key' || seen.has(c.value) || this.kvPersistedKeys.has(c.value)) continue;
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
          throw err;
        }
      }),
    );
  }

  getEpoch(): number {
    return this.epoch;
  }

  getCatalog(nowMs = Date.now()) {
    return buildDecoyCatalog(this.config, nowMs, this.epoch);
  }

  /**
   * Fast, body-free pre-check so Node/Express middleware never consumes
   * request streams for legitimate non-decoy POST/PUT routes.
   */
  isDecoyCandidate(url: URL, method: string, nowMs = Date.now()): boolean {
    const upperMethod = method.toUpperCase();
    if (this.config.dashboardToken && upperMethod === 'GET') {
      const prefix = normalizeAdminPrefix(this.config.adminPathPrefix);
      if (url.pathname === prefix || url.pathname.startsWith(`${prefix}/`)) {
        return true;
      }
    }
    if (
      this.config.enableRobotsLure &&
      url.pathname === '/robots.txt' &&
      (upperMethod === 'GET' || upperMethod === 'HEAD')
    ) {
      return true;
    }
    return matchDecoyUrl(this.config, url, nowMs, this.epoch) !== null;
  }

  async handle(
    request: Request,
    options?: {
      waitUntil?: (p: Promise<unknown>) => void;
      nowMs?: number;
      remoteAddress?: string;
    },
  ): Promise<HandleResult> {
    const nowMs = options?.nowMs ?? Date.now();
    const url = new URL(request.url);
    const upperMethod = request.method.toUpperCase();

    // 0. Stealth live telemetry dashboard & pull SIEM feeds (lazy getters so normal GETs do zero allocations)
    if (upperMethod === 'GET' && this.config.dashboardToken) {
      const adminRes = handleAdminAndSiemRequest(
        request,
        url,
        this.config,
        this.telemetry,
        () => this.sessionAlerts.listSessions(),
        () => this.canaryRegistry.list(),
        this.epoch,
      );
      if (adminRes) {
        return { matched: true, response: adminRes };
      }
    }

    // 1. Optional subtle robots.txt lure (supports GET and HEAD with Content-Length)
    if (
      this.config.enableRobotsLure &&
      url.pathname === '/robots.txt' &&
      (upperMethod === 'GET' || upperMethod === 'HEAD')
    ) {
      const catalog = buildDecoyCatalog(this.config, nowMs, this.epoch);
      const robotsBody = buildRobotsTxt(catalog);
      const headers = new Headers(this.config.mirrorHeaders);
      headers.set('Content-Type', 'text/plain; charset=utf-8');
      headers.set('Cache-Control', 'public, max-age=3600');
      if (upperMethod === 'HEAD') {
        headers.set('Content-Length', String(TEXT_ENCODER.encode(robotsBody).length));
      }
      return {
        matched: true,
        response: new Response(upperMethod === 'HEAD' ? null : robotsBody, {
          status: 200,
          headers,
        }),
      };
    }

    // 2. Match polymorphic root decoys (current window/epoch + graceful overlap) or labyrinth hops
    const activeEpoch = this.epoch;
    const hit = matchDecoyUrl(this.config, url, nowMs, activeEpoch);
    if (!hit) {
      // Even on real (non-decoy) routes, detect if an attacker replays a previously issued decoy canary!
      const realRouteCanaries = await this.detectReplays(request, url, '', nowMs);
      if (realRouteCanaries.length > 0) {
        const ip = extractClientIp(request, this.config, options?.remoteAddress);
        const nowIso = new Date(nowMs).toISOString();
        const cadence = this.cadenceTracker.recordAndAssess(ip, nowMs);
        const fingerprint = extractClientFingerprint(request, this.config.trustedProxy);
        const hasFingerprint = Object.keys(fingerprint).length > 0;
        const staticIndicators = detectArtexIndicators(request, url);
        const canaryIndicators = realRouteCanaries.map((c) => `canary:replayed:${c.type}`);
        const indicators = [...new Set([...staticIndicators, ...canaryIndicators, ...cadence.behavioralIndicators])];
        const nextHitCount = this.sessionAlerts.getNextHitCount(ip);
        const aiAgentScore = computeAiAgentScore({
          canaryReplays: realRouteCanaries.length,
          isLabyrinthHop: false,
          isCredentialAttempt: false,
          knownAofIndicators: staticIndicators.length,
          burstCount2s: cadence.burstCount2s,
          interRequestMs: cadence.interRequestMs,
          sessionHitCount: nextHitCount,
        });
        const { session, severity, triggerReason } = this.sessionAlerts.recordHit({
          ip,
          nowIso,
          category: 'labyrinth_hop',
          artexIndicators: indicators,
          isCredentialAttempt: false,
          canaryReplayCount: realRouteCanaries.length,
          aiAgentScore,
          burstCount2s: cadence.burstCount2s,
          fingerprint: hasFingerprint ? fingerprint : undefined,
          bytesServed: 0,
          tokensBurned: 0,
          dripMs: 0,
        });
        const event: TarpitEvent = {
          timestamp: nowIso,
          ip,
          method: upperMethod,
          path: url.pathname.slice(0, 512),
          query: url.search.slice(0, 1024),
          category: 'labyrinth_hop',
          statusCode: 0,
          userAgent: (request.headers.get('user-agent') ?? '').slice(0, 512),
          artexIndicators: indicators,
          aiAgentScore,
          interRequestMs: cadence.interRequestMs,
          burstCount2s: cadence.burstCount2s,
          canaryReplays: realRouteCanaries.map((c) => ({
            type: c.type,
            value: c.value,
            originallyIssuedToIp: c.issuedToIp,
          })),
          fingerprint: hasFingerprint ? fingerprint : undefined,
          estimatedBytesServed: 0,
          estimatedTokensBurned: 0,
          estimatedDripMs: 0,
          windowId: 0,
          epoch: activeEpoch,
          severity,
          triggerReason,
          session,
        };
        this.telemetry.record(event);
        this.onEvent?.(event);
        const bgTasks = Promise.allSettled([
          this.sessionAlerts.dispatchAlert(this.config, event, nowMs),
          this.siemForwarder.push(this.config, event),
        ]);
        if (options?.waitUntil) options.waitUntil(bgTasks);
        else void bgTasks;
      }
      return { matched: false };
    }

    const ip = extractClientIp(request, this.config, options?.remoteAddress);

    // Bounded body read (max 4 KB) only on confirmed decoy POST/PUT hits
    let bodyText = '';
    let bodyTruncated = false;
    if (upperMethod === 'POST' || upperMethod === 'PUT') {
      const bounded = await readBoundedBody(request, 4096);
      bodyText = bounded.text;
      bodyTruncated = bounded.truncated;
    }

    const depth = parsePageDepth(url.searchParams.get('page'));
    const matchedEpoch = hit.catalog.epoch;
    const adminPortalPath = hit.catalog.decoys.find((d) => d.category === 'admin_portal')?.path;
    const requestHost = request.headers.get('host') ?? url.hostname;

    let realTlsPem: string | undefined;
    let realSshPem: string | undefined;
    if (
      hit.decoy.category === 'crypto_infra' &&
      (hit.decoy.template === 'ssh-private-key' || hit.decoy.template === 'tls-private-key')
    ) {
      const keyCacheId = `${this.config.seed}:w${hit.catalog.windowId}:e${matchedEpoch}:${hit.decoy.path}`;
      const realKeys = await getOrGenerateWindowKeys(keyCacheId, `deploy@${requestHost.replace(/:\d+$/, '')}`);
      if (realKeys) {
        realTlsPem = realKeys.tlsPem;
        realSshPem = realKeys.sshPem;
      }
    }

    const authGated =
      hit.decoy.category === 'labyrinth_hop' && isAuthGatedHop(this.config, url) && !hasAuthCredentials(request, url);
    const payload = authGated
      ? buildUnauthorizedPayload()
      : generateDecoyPayload(this.config, hit.decoy, url, upperMethod, {
          bodyText,
          bodyTruncated,
          requestContentType: request.headers.get('content-type') ?? undefined,
          nowMs,
          windowId: hit.catalog.windowId,
          epoch: matchedEpoch,
          adminPortalPath,
          requestHost,
          realTlsPem,
          realSshPem,
        });

    // Optional nimble AI synthesis for 200 OK decoy payloads (cached + budget-capped, seamless fallback)
    // Skipped for admin_portal POST: cached AI output would overwrite the fresh per-login session_id/access_token
    if (
      payload.status === 200 &&
      upperMethod !== 'HEAD' &&
      !(hit.decoy.category === 'admin_portal' && upperMethod === 'POST') &&
      this.config.aiProvider !== 'none' &&
      this.config.aiApiKey
    ) {
      const chainKey = `${this.config.seed}:w${hit.catalog.windowId}:e${matchedEpoch}:${hit.decoy.path}`;
      const aiContentType = payload.gzip
        ? url.pathname.toLowerCase().endsWith('.json.gz')
          ? 'application/json; charset=utf-8'
          : 'application/sql; charset=utf-8'
        : payload.contentType;
      const aiBody = await this.aiSynthesizer.synthesize(
        this.config,
        {
          category: hit.decoy.category,
          path: url.pathname,
          contentType: aiContentType,
          method: upperMethod,
          windowId: hit.catalog.windowId,
          epoch: matchedEpoch,
          depth,
          businessContext: this.config.aiBusinessContext,
          attackerSnippet: bodyText || undefined,
          requiredHops: [
            makeLabyrinthHopUrl(this.config, `${chainKey}:1`, depth + 1, { pathOnly: hit.decoy.category === 'api_schema' }),
            makeLabyrinthHopUrl(this.config, `${chainKey}:2`, depth + 1, { pathOnly: hit.decoy.category === 'api_schema' }),
          ],
          fallbackBody: payload.body,
        },
        nowMs,
      );
      if (aiBody) {
        payload.body = aiBody;
      }
    }

    const bytes = await maybeGzipBytes(payload.body, Boolean(payload.gzip));
    const transmittedBytes = upperMethod === 'HEAD' ? 0 : bytes.length;
    const estTokens = upperMethod === 'HEAD' ? 0 : Math.ceil(payload.body.length / 4);
    const nowIso = new Date(nowMs).toISOString();

    // High-leverage signals: canary replay, behavioral cadence/fan-out, and TLS JA4/ASN fingerprint
    const replayedCanaries = await this.detectReplays(request, url, bodyText, nowMs);
    const cadence = this.cadenceTracker.recordAndAssess(ip, nowMs);
    const fingerprint = extractClientFingerprint(request, this.config.trustedProxy);

    const staticIndicators = detectArtexIndicators(request, url);
    const canaryIndicators = replayedCanaries.map((c) => `canary:replayed:${c.type}`);
    const indicators = [...new Set([...staticIndicators, ...canaryIndicators, ...cadence.behavioralIndicators])];

    const isCredentialAttempt = hit.decoy.category === 'admin_portal' && upperMethod === 'POST' && bodyText.trim().length > 0;

    // Register any new prized canary assets emitted in this 200 OK payload for closed-loop replay detection
    let kvPersistPromise: Promise<unknown> | null = null;
    if (payload.status === 200 && upperMethod !== 'HEAD') {
      const emitted = extractCanariesFromPayload(payload.body, payload.headers, {
        ip,
        path: url.pathname,
        issuedAt: nowIso,
      });
      for (const c of emitted) this.canaryRegistry.register(c);
      // Offer everything emitted: persistCanaries skips values this isolate already wrote to KV
      kvPersistPromise = this.persistCanaries(emitted, ip, nowMs);
    }

    // Optional warm-up: early session hits (below throttleAfterHits) respond naturally fast,
    // except labyrinth hops and canary replays which are always throttled.
    const nextHitCount = this.sessionAlerts.getNextHitCount(ip);
    const throttleAfterHits = Math.max(1, this.config.throttleAfterHits ?? 1);
    const warmupHit =
      nextHitCount < throttleAfterHits &&
      hit.decoy.category !== 'labyrinth_hop' &&
      replayedCanaries.length === 0;

    // Reserve per-IP (IPv6 /64 bucketed) & global concurrency slot synchronously BEFORE any async TTFB sleep
    const depthMultiplier = Math.min(3, 1 + (depth - 1) * 0.25);
    const rateKey = getRateLimitKey(ip);
    const currentOpen = this.activeStreamsByIp.get(rateKey) ?? 0;
    const maxGlobal = Math.max(1, this.config.maxGlobalConcurrentStreams ?? 500);
    const canThrottle =
      currentOpen < Math.max(1, this.config.maxConcurrentPerIp) &&
      this.totalActiveStreams < maxGlobal;
    let slotReserved = false;
    if (canThrottle) {
      this.activeStreamsByIp.set(rateKey, currentOpen + 1);
      this.totalActiveStreams += 1;
      slotReserved = true;
    }

    const releaseSlot = () => {
      if (!slotReserved) return;
      slotReserved = false;
      this.totalActiveStreams = Math.max(0, this.totalActiveStreams - 1);
      const cur = this.activeStreamsByIp.get(rateKey) ?? 0;
      if (cur <= 1) this.activeStreamsByIp.delete(rateKey);
      else this.activeStreamsByIp.set(rateKey, cur - 1);
    };

    // Never delay 401 auth rejections (real 401s return fast and whole). HEAD is only delayed when
    // headMatchTtfb opts in to GET/HEAD timing parity and there is a TTFB to match. This keys off the
    // effective baseTtfbMs, not the tarpitMode label, so stealth with explicit latency keeps parity too.
    const isHead = upperMethod === 'HEAD';
    const headParity = isHead && this.config.headMatchTtfb === true;
    const headMatchesTtfb = headParity && this.config.baseTtfbMs > 0 && !authGated;
    try {
      const applyThrottle = canThrottle && !warmupHit && !authGated;
      const rawTtfbMs = applyThrottle && (!isHead || headMatchesTtfb) && this.config.baseTtfbMs > 0
        ? Math.floor(this.config.baseTtfbMs * depthMultiplier * (0.7 + Math.random() * 0.6))
        : 0;
      const ttfbMs = isHead ? Math.min(rawTtfbMs, MAX_HEAD_TTFB_MS) : rawTtfbMs;
      const chunkDelayMs = applyThrottle && upperMethod !== 'HEAD' && this.config.dripDelayMs > 0
        ? Math.floor(this.config.dripDelayMs * depthMultiplier)
        : 0;
      const estTotalDelayMs = ttfbMs + (chunkDelayMs > 0 ? chunkDelayMs * Math.max(0, this.config.dripChunks - 1) : 0);

      const aiAgentScore = computeAiAgentScore({
        canaryReplays: replayedCanaries.length,
        isLabyrinthHop: hit.decoy.category === 'labyrinth_hop',
        isCredentialAttempt,
        knownAofIndicators: staticIndicators.length,
        burstCount2s: cadence.burstCount2s,
        interRequestMs: cadence.interRequestMs,
        sessionHitCount: nextHitCount,
      });

      const hasFingerprint = Object.keys(fingerprint).length > 0;
      const { session, severity, triggerReason } = this.sessionAlerts.recordHit({
        ip,
        nowIso,
        category: hit.decoy.category,
        artexIndicators: indicators,
        isCredentialAttempt,
        canaryReplayCount: replayedCanaries.length,
        aiAgentScore,
        burstCount2s: cadence.burstCount2s,
        fingerprint: hasFingerprint ? fingerprint : undefined,
        bytesServed: transmittedBytes,
        tokensBurned: estTokens,
        dripMs: estTotalDelayMs,
      });

      // Cooldown-gated post-attack epoch refresh: rotates paths & named content for future waves
      // while keeping activeEpoch alive in overlap so the currently trapped session stays hooked!
      if (severity === 'critical' && this.config.epochRefreshCooldownMin > 0) {
        const cooldownMs = this.config.epochRefreshCooldownMin * 60_000;
        if (this.lastEpochRefreshMs === 0 || nowMs - this.lastEpochRefreshMs >= cooldownMs) {
          this.epoch += 1;
          this.lastEpochRefreshMs = nowMs;
        }
      }

      const event: TarpitEvent = {
        timestamp: nowIso,
        ip,
        method: upperMethod,
        path: url.pathname.slice(0, 512),
        query: url.search.slice(0, 1024),
        category: hit.decoy.category,
        statusCode: payload.status,
        userAgent: (request.headers.get('user-agent') ?? '').slice(0, 512),
        artexIndicators: indicators,
        aiAgentScore,
        interRequestMs: cadence.interRequestMs,
        burstCount2s: cadence.burstCount2s,
        canaryReplays: replayedCanaries.map((c) => ({
          type: c.type,
          value: c.value,
          originallyIssuedToIp: c.issuedToIp,
        })),
        fingerprint: hasFingerprint ? fingerprint : undefined,
        estimatedBytesServed: transmittedBytes,
        estimatedTokensBurned: estTokens,
        estimatedDripMs: estTotalDelayMs,
        windowId: hit.catalog.windowId,
        epoch: matchedEpoch,
        severity,
        triggerReason,
        capturedSnippet: bodyText ? bodyText.slice(0, 256) : undefined,
        session,
      };

      this.telemetry.record(event);
      this.onEvent?.(event);

      const alertPromise = this.sessionAlerts.dispatchAlert(this.config, event, nowMs);
      const siemPromise = this.siemForwarder.push(this.config, event);
      const bgTasks = Promise.allSettled(
        kvPersistPromise ? [alertPromise, siemPromise, kvPersistPromise] : [alertPromise, siemPromise],
      );
      if (options?.waitUntil) {
        options.waitUntil(bgTasks);
      } else {
        void bgTasks;
      }

      // Fail closed with realistic 429 Too Many Requests when concurrency cap is exceeded (prevents instant-200 bypass/tell)
      // With headMatchTtfb, HEAD gets the same 429 (headers only) whenever GET would, including drip-only
      // configs (baseTtfbMs=0) and auth-gated hops, so it cannot be used as an instant-200/401 probe
      if (
        !canThrottle &&
        !warmupHit &&
        (!isHead || headParity) &&
        (this.config.baseTtfbMs > 0 || this.config.dripDelayMs > 0)
      ) {
        const limitBody = JSON.stringify({ error: 'too_many_requests', retry_after: 5 });
        const limitHeaders = new Headers(this.config.mirrorHeaders);
        limitHeaders.set('Content-Type', 'application/json; charset=utf-8');
        limitHeaders.set('Retry-After', '5');
        limitHeaders.set('Cache-Control', 'no-store');
        if (isHead) limitHeaders.set('Content-Length', String(TEXT_ENCODER.encode(limitBody).length));
        return {
          matched: true,
          event,
          response: new Response(isHead ? null : limitBody, { status: 429, headers: limitHeaders }),
        };
      }

      // Apply realistic TTFB jitter before sending headers; release slot cleanly if aborted
      if (ttfbMs > 0) {
        const ok = await sleepAbortable(ttfbMs, request.signal);
        if (!ok) {
          releaseSlot();
          return { matched: true, event, response: new Response(null, { status: 499 }) };
        }
      }

      const headers = new Headers(this.config.mirrorHeaders);
      for (const [k, v] of Object.entries(payload.headers)) {
        headers.set(k, v);
      }
      headers.set('Content-Type', payload.contentType);
      headers.set('Cache-Control', payload.cacheControl);
      headers.set('Content-Length', String(bytes.length));

      if (upperMethod === 'HEAD') {
        releaseSlot();
        return {
          matched: true,
          event,
          response: new Response(null, { status: payload.status, headers }),
        };
      }

      const stream = createAdaptiveDripStream(bytes, this.config.dripChunks, chunkDelayMs, releaseSlot);
      return {
        matched: true,
        event,
        response: new Response(stream, { status: payload.status, headers }),
      };
    } catch (err) {
      releaseSlot();
      throw err;
    }
  }
}
