import { buildDecoyCatalog, getWindowId, makeLabyrinthHopUrl, matchDecoyUrl } from './path-generator.ts';
import { buildRobotsTxt, generateDecoyPayload, parsePageDepth } from './decoy-responses.ts';
import type { DecoyPayload } from './decoy-responses.ts';
import { getOidcSigningKey, getOrGenerateWindowKeys, signEs256, verifyOidcJwt } from './crypto-keys.ts';
import { hasLlmKeyMarker, isStatelessCanaryShape, STATELESS_CANARY_TYPES, statelessLlmCanaries } from './ai-canaries.ts';
import { claimsRootLures, lureIndexFor, matchInfraPrefix, matchRootLure } from './lure-paths.ts';
import type { InfraLureKind, LureIndex } from './lure-paths.ts';
import { buildJobLureResponse } from './job-lure.ts';
import { classifyMitre } from './mitre.ts';
import { buildS3LureResponse, buildS3Objects, verifyAwsSigV4 } from './s3-lure.ts';
import type { SigV4SecretLookup } from './s3-lure.ts';
import { buildK8sLureResponse, isK8sServiceAccountTokenShape, k8sWindowStartMs, verifyK8sServiceAccountToken } from './k8s-lure.ts';
import { getWindowAkiaPool, verifyStatelessAkia } from './hmac-canaries.ts';
import { decodeBasicAuth, detectHoneyReplays, honeyCredentials, overlapsHoneyValue, scrubHoneyValues } from './honey-credentials.ts';
import type { HoneyCredentialSet } from './honey-credentials.ts';
import { buildPlantedResponse, parsePlantedPath, verifyPlantedPath } from './planted-canaries.ts';
import type { PlantedPathMatch } from './planted-canaries.ts';
import type { HmacAkiaPoolEntry } from './hmac-canaries.ts';
import { safeOrigin } from './lure-context.ts';
import { maskKey } from './llm-lure.ts';
import type { OidcPublicJwk, OidcSigningKey } from './crypto-keys.ts';
import { SessionAndAlertManager } from './alerting.ts';
import { AiDecoySynthesizer } from './ai-synthesizer.ts';
import { SiemPushForwarder, TelemetryStore } from './siem.ts';
import { handleAdminAndSiemRequest, handleDashboardLogin, isDashboardLoginRequest, normalizeAdminPrefix } from './dashboard.ts';
import type { RetryOptions } from './http-retry.ts';
import {
  buildGraphqlUnauthorizedPayload,
  buildUnauthorizedPayload,
  hasAuthCredentials,
  isAuthGatedHop,
  isGraphqlAuthGated,
  isOurEs256JwtShape,
  presentedCredential,
  presentedCredentialList,
  redactFormBody,
  redactQuery,
  replayGateHaystack,
  sha256Hex8,
} from './credential-gate.ts';
import { extractClientIp, getRateLimitKey } from './client-ip.ts';
import { KvCanaryStore, type KvHealthSnapshot, type KvWriteFailureInfo } from './kv-canary-store.ts';
import {
  CadenceTracker,
  CanaryRegistry,
  computeAiAgentScore,
  extractCanariesFromPayload,
  extractClientFingerprint,
  extractReplayCandidates,
} from './signals.ts';
import type {
  AlertSeverity,
  CanaryArtifact,
  CanaryType,
  DecoyCatalog,
  DecoyCategory,
  GeneratedDecoy,
  KvNamespaceLike,
  ClientFingerprint,
  TarpitConfig,
  TarpitEvent,
} from './types.ts';

// Public helpers that now live in focused modules, re-exported so existing imports keep working
export { extractClientIp, getRateLimitKey, isValidIp } from './client-ip.ts';
export { hasAuthCredentials, isAuthGatedHop, isGraphqlAuthGated } from './credential-gate.ts';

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

/** Protocol lures that need more than the default 4 KB body (introspection queries, chat bodies, JSON-RPC). */
const LARGE_BODY_CATEGORIES: ReadonlySet<DecoyCategory> = new Set<DecoyCategory>([
  'graphql_internal',
  'ai_mcp',
  'ai_llm_api',
  'oidc_discovery',
]);
const LARGE_BODY_CAP = 16_384;
/** Categories whose bodies are protocol-exact: optional AI synthesis must never overwrite them. */
const NO_AI_SYNTHESIS: ReadonlySet<DecoyCategory> = new Set<DecoyCategory>([
  'graphql_internal',
  'ai_mcp',
  'ai_llm_api',
  'ai_config',
  'oidc_discovery',
]);
/**
 * v2 lure categories: credential-bearing query parameters and form fields are redacted before the query
 * string and the body snippet are logged (they may be a third party's real credentials).
 */
const REDACT_QUERY_CATEGORIES: ReadonlySet<DecoyCategory> = new Set<DecoyCategory>([
  'ai_mcp',
  'ai_llm_api',
  'ai_config',
  'oidc_discovery',
]);
/** Lures whose 200 is gated on a credential we issued; a Bearer JWT there is checked against our ES256 key. */
const JWT_UNLOCK_CATEGORIES: ReadonlySet<DecoyCategory> = new Set<DecoyCategory>(['ai_mcp', 'ai_llm_api', 'oidc_discovery']);

// No per-request cap on AKIA candidates: once a window's pool is cached each check is one Map probe, far
// cheaper than the regex scan that produced the candidates, and a cap would let junk ids hide a real one.
const AKIA_ID_RE = /^AKIA[A-Z2-7]{16}$/;
/**
 * Rotation windows (current plus this many back) in which a replayed kubeconfig service-account token still
 * fires. Wider than the lure's own auth overlap: a stolen kubeconfig replayed days later is still ours.
 */
const K8S_REPLAY_WINDOWS_BACK = 7;

/** KV reads for scan candidates (body, query, header substrings) beyond the presented credentials. */
const KV_MAX_LOOKUPS_PER_REQUEST = 8;
/**
 * KV reads reserved for presented credential values, in presentedCredentialList order, so scan padding can
 * never evict a presented credential. Strict mode accepts a KV-backed canary only within this same prefix,
 * so the issuing isolate (registry) and every other isolate (KV) judge the same values and agree.
 */
const KV_MAX_PRESENTED_LOOKUPS = 16;
/** ES256-shaped presented values checked per request (a wrong kid is rejected before any crypto). */
const MAX_ES256_VERIFICATIONS = 16;
/** Upper bound on a matched HEAD TTFB sleep so a huge baseTtfbMs cannot pin a body-less request open. */
const MAX_HEAD_TTFB_MS = 10_000;

/**
 * Replays listed per event (the TARPIT_DO ingest keeps the same number). Scoring, severity and the session's
 * replay counter still use the full count; the cap only keeps one event from growing with the request, so a
 * body stuffed with hundreds of harvested canaries cannot push it past the 32 KB global-ingest limit.
 */
export const MAX_EVENT_CANARY_REPLAYS = 16;
/** Longest HTTP method recorded (the TARPIT_DO ingest bound): workerd accepts arbitrary method tokens. */
const MAX_EVENT_METHOD_LEN = 16;

function eventMethod(upperMethod: string): string {
  return upperMethod.slice(0, MAX_EVENT_METHOD_LEN);
}

/** Event view of the replayed canaries: structured, high-value credentials first, then bulk AKIA ids. */
function eventCanaryReplays(replayed: readonly CanaryArtifact[]): TarpitEvent['canaryReplays'] {
  const ordered =
    replayed.length > MAX_EVENT_CANARY_REPLAYS
      ? [...replayed.filter((c) => c.type !== 'aws_access_key'), ...replayed.filter((c) => c.type === 'aws_access_key')]
      : replayed;
  return ordered
    .slice(0, MAX_EVENT_CANARY_REPLAYS)
    .map((c) => ({ type: c.type, value: c.value, originallyIssuedToIp: c.issuedToIp }));
}

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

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
  private readonly onEvent?: (event: TarpitEvent, waitUntil?: (p: Promise<unknown>) => void) => void;
  /** Shared KV canary store bookkeeping (a no-op without options.canaryStore). */
  private readonly kvCanaries: KvCanaryStore;
  private readonly activeStreamsByIp = new Map<string, number>();
  private totalActiveStreams = 0;
  private epoch = 0;
  private lastEpochRefreshMs = 0;
  /** True when this engine may claim the fixed ROOT_LURE_PATHS (see claimsRootLures). */
  private readonly claimRootLures: boolean;
  /** BYO honey credentials (G1), normalised once. */
  private readonly honey: HoneyCredentialSet;

  constructor(
    config: TarpitConfig,
    options?: {
      /**
       * Called with every recorded (MITRE-enriched, honey-scrubbed) event. `waitUntil` is the per-request
       * background-task hook (Cloudflare ctx.waitUntil) when the caller supplied one.
       */
      onEvent?: (event: TarpitEvent, waitUntil?: (p: Promise<unknown>) => void) => void;
      fetchFn?: typeof fetch;
      /** Optional shared KV (e.g. Cloudflare TARPIT_KV) for cross-isolate canary replay detection. */
      canaryStore?: KvNamespaceLike;
      /** Optional callback invoked when a TARPIT_KV write fails (e.g. daily quota exhaustion). */
      onKvWriteError?: (info: KvWriteFailureInfo) => void;
      /**
       * True when nothing sits behind the engine (Worker without UPSTREAM_ORIGIN, standalone Node server).
       * Under ROOT_LURES=auto the fixed paths /v1/models, /v1/chat/completions and /mcp are claimed only then.
       */
      standalone?: boolean;
      /** Retry policy for alert webhook and push SIEM deliveries (default: 2 retries, see http-retry.ts). */
      retry?: RetryOptions;
    },
  ) {
    this.config = config;
    this.claimRootLures = claimsRootLures(config, options?.standalone === true);
    this.honey = honeyCredentials(config);
    this.sessionAlerts = new SessionAndAlertManager({ fetchFn: options?.fetchFn, retry: options?.retry });
    this.aiSynthesizer = new AiDecoySynthesizer({ fetchFn: options?.fetchFn });
    this.telemetry = new TelemetryStore(1000);
    this.siemForwarder = new SiemPushForwarder({ fetchFn: options?.fetchFn, retry: options?.retry });
    this.canaryRegistry = new CanaryRegistry(2000);
    this.cadenceTracker = new CadenceTracker(2000);
    this.onEvent = options?.onEvent;
    this.kvCanaries = new KvCanaryStore(config, options?.canaryStore, {
      onKvWriteError: options?.onKvWriteError,
    });
  }

  /** Returns operational health for the optional TARPIT_KV store (surfaces quota exhaustion / write failures). */
  getKvHealth(nowMs = Date.now()): KvHealthSnapshot {
    return this.kvCanaries.getHealth(nowMs);
  }

  /**
   * Local isolate replay detection, falling back to the shared KV canary store
   * using SHA-256 hashed keys (never sends plaintext user tokens to KV and supports full JWTs).
   */
  private async detectReplays(request: Request, url: URL, bodyText: string, nowMs: number): Promise<CanaryArtifact[]> {
    // One candidate scan per request, shared by every detector below, and only paid for when one needs it
    let scanned: string[] | null = null;
    const candidatesOf = (): string[] => (scanned ??= extractReplayCandidates(request, url, bodyText));

    const registered = this.canaryRegistry.isEmpty ? [] : this.canaryRegistry.matchCandidates(candidatesOf());
    // Runs before the KV lookup and with an empty registry: needs neither KV nor a prior issue here
    const gateHaystack = replayGateHaystack(request, url, bodyText);
    const stateless = this.detectStatelessCanaries(request, gateHaystack, candidatesOf, nowMs, registered);
    // A stateless verdict outranks a registry entry for the same value (the kubeconfig token is also picked
    // up from the decoy body as a generic JWT): the replay is reported once, with its precise type
    const statelessValues = new Set(stateless.map((c) => c.value));
    const known = stateless.length > 0 ? [...registered.filter((c) => !statelessValues.has(c.value)), ...stateless] : registered;
    // HMAC AKIA pool check: also stateless (zero KV reads/writes), so a brand-new isolate recognises ours
    const hmacAkia = await this.detectHmacAkia(gateHaystack, candidatesOf, nowMs, known);
    const withAkia = hmacAkia.length > 0 ? [...known, ...hmacAkia] : known;
    // BYO honey keys: config-derived, so stateless too. Artifacts carry a masked hint, never the raw value
    const byo = this.detectByoHoney(request, gateHaystack, url, nowMs);
    const local = byo.length > 0 ? [...withAkia, ...byo] : withAkia;
    const kv = this.kvCanaries;
    if (!kv.enabled || (!hasAuthCredentials(request, url) && !bodyText)) return local;

    const localValues = new Set(local.map((c) => c.value));
    const honeyValues = new Set(this.honey.values);
    // Stateless-shaped keys are never persisted (and ours were matched above): a foreign one, which is
    // exactly what key-checker traffic sends to the LLM lure, must not cost a KV read
    const eligible = (t: string) =>
      t.length >= 8 &&
      !localValues.has(t) &&
      !honeyValues.has(t) &&
      !t.startsWith('AKIA') &&
      !isStatelessCanaryShape(t) &&
      !kv.isKvMissCached(t, nowMs);

    // Tier 1: presented credential values (auth headers, credential query params, then cookies) that are
    // canary-shaped, with their own budget so body / query padding can never evict them.
    const scan = candidatesOf();
    const scanSet = new Set(scan);
    const presentedTier = presentedCredentialList(request, url)
      .slice(0, KV_MAX_PRESENTED_LOOKUPS)
      .filter((t) => scanSet.has(t) && eligible(t));
    // Tier 2: the remaining scan candidates, structured shapes (JWTs, provider tokens, passwords, recovery
    // codes) before generic hex. A request that already carries one of our high-value canaries (attributed,
    // not stateless) skips the generic hex padding, but every unmatched structured candidate is still looked
    // up: a locally known canary must not hide a KV-only one sent alongside it.
    const settledLocally = local.some((c) => c.type !== 'aws_access_key' && !c.issuedPath.startsWith('stateless:'));
    const presentedSet = new Set(presentedTier);
    const rest = scan.filter((t) => !presentedSet.has(t) && eligible(t));
    const isHex = (t: string) => /^[0-9a-f]{16,64}$/i.test(t);
    const structured = rest.filter((t) => !isHex(t));
    const scanTier = (settledLocally ? structured : [...structured, ...rest.filter(isHex)]).slice(0, KV_MAX_LOOKUPS_PER_REQUEST);
    const candidates = [...presentedTier, ...scanTier];
    if (candidates.length === 0) return local;

    const found = await kv.lookupCanaries(candidates, nowMs);
    const merged = [...local];
    for (const artifact of found) {
      if (!artifact || localValues.has(artifact.value)) continue;
      localValues.add(artifact.value);
      this.canaryRegistry.register(artifact);
      kv.markKvPersisted(artifact.value);
      merged.push(artifact);
    }
    return merged;
  }

  /**
   * BYO honey replay (G1) over the gate haystack, decoded query values and decoded Basic credentials (how git
   * sends a ghp_ token). Percent / JSON-escaped spellings are matched too. Zero KV, nothing registered.
   */
  private detectByoHoney(request: Request, gateHaystack: string, url: URL, nowMs: number): CanaryArtifact[] {
    if (this.honey.values.length === 0) return [];
    let haystack = gateHaystack;
    for (const [, v] of url.searchParams) haystack += `\n${v.slice(0, 4096)}`;
    const basic = decodeBasicAuth(request.headers.get('authorization')?.slice(0, 8200));
    if (basic) haystack += `\n${basic}`;
    return detectHoneyReplays(haystack, this.honey.values, nowMs);
  }

  /** Telemetry-safe text: every BYO honey value (raw or in any decodable spelling) replaced by its masked hint. */
  private scrub(text: string): string {
    return this.honey.values.length === 0 ? text : scrubHoneyValues(text, this.honey.values);
  }

  /** Scrubs the WHOLE text, then truncates: a honey value straddling the cut can never survive as a partial. */
  private clip(text: string, max: number): string {
    return this.scrub(text).slice(0, max);
  }

  /**
   * Client fingerprint with every free-text field scrubbed. Header-sourced ja4 / ja3 / AS org values are
   * attacker-controlled under a trusted proxy and flow into the session store (/api/stats) and clusterKey.
   */
  private scrubFingerprint(fp: ClientFingerprint): ClientFingerprint {
    if (this.honey.values.length === 0) return fp;
    const out: ClientFingerprint = { ...fp };
    if (out.ja4) out.ja4 = this.scrub(out.ja4);
    if (out.ja3) out.ja3 = this.scrub(out.ja3);
    if (out.asOrg) out.asOrg = this.scrub(out.asOrg);
    if (out.country) out.country = this.scrub(out.country);
    return out;
  }

  /**
   * Stateless replay detection for seed-derived canaries: AI canaries (provider keys, gateway key, MCP token)
   * of the current and previous rotation window, and the .kube/config service-account token of the last
   * K8S_REPLAY_WINDOWS_BACK windows. Any isolate sharing the seed recognises them, whatever its epoch, with
   * zero KV reads or writes. Gated on cheap substring checks so ordinary traffic never pays for a scan.
   */
  private detectStatelessCanaries(
    request: Request,
    gateHaystack: string,
    candidatesOf: () => string[],
    nowMs: number,
    known: CanaryArtifact[],
  ): CanaryArtifact[] {
    const hits = gateHaystack.includes('eyJ') ? this.detectK8sSaToken(request, candidatesOf, nowMs) : [];
    if (!hasLlmKeyMarker(gateHaystack)) return hits;

    const windowId = getWindowId(this.config, nowMs);
    const maps = [statelessLlmCanaries(this.config.seed, windowId)];
    if (this.config.rotationWindowHours > 0 && windowId > 0) maps.push(statelessLlmCanaries(this.config.seed, windowId - 1));
    for (const token of candidatesOf()) {
      if (known.some((c) => c.value === token)) continue;
      const match = maps[0]!.get(token) ?? maps[1]?.get(token);
      if (!match) continue;
      const artifact: CanaryArtifact = {
        type: match.type,
        value: token,
        issuedToIp: 'unknown',
        issuedPath: `stateless:${match.label}`,
        issuedAt: new Date(nowMs).toISOString(),
      };
      this.canaryRegistry.register(artifact);
      hits.push(artifact);
    }
    return hits;
  }

  /** Windows in which a replayed kubeconfig service-account token is recognised (current first). */
  private k8sReplayWindows(nowMs: number): number[] {
    const currentWindow = getWindowId(this.config, nowMs);
    if (this.config.rotationWindowHours <= 0) return [currentWindow];
    const windows = [currentWindow];
    for (let back = 1; back <= K8S_REPLAY_WINDOWS_BACK && currentWindow - back >= 0; back++) windows.push(currentWindow - back);
    return windows;
  }

  /**
   * The kubeconfig service-account token, presented anywhere (Authorization: Bearer as kubectl sends it, or
   * any scanned header / query / body slot), recomputed and compared statelessly. Never registered or persisted.
   */
  private detectK8sSaToken(request: Request, candidatesOf: () => string[], nowMs: number): CanaryArtifact[] {
    const bearer = (request.headers.get('authorization') ?? '').slice(0, 4200).trim().match(/^Bearer\s+(\S+)$/i)?.[1];
    const candidates = new Set<string>();
    if (bearer && isK8sServiceAccountTokenShape(bearer)) candidates.add(bearer);
    for (const t of candidatesOf()) if (isK8sServiceAccountTokenShape(t)) candidates.add(t);
    if (candidates.size === 0) return [];
    const windows = this.k8sReplayWindows(nowMs);
    const hits: CanaryArtifact[] = [];
    for (const token of candidates) {
      const match = verifyK8sServiceAccountToken(this.config, windows, token);
      if (!match) continue;
      hits.push({
        type: 'k8s_sa_token',
        value: token,
        issuedToIp: 'unknown',
        issuedPath: `stateless:k8s-sa:w${match.windowId}`,
        issuedAt: new Date(nowMs).toISOString(),
      });
    }
    return hits;
  }

  /** True when `value` is the kubeconfig service-account token of a recent window (stateless, zero KV). */
  private isK8sSaToken(value: string, nowMs: number, windows = this.k8sReplayWindows(nowMs)): boolean {
    return isK8sServiceAccountTokenShape(value) && verifyK8sServiceAccountToken(this.config, windows, value) !== null;
  }

  /** Current window, plus the previous one when rotation is on (graceful overlap across a rollover). */
  private verifyWindows(nowMs: number): number[] {
    const currentWindow = getWindowId(this.config, nowMs);
    return this.config.rotationWindowHours > 0 && currentWindow > 0 ? [currentWindow, currentWindow - 1] : [currentWindow];
  }

  /**
   * Windows honoured for HMAC AKIA ids: current plus two back when rotation is on. A path matched through the
   * catalog overlap issues from the previous window's pool, so W-2 keeps those ids alive for a full window.
   */
  private akiaVerifyWindows(nowMs: number): number[] {
    const currentWindow = getWindowId(this.config, nowMs);
    if (this.config.rotationWindowHours <= 0) return [currentWindow];
    const windows = [currentWindow];
    for (let back = 1; back <= 2 && currentWindow - back >= 0; back++) windows.push(currentWindow - back);
    return windows;
  }

  /**
   * Stateless replay detection for HMAC-derived AKIA ids (env_config / terraform-state decoys) of the last
   * three windows. Gated on a substring check; after the first call per window it is pure Map probes.
   */
  private async detectHmacAkia(
    gateHaystack: string,
    candidatesOf: () => string[],
    nowMs: number,
    known: CanaryArtifact[],
  ): Promise<CanaryArtifact[]> {
    if (!gateHaystack.includes('AKIA')) return [];

    const knownValues = new Set(known.map((c) => c.value));
    const candidates = candidatesOf().filter((t) => AKIA_ID_RE.test(t) && !knownValues.has(t));
    if (candidates.length === 0) return [];

    const windows = this.akiaVerifyWindows(nowMs);
    const hits: CanaryArtifact[] = [];
    for (const token of candidates) {
      let match: Awaited<ReturnType<typeof verifyStatelessAkia>> = null;
      try {
        match = await verifyStatelessAkia(this.config.seed, windows, token);
      } catch {
        // WebCrypto unavailable: fall back to registry-only detection
        return hits;
      }
      if (!match) continue;
      const artifact: CanaryArtifact = {
        type: 'aws_access_key',
        value: token,
        issuedToIp: 'unknown',
        issuedPath: `stateless:hmac-akia:w${match.windowId}:s${match.slot}`,
        issuedAt: new Date(nowMs).toISOString(),
      };
      this.canaryRegistry.register(artifact);
      hits.push(artifact);
    }
    return hits;
  }

  /** Catalog decoy / lure / labyrinth hop, then the fixed root lure paths when this engine may claim them. */
  private resolveHit(url: URL, nowMs: number, epoch: number): { decoy: GeneratedDecoy; catalog: DecoyCatalog } | null {
    const hit = matchDecoyUrl(this.config, url, nowMs, epoch);
    if (hit || !this.claimRootLures) return hit;
    const rootLure = matchRootLure(url.pathname);
    return rootLure ? { decoy: rootLure, catalog: buildDecoyCatalog(this.config, nowMs, epoch) } : null;
  }

  /** KV bookkeeping views kept on the engine for introspection (and the existing regression tests). */
  private get kvWritesByIp(): Map<string, { windowMin: number; count: number }> {
    return this.kvCanaries.kvWritesByIp;
  }

  private get kvPersistedKeys(): Set<string> {
    return this.kvCanaries.kvPersistedKeys;
  }

  private reserveKvWrites(ip: string, wanted: number, nowMs: number): number {
    return this.kvCanaries.reserveKvWrites(ip, wanted, nowMs);
  }

  /** Persists emitted high-value canaries to KV (see KvCanaryStore.persistCanaries). */
  private persistCanaries(artifacts: CanaryArtifact[], ip: string, nowMs: number): Promise<unknown> | null {
    return this.kvCanaries.persistCanaries(artifacts, ip, nowMs, (value) => this.isK8sSaToken(value, nowMs));
  }

  /**
   * Strict auth gate verdict. Accepts only credentials every isolate judges the same way:
   * - a presented BYO honey credential (config),
   * - any presented ES256-shaped value whose signature verifies (any slot: header, cookie, ?token=),
   * - a presented HMAC pool AKIA id, re-verified statelessly (registry-only PRNG AKIAs never count),
   * - a presented seed-derived AI / gateway / MCP canary of the current or previous window,
   * - a KV-backed canary (session cookie, password, ...) presented within the first KV_MAX_PRESENTED_LOOKUPS
   *   values: exactly the prefix the KV lookup reads, so the registry and KV see the same thing.
   * A bare jti never counts.
   */
  private async strictCredentialVerdict(
    request: Request,
    url: URL,
    replayed: CanaryArtifact[],
    nowMs: number,
  ): Promise<{ accepted: boolean; verifiedJwts: CanaryArtifact[] }> {
    const presentedList = presentedCredentialList(request, url);
    const presented = new Set(presentedList);
    if (this.honey.values.some((v) => presented.has(v))) return { accepted: true, verifiedJwts: [] };

    const verifiedJwts: CanaryArtifact[] = [];
    const known = new Set(replayed.map((c) => c.value));
    const windows = this.verifyWindows(nowMs);
    let accepted = false;
    let checked = 0;
    for (const value of presentedList) {
      if (!isOurEs256JwtShape(value)) continue;
      if (checked++ >= MAX_ES256_VERIFICATIONS) break;
      if (!(await verifyOidcJwt(this.config.seed, windows, value))) continue;
      accepted = true;
      if (known.has(value)) continue;
      known.add(value);
      const artifact: CanaryArtifact = {
        type: 'jwt_token',
        value,
        issuedToIp: 'unknown',
        issuedPath: 'stateless:oidc-es256',
        issuedAt: new Date(nowMs).toISOString(),
      };
      this.canaryRegistry.register(artifact);
      verifiedJwts.push(artifact);
    }
    if (accepted) return { accepted, verifiedJwts };

    const kvPrefix = new Set(presentedList.slice(0, KV_MAX_PRESENTED_LOOKUPS));
    for (const c of replayed) {
      if (c.type === 'jwt_jti' || c.type === 'byo_honey_key' || !presented.has(c.value)) continue;
      if (c.type === 'aws_access_key') {
        if (await this.isHmacPoolAkia(c.value, nowMs)) return { accepted: true, verifiedJwts };
      } else if (STATELESS_CANARY_TYPES.has(c.type)) {
        if (this.isStatelessAiCanary(c.value, nowMs)) return { accepted: true, verifiedJwts };
      } else if (c.type === 'k8s_sa_token') {
        // Accepted only within the lure's own auth overlap (current + previous window)
        if (this.isK8sSaToken(c.value, nowMs, this.verifyWindows(nowMs))) return { accepted: true, verifiedJwts };
      } else if (c.type === 'jwt_token' && isOurEs256JwtShape(c.value)) {
        // Decided by the signature check above, whatever the registry or KV says
      } else if (kvPrefix.has(c.value)) {
        return { accepted: true, verifiedJwts };
      }
    }
    return { accepted: false, verifiedJwts };
  }

  private async isHmacPoolAkia(value: string, nowMs: number): Promise<boolean> {
    try {
      return (await verifyStatelessAkia(this.config.seed, this.akiaVerifyWindows(nowMs), value)) !== null;
    } catch {
      return false;
    }
  }

  private isStatelessAiCanary(value: string, nowMs: number): boolean {
    return this.verifyWindows(nowMs).some((w) => statelessLlmCanaries(this.config.seed, w).has(value));
  }

  /**
   * Defense in depth: every string anywhere in the event scrubbed (a no-op when no honey is configured).
   * Walks the values instead of regex-replacing serialized JSON, so an escape sequence can never be split.
   * Fields are already scrubbed before truncation where they are built (see clip()).
   */
  /** Every recorded event: MITRE ATT&CK / Engage enrichment (mitre.ts), then honey scrubbing. */
  private finalizeEvent(event: TarpitEvent): TarpitEvent {
    const { mitreAttack, mitreEngage } = classifyMitre(event);
    return this.scrubEvent({ ...event, mitreAttack, mitreEngage });
  }

  private scrubEvent(event: TarpitEvent): TarpitEvent {
    if (this.honey.values.length === 0) return event;
    const walk = (v: unknown): unknown => {
      if (typeof v === 'string') return this.scrub(v);
      if (Array.isArray(v)) return v.map(walk);
      if (v && typeof v === 'object') {
        const out: Record<string, unknown> = {};
        for (const [k, val] of Object.entries(v)) out[k] = walk(val);
        return out;
      }
      return v;
    };
    return walk(event) as TarpitEvent;
  }

  /**
   * Records one tripwire hit (planted canary, S3 or Kubernetes lure) and returns its answer whole and fast:
   * these imitate real APIs, so they are never throttled, dripped or AI-synthesised.
   */
  private serveDirect(params: {
    request: Request;
    url: URL;
    upperMethod: string;
    nowMs: number;
    category: DecoyCategory;
    windowId: number;
    status: number;
    contentType: string;
    headers: Record<string, string>;
    body: Uint8Array;
    indicators: string[];
    replayed: CanaryArtifact[];
    /** Extra replays not represented as artifacts (e.g. a valid SigV4 key or service-account token). */
    extraReplayCount?: number;
    isCredentialAttempt?: boolean;
    classification?: { severity: AlertSeverity; triggerReason: string };
    /** `classification` is a severity floor over classifySeverity, not a pin. */
    classificationIsFloor?: boolean;
    fixedAiAgentScore?: number;
    /**
     * Passive traffic (async job polls) that a well-behaved client is TOLD to repeat: not fed to the cadence
     * tracker and scored without burst / cadence / repeat-hit penalties.
     */
    passive?: boolean;
    options?: { waitUntil?: (p: Promise<unknown>) => void; remoteAddress?: string };
  }): HandleResult {
    const { request, url, upperMethod, nowMs, replayed, options } = params;
    const ip = extractClientIp(request, this.config, options?.remoteAddress);
    const nowIso = new Date(nowMs).toISOString();
    const cadence = params.passive
      ? { burstCount2s: 0, interRequestMs: null, behavioralIndicators: [] as string[] }
      : this.cadenceTracker.recordAndAssess(ip, nowMs);
    const fingerprint = this.scrubFingerprint(extractClientFingerprint(request, this.config.trustedProxy));
    const hasFingerprint = Object.keys(fingerprint).length > 0;
    const staticIndicators = detectArtexIndicators(request, url);
    const indicators = [
      ...new Set([
        ...params.indicators,
        ...staticIndicators,
        ...replayed.map((c) => `canary:replayed:${c.type}`),
        ...cadence.behavioralIndicators,
      ]),
    ];
    const replayCount = replayed.length + (params.extraReplayCount ?? 0);
    const isHead = upperMethod === 'HEAD';
    const served = isHead ? 0 : params.body.length;
    const aiAgentScore =
      params.fixedAiAgentScore ??
      computeAiAgentScore({
        canaryReplays: replayCount,
        isLabyrinthHop: false,
        isCredentialAttempt: params.isCredentialAttempt ?? false,
        knownAofIndicators: staticIndicators.length,
        burstCount2s: cadence.burstCount2s,
        interRequestMs: cadence.interRequestMs,
        sessionHitCount: params.passive ? 1 : this.sessionAlerts.getNextHitCount(ip),
      });
    const { session, severity, triggerReason } = this.sessionAlerts.recordHit({
      ip,
      nowIso,
      category: params.category,
      artexIndicators: indicators,
      isCredentialAttempt: params.isCredentialAttempt ?? false,
      canaryReplayCount: replayCount,
      aiAgentScore,
      burstCount2s: cadence.burstCount2s,
      fingerprint: hasFingerprint ? fingerprint : undefined,
      bytesServed: served,
      tokensBurned: 0,
      dripMs: 0,
      classification: params.classification,
      classificationIsFloor: params.classificationIsFloor,
      passive: params.passive,
    });
    const event = this.finalizeEvent({
      timestamp: nowIso,
      ip,
      method: eventMethod(upperMethod),
      path: this.clip(url.pathname, 512),
      query: this.clip(redactQuery(url), 1024),
      category: params.category,
      statusCode: params.status,
      userAgent: this.clip(request.headers.get('user-agent') ?? '', 512),
      artexIndicators: indicators,
      aiAgentScore,
      interRequestMs: cadence.interRequestMs,
      burstCount2s: cadence.burstCount2s,
      canaryReplays: eventCanaryReplays(replayed),
      fingerprint: hasFingerprint ? fingerprint : undefined,
      estimatedBytesServed: served,
      estimatedTokensBurned: 0,
      estimatedDripMs: 0,
      windowId: params.windowId,
      epoch: this.epoch,
      severity,
      triggerReason,
      session,
    });
    this.telemetry.record(event);
    this.onEvent?.(event, options?.waitUntil);
    const bgTasks = Promise.allSettled([
      this.sessionAlerts.dispatchAlert(this.config, event, nowMs),
      this.siemForwarder.push(this.config, event),
    ]);
    if (options?.waitUntil) options.waitUntil(bgTasks);
    else void bgTasks;

    const headers = new Headers(this.config.mirrorHeaders);
    for (const [k, v] of Object.entries(params.headers)) headers.set(k, v);
    headers.set('Content-Type', params.contentType);
    if (!headers.has('Cache-Control')) headers.set('Cache-Control', 'no-store');
    headers.set('Content-Length', String(params.body.length));
    const body = isHead || params.body.length === 0 ? null : params.body;
    return { matched: true, event, response: new Response(body as Uint8Array<ArrayBuffer> | null, { status: params.status, headers }) };
  }

  /** A verified planted canary fired: CRITICAL event plus a realistic passive answer, never throttled. */
  private async handlePlanted(
    request: Request,
    url: URL,
    upperMethod: string,
    planted: PlantedPathMatch,
    nowMs: number,
    options?: { waitUntil?: (p: Promise<unknown>) => void; remoteAddress?: string },
  ): Promise<HandleResult> {
    const payload = buildPlantedResponse(planted);
    const replayed = await this.detectReplays(request, url, '', nowMs);
    return this.serveDirect({
      request,
      url,
      upperMethod,
      nowMs,
      category: 'planted_canary',
      windowId: getWindowId(this.config, nowMs),
      status: payload.status,
      contentType: payload.contentType,
      headers: { ...payload.headers, 'Cache-Control': 'no-store' },
      body: TEXT_ENCODER.encode(payload.body),
      indicators: [`canary:planted:${planted.kind}:${planted.label}`],
      replayed,
      classification: { severity: 'critical', triggerReason: 'planted_canary_triggered' },
      fixedAiAgentScore: 100,
      options,
    });
  }

  /**
   * S3 / Kubernetes lure owning this path (current window, then the previous one across a rollover), or null.
   * Prefix-matched and only when AI lures are on; catalog decoys and the 13 v2 lures always win first.
   */
  private matchInfraLure(url: URL, nowMs: number): { kind: InfraLureKind; subPath: string; windowId: number; index: LureIndex } | null {
    if (this.config.enableAiLures === false) return null;
    for (const windowId of this.verifyWindows(nowMs)) {
      const index = lureIndexFor(this.config, windowId);
      if (!index) return null;
      const m = matchInfraPrefix(url.pathname, index);
      if (m) return { kind: m.kind, subPath: m.subPath, windowId, index };
    }
    return null;
  }

  /** Org slug for the Kubernetes lure's namespaces and secret names. */
  private orgSlug(): string {
    return (this.config.organizationHint ?? '').toLowerCase().replace(/[^a-z0-9]+/g, '').slice(0, 20) || 'platform';
  }

  /** Tripwire-depth S3 (SigV4-verified) and Kubernetes API lures. Zero KV for the credential checks. */
  private async handleInfraLure(
    request: Request,
    url: URL,
    upperMethod: string,
    match: { kind: InfraLureKind; subPath: string; windowId: number; index: LureIndex },
    nowMs: number,
    options?: { waitUntil?: (p: Promise<unknown>) => void; remoteAddress?: string },
  ): Promise<HandleResult> {
    const replayed = await this.detectReplays(request, url, '', nowMs);
    const seed = this.config.seed;
    const base = { request, url, upperMethod, nowMs, windowId: match.windowId, replayed, options };

    if (match.kind === 'job') {
      const res = await buildJobLureResponse({
        config: this.config,
        windowId: match.windowId,
        method: upperMethod,
        subPath: match.subPath,
        jobBasePath: match.index.jobBasePath,
        nowMs,
      });
      // A canary replayed on a poll is still a replay (normal classification). Valid polls are passive medium
      // telemetry pinned so they never escalate on repetition alone. A queued job (high) and forged-id /
      // 405 / expired probes (medium) are only a FLOOR: bursty or known-agent traffic still reaches critical.
      const classification =
        replayed.length > 0
          ? undefined
          : res.action === 'job_created'
            ? { severity: 'high' as const, triggerReason: 'export_job_requested_in_tarpit' }
            : { severity: 'medium' as const, triggerReason: res.isPoll ? 'export_job_polled_in_tarpit' : 'export_job_probe' };
      return this.serveDirect({
        ...base,
        category: 'export_job',
        status: res.status,
        contentType: res.contentType,
        headers: res.headers,
        body: TEXT_ENCODER.encode(res.body),
        indicators: [`lure:job:${res.action}`],
        classification,
        classificationIsFloor: !res.isPoll,
        passive: res.isPoll,
      });
    }

    if (match.kind === 's3') {
      const windows = this.akiaVerifyWindows(nowMs);
      const lookup: SigV4SecretLookup = async (accessKeyId) => {
        if (this.honey.aws?.accessKeyId === accessKeyId) return this.honey.aws.secretAccessKey;
        try {
          return (await verifyStatelessAkia(seed, windows, accessKeyId))?.secretAccessKey ?? null;
        } catch {
          return null;
        }
      };
      const sigv4 = await verifyAwsSigV4(request, url, lookup, nowMs);
      const res = await buildS3LureResponse({
        method: upperMethod,
        url,
        subPath: match.subPath,
        bucket: match.index.s3Bucket,
        createdAt: new Date(k8sWindowStartMs(this.config, match.windowId) - 86_400_000 * 90).toISOString().replace(/\.\d{3}Z$/, '.000Z'),
        sigv4,
        range: request.headers.get('range'),
        objects: async () => {
          const pool = await getWindowAkiaPool(seed, match.windowId).catch(() => []);
          return buildS3Objects(this.config, match.windowId, k8sWindowStartMs(this.config, match.windowId), match.index.s3Bucket, pool);
        },
      });
      // A valid signature proves possession of a secret we issued: count it even if the id was not scanned
      const akiaSeen = replayed.some((c) => c.type === 'aws_access_key' || c.type === 'byo_honey_key');
      return this.serveDirect({
        ...base,
        category: 's3_storage',
        status: res.status,
        contentType: res.contentType,
        headers: res.headers,
        body: res.body,
        indicators: [`lure:s3:${res.action}`, sigv4.ok ? 'sigv4:valid' : `sigv4:${sigv4.code.toLowerCase()}`],
        extraReplayCount: sigv4.ok && !akiaSeen ? 1 : 0,
        isCredentialAttempt: Boolean(request.headers.get('authorization')),
        classification: res.triggerReason ? { severity: 'critical', triggerReason: res.triggerReason } : undefined,
      });
    }

    const bearer = (request.headers.get('authorization') ?? '').slice(0, 4200).trim().match(/^Bearer\s+(\S+)$/i)?.[1];
    const windows = this.verifyWindows(nowMs);
    let saToken = false;
    let authenticated = false;
    let k8sReplayed = replayed;
    if (bearer) {
      // Replay detection honours older windows too; the lure itself authenticates current + previous only
      saToken = this.isK8sSaToken(bearer, nowMs, windows);
      authenticated =
        saToken ||
        this.honey.values.includes(bearer) ||
        replayed.some((c) => c.value === bearer && c.type !== 'jwt_jti' && c.type !== 'k8s_sa_token');
      if (!authenticated && isOurEs256JwtShape(bearer) && (await verifyOidcJwt(seed, windows, bearer))) {
        authenticated = true;
        // A login token this isolate never issued (and KV does not know): its verified signature proves it is
        // ours, so it is reported as a replay here exactly as on the issuing isolate and on every other lure
        const artifact: CanaryArtifact = {
          type: 'jwt_token',
          value: bearer,
          issuedToIp: 'unknown',
          issuedPath: 'stateless:oidc-es256',
          issuedAt: new Date(nowMs).toISOString(),
        };
        this.canaryRegistry.register(artifact);
        k8sReplayed = [...replayed, artifact];
      }
    }
    const pool = authenticated ? await getWindowAkiaPool(seed, match.windowId).catch(() => []) : [];
    const res = buildK8sLureResponse({
      config: this.config,
      windowId: match.windowId,
      method: upperMethod,
      subPath: match.subPath,
      authenticated,
      org: this.orgSlug(),
      pool,
      accept: request.headers.get('accept'),
    });
    return this.serveDirect({
      ...base,
      replayed: k8sReplayed,
      category: 'k8s_api',
      status: res.status,
      contentType: res.contentType,
      headers: res.headers,
      body: TEXT_ENCODER.encode(res.body),
      indicators: [`lure:k8s:${res.action}`, ...(saToken ? ['k8s:serviceaccount-token'] : [])],
      // The token is normally already a replayed artifact (detectStatelessCanaries): never count it twice
      extraReplayCount: saToken && !replayed.some((c) => c.type === 'k8s_sa_token') ? 1 : 0,
      isCredentialAttempt: Boolean(bearer),
      classification: res.triggerReason ? { severity: 'critical', triggerReason: res.triggerReason } : undefined,
    });
  }

  getEpoch(): number {
    return this.epoch;
  }

  /** This isolate's running telemetry totals (compared against a TARPIT_DO snapshot before preferring it). */
  getTelemetryTotals(): ReturnType<TelemetryStore['getTotals']> {
    return this.telemetry.getTotals();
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
    if (upperMethod === 'POST' && isDashboardLoginRequest(upperMethod, url, this.config)) {
      return true;
    }
    if (
      this.config.enableRobotsLure &&
      url.pathname === '/robots.txt' &&
      (upperMethod === 'GET' || upperMethod === 'HEAD')
    ) {
      return true;
    }
    // Shape only (sync): a forged tag is rejected in handle() and answered like any unknown route. Adapters
    // that must not consume a request body for a forged tag check isVerifiedPlantedCandidate() first.
    if (parsePlantedPath(url.pathname)) return true;
    return this.resolveHit(url, nowMs, this.epoch) !== null || this.matchInfraLure(url, nowMs) !== null;
  }

  /** True when the path is /_c/-shaped (a planted canarytoken candidate whose tag still needs verifying). */
  isPlantedShape(url: URL): boolean {
    return parsePlantedPath(url.pathname) !== null;
  }

  /**
   * Async, body-free HMAC check of a /_c/<kind>/<label>/<tag> path. Adapters call this BEFORE draining a
   * request body, so a forged /_c/ POST reaches the host app with its body intact (no hang, no fingerprint).
   */
  async isVerifiedPlantedCandidate(url: URL): Promise<boolean> {
    if (!parsePlantedPath(url.pathname)) return false;
    return (await verifyPlantedPath(this.config.seed, url.pathname)) !== null;
  }

  /**
   * Body-free canary replay inspection for non-decoy (real) routes.
   * Used both by handle() when a route misses and by Node/Express middleware
   * so real-route canary replays are detected without touching req streams.
   */
  async inspectRealRouteReplay(
    request: Request,
    url: URL,
    method: string,
    options?: {
      waitUntil?: (p: Promise<unknown>) => void;
      nowMs?: number;
      remoteAddress?: string;
    },
  ): Promise<boolean> {
    const nowMs = options?.nowMs ?? Date.now();
    const realRouteCanaries = await this.detectReplays(request, url, '', nowMs);
    if (realRouteCanaries.length === 0) return false;

    const upperMethod = method.toUpperCase();
    const activeEpoch = this.epoch;
    const ip = extractClientIp(request, this.config, options?.remoteAddress);
    const nowIso = new Date(nowMs).toISOString();
    const cadence = this.cadenceTracker.recordAndAssess(ip, nowMs);
    const fingerprint = this.scrubFingerprint(extractClientFingerprint(request, this.config.trustedProxy));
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
    const event = this.finalizeEvent({
      timestamp: nowIso,
      ip,
      method: eventMethod(upperMethod),
      path: this.clip(url.pathname, 512),
      query: this.clip(redactQuery(url), 1024),
      category: 'labyrinth_hop',
      statusCode: 0,
      userAgent: this.clip(request.headers.get('user-agent') ?? '', 512),
      artexIndicators: indicators,
      aiAgentScore,
      interRequestMs: cadence.interRequestMs,
      burstCount2s: cadence.burstCount2s,
      canaryReplays: eventCanaryReplays(realRouteCanaries),
      fingerprint: hasFingerprint ? fingerprint : undefined,
      estimatedBytesServed: 0,
      estimatedTokensBurned: 0,
      estimatedDripMs: 0,
      windowId: 0,
      epoch: activeEpoch,
      severity,
      triggerReason,
      session,
    });
    this.telemetry.record(event);
    this.onEvent?.(event, options?.waitUntil);
    const bgTasks = Promise.allSettled([
      this.sessionAlerts.dispatchAlert(this.config, event, nowMs),
      this.siemForwarder.push(this.config, event),
    ]);
    if (options?.waitUntil) options.waitUntil(bgTasks);
    else void bgTasks;
    return true;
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
        nowMs,
        this.kvCanaries.enabled ? this.kvCanaries.getHealth(nowMs) : undefined,
      );
      if (adminRes) {
        return { matched: true, response: adminRes };
      }
    }
    // 0b. Browser login when ?token= is off: POST the token to <prefix>/dashboard. A wrong or missing token
    // falls through untouched (the body is read from a clone), so it gets the same miss as any unknown path.
    if (upperMethod === 'POST' && isDashboardLoginRequest(upperMethod, url, this.config)) {
      const loginRes = await handleDashboardLogin(request, url, this.config);
      if (loginRes) {
        return { matched: true, response: loginRes };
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

    // 1b. Non-rotating planted canarytokens (/_c/<kind>/<label>/<tag>). A forged tag falls through and is
    // answered exactly like any other unknown route.
    if (parsePlantedPath(url.pathname)) {
      const planted = await verifyPlantedPath(this.config.seed, url.pathname);
      if (planted) return this.handlePlanted(request, url, upperMethod, planted, nowMs, options);
    }

    // 2. Match polymorphic root decoys (current window/epoch + graceful overlap) or labyrinth hops
    const activeEpoch = this.epoch;
    let hit = this.resolveHit(url, nowMs, activeEpoch);

    // OIDC lure + verifiable login tokens: one deterministic ES256 key per (seed, window). If the runtime
    // cannot derive it, logins keep their unsigned decoy tokens and the OIDC paths are simply not served,
    // rather than publishing a JWKS that verifies nothing.
    let signingKey: OidcSigningKey | null = null;
    const oidcJwks: OidcPublicJwk[] = [];
    if (
      hit &&
      this.config.enableAiLures !== false &&
      (hit.decoy.category === 'oidc_discovery' || (hit.decoy.category === 'admin_portal' && upperMethod === 'POST'))
    ) {
      const windowId = hit.catalog.windowId;
      signingKey = await getOidcSigningKey(this.config.seed, windowId);
      if (signingKey) {
        oidcJwks.push(signingKey.publicJwk);
        if (hit.decoy.template === 'oidc-jwks' && this.config.rotationWindowHours > 0 && windowId > 0) {
          const previous = await getOidcSigningKey(this.config.seed, windowId - 1);
          if (previous) oidcJwks.push(previous.publicJwk);
        }
      } else if (hit.decoy.category === 'oidc_discovery') {
        hit = null;
      }
    }

    if (!hit) {
      // Prefix-matched infra lures (S3, Kubernetes API) only after every exact decoy / lure / hop has missed
      const infra = this.matchInfraLure(url, nowMs);
      if (infra) return this.handleInfraLure(request, url, upperMethod, infra, nowMs, options);
      await this.inspectRealRouteReplay(request, url, upperMethod, {
        remoteAddress: options?.remoteAddress,
        nowMs,
        waitUntil: options?.waitUntil,
      });
      return { matched: false };
    }

    const ip = extractClientIp(request, this.config, options?.remoteAddress);

    // Bounded body read (4 KB, or 16 KB for the protocol lures) only on confirmed decoy POST/PUT hits
    let bodyText = '';
    let bodyTruncated = false;
    if (upperMethod === 'POST' || upperMethod === 'PUT') {
      const bounded = await readBoundedBody(request, LARGE_BODY_CATEGORIES.has(hit.decoy.category) ? LARGE_BODY_CAP : 4096);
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
      // The key is cached per path and served to every later client, so its comment must not come from the
      // request: a Host header would let the first visitor write text into everyone else's copy
      const realKeys = await getOrGenerateWindowKeys(keyCacheId, `deploy@${this.orgSlug()}`);
      if (realKeys) {
        realTlsPem = realKeys.tlsPem;
        realSshPem = realKeys.sshPem;
      }
    }

    // Replay detection runs before payload generation so the protocol lures can tell one of our canaries
    // from a foreign credential. The result is reused for scoring and severity below.
    let replayedCanaries = await this.detectReplays(request, url, bodyText, nowMs);
    const credential = presentedCredential(request, url);
    // Only the presented credential itself can unlock a lure. A known jti elsewhere in the request, or
    // inside a forged, alg:none or payload-tampered token, is still reported as a replay but unlocks nothing.
    const unlockTypes: CanaryType[] = credential
      ? replayedCanaries.filter((c) => c.value === credential && c.type !== 'jwt_jti').map((c) => c.type)
      : [];
    if (
      credential &&
      credential.startsWith('eyJ') &&
      JWT_UNLOCK_CATEGORIES.has(hit.decoy.category) &&
      !unlockTypes.includes('jwt_token')
    ) {
      // Not a token this isolate (or KV) knows byte for byte: accept it only if its ES256 signature verifies
      // against our seed + window key for its kid. Stateless, so a login signed by another isolate works.
      const windows = this.verifyWindows(nowMs);
      if (await verifyOidcJwt(this.config.seed, windows, credential)) {
        const artifact: CanaryArtifact = {
          type: 'jwt_token',
          value: credential,
          issuedToIp: 'unknown',
          issuedPath: 'stateless:oidc-es256',
          issuedAt: new Date(nowMs).toISOString(),
        };
        this.canaryRegistry.register(artifact);
        replayedCanaries = [...replayedCanaries, artifact];
        unlockTypes.push('jwt_token');
      }
    }

    // Auth gates: auth-gated labyrinth hops, and GraphQL execution when AUTH_GATE_GRAPHQL asks for it
    const gatedHop = hit.decoy.category === 'labyrinth_hop' && isAuthGatedHop(this.config, url);
    const gatedGraphql = hit.decoy.category === 'graphql_internal' && upperMethod === 'POST' && isGraphqlAuthGated(this.config);
    const bearerLooksLikeOurEs256 = Boolean(credential && isOurEs256JwtShape(credential));
    let es256Verified = unlockTypes.includes('jwt_token');
    let es256Rejected = false;
    if ((gatedHop || gatedGraphql) && bearerLooksLikeOurEs256 && !es256Verified) {
      const windows = this.verifyWindows(nowMs);
      if (await verifyOidcJwt(this.config.seed, windows, credential!)) es256Verified = true;
      else es256Rejected = true;
    }

    let credentialAccepted = true;
    if (gatedHop || gatedGraphql) {
      if (this.config.authGateMode === 'strict') {
        const verdict = await this.strictCredentialVerdict(request, url, replayedCanaries, nowMs);
        credentialAccepted = es256Verified || verdict.accepted;
        if (verdict.verifiedJwts.length > 0) replayedCanaries = [...replayedCanaries, ...verdict.verifiedJwts];
      } else {
        credentialAccepted = hasAuthCredentials(request, url) && !es256Rejected;
      }
    }
    const hopAuthGated = gatedHop && !credentialAccepted;
    const graphqlAuthGated = gatedGraphql && !credentialAccepted;
    // Any 401 answer: never throttled or delayed (real 401s return fast and whole)
    const authGated = hopAuthGated || graphqlAuthGated;

    // Decoys advertising AWS keys get a pair from the window's HMAC pool (cached after the first build), so
    // the generator stays pure and synchronous. Any failure keeps the PRNG key, as before.
    let hmacAkiaPool: HmacAkiaPoolEntry[] | undefined;
    if (
      hit.decoy.category === 'env_config' ||
      (hit.decoy.category === 'crypto_infra' && hit.decoy.template === 'terraform-state')
    ) {
      try {
        hmacAkiaPool = await getWindowAkiaPool(this.config.seed, hit.catalog.windowId);
      } catch {
        hmacAkiaPool = undefined;
      }
    }
    const payload = hopAuthGated
      ? buildUnauthorizedPayload()
      : graphqlAuthGated
        ? buildGraphqlUnauthorizedPayload()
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
            hmacAkiaPool,
            lure: {
              origin: safeOrigin(url, request.headers.get('host')),
              accept: request.headers.get('accept') ?? undefined,
              mcpProtocolVersion: request.headers.get('mcp-protocol-version') ?? undefined,
              credential,
              hasBasicAuth: /^Basic\s+[A-Za-z0-9+/=]{4,}$/i.test((request.headers.get('authorization') ?? '').trim()),
              unlockTypes,
              oidcJwks,
              oidcKid: signingKey?.kid,
            },
          });

    // Optional AI synthesis for 200 OK decoy payloads (cached, budget-capped, falls back to local output)
    // Skipped for admin_portal POST: cached AI output would overwrite the fresh per-login session_id/access_token
    if (
      payload.status === 200 &&
      upperMethod !== 'HEAD' &&
      !(hit.decoy.category === 'admin_portal' && upperMethod === 'POST') &&
      !NO_AI_SYNTHESIS.has(hit.decoy.category) &&
      this.config.aiProvider !== 'none' &&
      this.config.aiApiKey &&
      // A body carrying BYO honey credentials is never sent to a third-party model (or replaced by one)
      !this.honey.values.some((v) => payload.body.includes(v))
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
          // Everything attacker-supplied is honey-scrubbed before it can reach a third-party model
          path: this.scrub(url.pathname),
          contentType: aiContentType,
          method: upperMethod,
          windowId: hit.catalog.windowId,
          epoch: matchedEpoch,
          depth,
          businessContext: this.config.aiBusinessContext,
          attackerSnippet: bodyText ? this.scrub(bodyText) : undefined,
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

    // Replace the login token's placeholder signature with a real ES256 signature from the published key.
    // Same length (86 chars), so nothing else in the body moves.
    if (signingKey && hit.decoy.category === 'admin_portal' && upperMethod === 'POST' && payload.status === 200) {
      try {
        const token = (JSON.parse(payload.body) as { access_token?: unknown }).access_token;
        // Only tokens minted for this key (header kid matches) are signed
        const header = typeof token === 'string' ? (JSON.parse(atob(token.split('.')[0]!.replace(/-/g, '+').replace(/_/g, '/'))) as { kid?: unknown }) : null;
        if (typeof token === 'string' && header?.kid === signingKey.kid) {
          const cut = token.lastIndexOf('.');
          const signature = await signEs256(signingKey, token.slice(0, cut));
          if (signature) payload.body = payload.body.replace(token, `${token.slice(0, cut)}.${signature}`);
        }
      } catch {
        // AI-synthesised or otherwise non-JSON body: keep the decoy token as generated
      }
    }

    const bytes = await maybeGzipBytes(payload.body, Boolean(payload.gzip));
    const transmittedBytes = upperMethod === 'HEAD' ? 0 : bytes.length;
    const estTokens = upperMethod === 'HEAD' ? 0 : Math.ceil(payload.body.length / 4);
    const nowIso = new Date(nowMs).toISOString();

    // Strongest signals: canary replay, behavioral cadence/fan-out, and TLS JA4/ASN fingerprint
    const cadence = this.cadenceTracker.recordAndAssess(ip, nowMs);
    const fingerprint = this.scrubFingerprint(extractClientFingerprint(request, this.config.trustedProxy));

    const staticIndicators = detectArtexIndicators(request, url);
    const canaryIndicators = replayedCanaries.map((c) => `canary:replayed:${c.type}`);
    const indicators = [...new Set([...staticIndicators, ...canaryIndicators, ...cadence.behavioralIndicators])];

    const isCredentialAttempt =
      (hit.decoy.category === 'admin_portal' && upperMethod === 'POST' && bodyText.trim().length > 0) ||
      payload.agentAction === 'oidc_token_request';

    // Foreign keys are never stored or logged in full: masked form plus 8 hex of the SHA-256 only
    const agentProtocol = payload.agentProtocol ? { ...payload.agentProtocol } : undefined;
    if (agentProtocol && credential && payload.agentAction === 'llm_foreign_key_probe') {
      agentProtocol.foreignKeyHint = `${maskKey(credential)}:${await sha256Hex8(credential)}`;
    }

    // Register any new prized canary assets emitted in this 200 OK payload for closed-loop replay detection
    let kvPersistPromise: Promise<unknown> | null = null;
    if (payload.status === 200 && upperMethod !== 'HEAD') {
      // Protocol lures list their canaries explicitly, so attacker-chosen strings reflected into a body
      // (GraphQL aliases, JSON-RPC ids) can never be registered. Everything else is scanned as before.
      const emitted: CanaryArtifact[] = payload.emittedCanaries
        ? payload.emittedCanaries.map((c) => ({ ...c, issuedToIp: ip, issuedPath: url.pathname, issuedAt: nowIso }))
        : extractCanariesFromPayload(payload.body, payload.headers, { ip, path: url.pathname, issuedAt: nowIso });
      // BYO honey values are detected from config: never registered (dashboard) nor persisted (KV). Overlap,
      // not equality: the extractor can stop short of a trailing '-', '=', '+' or '/', leaving a fragment
      const ours =
        this.honey.values.length > 0 ? emitted.filter((c) => !overlapsHoneyValue(c.value, this.honey.values)) : emitted;
      for (const c of ours) this.canaryRegistry.register(c);
      // Offer everything emitted: persistCanaries skips values this isolate already wrote to KV
      kvPersistPromise = this.persistCanaries(ours, ip, nowMs);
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
        isAgentProtocol: payload.agentAction !== undefined || payload.agentProtocol?.kind === 'mcp',
      });

      const hasFingerprint = Object.keys(fingerprint).length > 0;
      const { session, severity, triggerReason } = this.sessionAlerts.recordHit({
        ip,
        nowIso,
        agentAction: payload.agentAction,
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
      // An agent action with no canary behind it (anonymous mutation, token-endpoint guess) must not rotate
      // all catalog paths: one unauthenticated POST would otherwise churn the epoch for everyone.
      const unauthenticatedAgentAction = payload.agentAction !== undefined && replayedCanaries.length === 0;
      if (severity === 'critical' && this.config.epochRefreshCooldownMin > 0 && !unauthenticatedAgentAction) {
        const cooldownMs = this.config.epochRefreshCooldownMin * 60_000;
        if (this.lastEpochRefreshMs === 0 || nowMs - this.lastEpochRefreshMs >= cooldownMs) {
          this.epoch += 1;
          this.lastEpochRefreshMs = nowMs;
        }
      }

      const event = this.finalizeEvent({
        timestamp: nowIso,
        ip,
        method: eventMethod(upperMethod),
        path: this.clip(url.pathname, 512),
        query: this.clip(REDACT_QUERY_CATEGORIES.has(hit.decoy.category) ? redactQuery(url) : url.search, 1024),
        category: hit.decoy.category,
        statusCode: payload.status,
        userAgent: this.clip(request.headers.get('user-agent') ?? '', 512),
        artexIndicators: indicators,
        aiAgentScore,
        interRequestMs: cadence.interRequestMs,
        burstCount2s: cadence.burstCount2s,
        canaryReplays: eventCanaryReplays(replayedCanaries),
        fingerprint: hasFingerprint ? fingerprint : undefined,
        estimatedBytesServed: transmittedBytes,
        estimatedTokensBurned: estTokens,
        estimatedDripMs: estTotalDelayMs,
        windowId: hit.catalog.windowId,
        epoch: matchedEpoch,
        severity,
        triggerReason,
        // Redacted and honey-scrubbed over the whole body before the cut, so a value straddling the 256th
        // char cannot leak
        capturedSnippet: bodyText
          ? this.clip(REDACT_QUERY_CATEGORIES.has(hit.decoy.category) ? redactFormBody(bodyText) : bodyText, 256)
          : undefined,
        ...(agentProtocol ? { agentProtocol } : {}),
        session,
      });

      this.telemetry.record(event);
      this.onEvent?.(event, options?.waitUntil);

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
        const limitBody = payload.rateLimitBody ?? JSON.stringify({ error: 'too_many_requests', retry_after: 5 });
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

      if (upperMethod === 'HEAD' || bytes.length === 0) {
        // Body-less lure answers too (202 notification ack, 204, 302): null-body statuses reject a stream
        releaseSlot();
        if (payload.status === 204) headers.delete('Content-Length');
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
