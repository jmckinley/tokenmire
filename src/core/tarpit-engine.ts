import { buildDecoyCatalog, makeLabyrinthHopUrl, matchDecoyUrl } from './path-generator.ts';
import { buildRobotsTxt, generateDecoyPayload } from './decoy-responses.ts';
import { getOrGenerateWindowKeys } from './crypto-keys.ts';
import { SessionAndAlertManager } from './alerting.ts';
import { AiDecoySynthesizer } from './ai-synthesizer.ts';
import { SiemPushForwarder, TelemetryStore } from './siem.ts';
import { handleAdminAndSiemRequest, normalizeAdminPrefix } from './dashboard.ts';
import {
  CadenceTracker,
  CanaryRegistry,
  computeAiAgentScore,
  extractCanariesFromPayload,
  extractClientFingerprint,
} from './signals.ts';
import type { TarpitConfig, TarpitEvent } from './types.ts';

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

function getRateLimitKey(ip: string): string {
  // Bucket IPv6 addresses by /64 prefix so a single /64 cannot exhaust global concurrency or churn LRU
  if (ip.includes(':')) {
    const groups = ip.split(':').slice(0, 4).join(':');
    return `v6:${groups}::/64`;
  }
  return ip;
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

async function readBoundedBody(request: Request, maxBytes = 4096): Promise<string> {
  if (!request.body) return '';
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const take = Math.min(value.length, maxBytes - total);
      chunks.push(value.subarray(0, take));
      total += take;
      if (total >= maxBytes) break;
    }
  } finally {
    void reader.cancel();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.length;
  }
  return TEXT_DECODER.decode(merged);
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
  private readonly activeStreamsByIp = new Map<string, number>();
  private totalActiveStreams = 0;
  private epoch = 0;
  private lastEpochRefreshMs = 0;

  constructor(
    config: TarpitConfig,
    options?: { onEvent?: (event: TarpitEvent) => void; fetchFn?: typeof fetch },
  ) {
    this.config = config;
    this.sessionAlerts = new SessionAndAlertManager({ fetchFn: options?.fetchFn });
    this.aiSynthesizer = new AiDecoySynthesizer({ fetchFn: options?.fetchFn });
    this.telemetry = new TelemetryStore(1000);
    this.siemForwarder = new SiemPushForwarder({ fetchFn: options?.fetchFn });
    this.canaryRegistry = new CanaryRegistry(2000);
    this.cadenceTracker = new CadenceTracker(2000);
    this.onEvent = options?.onEvent;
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
      const realRouteCanaries = this.canaryRegistry.detectReplay(request, url, '');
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
    if (upperMethod === 'POST' || upperMethod === 'PUT') {
      bodyText = await readBoundedBody(request, 4096);
    }

    const depth = Math.max(1, Number.parseInt(url.searchParams.get('page') ?? '1', 10) || 1);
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

    const payload = generateDecoyPayload(this.config, hit.decoy, url, upperMethod, {
      bodyText,
      nowMs,
      windowId: hit.catalog.windowId,
      epoch: matchedEpoch,
      adminPortalPath,
      requestHost,
      realTlsPem,
      realSshPem,
    });

    // Optional nimble AI synthesis for 200 OK decoy payloads (cached + budget-capped, seamless fallback)
    if (
      payload.status === 200 &&
      upperMethod !== 'HEAD' &&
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
    const replayedCanaries = this.canaryRegistry.detectReplay(request, url, bodyText);
    const cadence = this.cadenceTracker.recordAndAssess(ip, nowMs);
    const fingerprint = extractClientFingerprint(request, this.config.trustedProxy);

    const staticIndicators = detectArtexIndicators(request, url);
    const canaryIndicators = replayedCanaries.map((c) => `canary:replayed:${c.type}`);
    const indicators = [...new Set([...staticIndicators, ...canaryIndicators, ...cadence.behavioralIndicators])];

    const isCredentialAttempt = hit.decoy.category === 'admin_portal' && upperMethod === 'POST' && bodyText.trim().length > 0;

    // Register any new prized canary assets emitted in this 200 OK payload for closed-loop replay detection
    if (payload.status === 200 && upperMethod !== 'HEAD') {
      const emitted = extractCanariesFromPayload(payload.body, payload.headers, {
        ip,
        path: url.pathname,
        issuedAt: nowIso,
      });
      for (const c of emitted) {
        this.canaryRegistry.register(c);
      }
    }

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

    try {
      // Never delay HEAD requests (eliminates HEAD/curl -I timing oracle)
      const ttfbMs = canThrottle && upperMethod !== 'HEAD' && this.config.baseTtfbMs > 0
        ? Math.floor(this.config.baseTtfbMs * depthMultiplier * (0.7 + Math.random() * 0.6))
        : 0;
      const chunkDelayMs = canThrottle && upperMethod !== 'HEAD' && this.config.dripDelayMs > 0
        ? Math.floor(this.config.dripDelayMs * depthMultiplier)
        : 0;
      const estTotalDelayMs = ttfbMs + (chunkDelayMs > 0 ? chunkDelayMs * Math.max(0, this.config.dripChunks - 1) : 0);

      const nextHitCount = this.sessionAlerts.getNextHitCount(ip);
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
      const bgTasks = Promise.allSettled([alertPromise, siemPromise]);
      if (options?.waitUntil) {
        options.waitUntil(bgTasks);
      } else {
        void bgTasks;
      }

      // Fail closed with realistic 429 Too Many Requests when concurrency cap is exceeded (prevents instant-200 bypass/tell)
      if (!canThrottle && upperMethod !== 'HEAD' && (this.config.baseTtfbMs > 0 || this.config.dripDelayMs > 0)) {
        const limitHeaders = new Headers(this.config.mirrorHeaders);
        limitHeaders.set('Content-Type', 'application/json; charset=utf-8');
        limitHeaders.set('Retry-After', '5');
        limitHeaders.set('Cache-Control', 'no-store');
        return {
          matched: true,
          event,
          response: new Response(JSON.stringify({ error: 'too_many_requests', retry_after: 5 }), {
            status: 429,
            headers: limitHeaders,
          }),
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
