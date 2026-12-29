import { clampUpstreamTimeoutMs, configFromEnv, PersistentSeedRequiredError } from '../core/config.ts';
import { handleAdminAndSiemRequest, isAuthorizedGlobalStateRequest } from '../core/dashboard.ts';
import { generateEphemeralSeed, hashString } from '../core/prng.ts';
import { PersistentStateHost } from '../core/state-persist.ts';
import type { DurableObjectStateLike } from '../core/state-persist.ts';
import { DurableStateClient, snapshotTelemetryView } from '../core/state-sync.ts';
import type { DurableObjectNamespaceLike } from '../core/state-sync.ts';
import { TarpitEngine } from '../core/tarpit-engine.ts';
import type { KvNamespaceLike, TarpitConfig } from '../core/types.ts';

interface ExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
}

function asKvNamespace(value: unknown): KvNamespaceLike | undefined {
  const kv = value as KvNamespaceLike | undefined;
  return kv && typeof kv.get === 'function' && typeof kv.put === 'function' ? kv : undefined;
}

function asDoNamespace(value: unknown): DurableObjectNamespaceLike | undefined {
  const ns = value as DurableObjectNamespaceLike | undefined;
  return ns && typeof ns.idFromName === 'function' && typeof ns.get === 'function' ? ns : undefined;
}

export interface CloudflareEnv {
  [key: string]: string | undefined | KvNamespaceLike | DurableObjectNamespaceLike;
  /** Optional Workers KV for cross-isolate canary replay detection. */
  TARPIT_KV?: KvNamespaceLike;
  /** Optional Durable Object (class TokenMireStateDO) for global /api/stats and pull SIEM / IOC feeds. */
  TARPIT_DO?: DurableObjectNamespaceLike;
}

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
]);

function computeEnvKey(env: CloudflareEnv): string {
  const keys = Object.keys(env).sort();
  const serialized = keys.map((k) => `${k}=${typeof env[k] === 'string' ? env[k] : ''}`).join('&');
  // Hash so raw secrets (TARPIT_SEED, DASHBOARD_TOKEN, AI_API_KEY) are not retained in a concatenated cache key
  return `${hashString(serialized, 0x811c9dc5).toString(16)}:${hashString(serialized, 0x9e3779b9).toString(16)}:${serialized.length}`;
}

function extractStringEnv(env: CloudflareEnv): Record<string, string | undefined> {
  const out: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(env)) {
    if (typeof v === 'string') out[k] = v;
  }
  return out;
}

interface IsolateState {
  /** Null when REQUIRE_PERSISTENT_SEED refused the seed: the engine is off (passthrough proxy or plain 503). */
  engine: TarpitEngine | null;
  config: TarpitConfig;
  doClient: DurableStateClient | undefined;
}

/**
 * Per-isolate engine cache. The default export holds one (module scope = one Worker isolate); tests create
 * several to simulate independent isolates sharing one TARPIT_DO.
 */
function createEngineCache(): (env: CloudflareEnv) => IsolateState {
  let cachedKey = '';
  let cached: IsolateState | null = null;
  let cachedKv: KvNamespaceLike | undefined;
  let cachedDo: DurableObjectNamespaceLike | undefined;

  return (env) => {
    const key = computeEnvKey(env);
    const kv = asKvNamespace(env.TARPIT_KV);
    const doNs = asDoNamespace(env.TARPIT_DO);
    // Hoisted across warm invocations so session tracking, epoch & cooldowns persist
    if (cached && cachedKey === key && cachedKv === kv && cachedDo === doNs) return cached;

    const strEnv = extractStringEnv(env);
    // Prevent per-isolate epoch drift on multi-isolate Workers (KV syncs canaries, not epochs): the refresh is
    // off unless the var is a finite number above 0. An empty or non-numeric value (a dashboard-set blank var)
    // must not fall through to the Node default of 120.
    const rawEpochCooldown = Number(strEnv.EPOCH_REFRESH_COOLDOWN_MIN?.trim() || '0');
    const epochCooldown = Number.isFinite(rawEpochCooldown) && rawEpochCooldown > 0 ? rawEpochCooldown : 0;
    const workerEnv = {
      ...strEnv,
      TRUSTED_PROXY: strEnv.TRUSTED_PROXY?.trim() || 'cloudflare',
      EPOCH_REFRESH_COOLDOWN_MIN: String(epochCooldown),
    };
    cachedKey = key;
    cachedKv = kv;
    cachedDo = doNs;
    cached = null;

    let config: TarpitConfig;
    try {
      config = configFromEnv(workerEnv);
    } catch (err) {
      if (!(err instanceof PersistentSeedRequiredError)) throw err;
      // Fail closed, cached so this logs once per isolate and not per request. The config is only used to
      // proxy (upstream origin, timeout, mirror headers); its throwaway seed never reaches an engine.
      config = configFromEnv({ ...workerEnv, REQUIRE_PERSISTENT_SEED: 'false', TARPIT_SEED: generateEphemeralSeed() });
      console.error(
        `[tokenmire] REQUIRE_PERSISTENT_SEED is set but TARPIT_SEED is unset or a placeholder: decoy engine disabled (${
          config.upstreamOrigin ? 'passthrough proxy to UPSTREAM_ORIGIN' : 'answering 503'
        }). Fix: npx wrangler secret put TARPIT_SEED`,
      );
      cached = { engine: null, config, doClient: undefined };
      return cached;
    }
    if (epochCooldown > 0) {
      console.warn(
        `[tokenmire] WARNING: EPOCH_REFRESH_COOLDOWN_MIN=${epochCooldown} on Workers: each isolate advances its own epoch, ` +
          'so isolates can drift apart and serve different decoy paths. Remove the variable (Workers default: 0).',
      );
    }
    const doClient = doNs ? new DurableStateClient(doNs) : undefined;

    const engine = new TarpitEngine(config, {
      // Shared KV lets canaries issued by one isolate be recognized when replayed against another
      canaryStore: kv,
      // No origin behind the Worker: under ROOT_LURES=auto the fixed lure paths can be claimed safely.
      // With UPSTREAM_ORIGIN they are never claimed unless ROOT_LURES=on, and nothing is probed or proxied first.
      standalone: !config.upstreamOrigin,
      onEvent(event, waitUntil) {
        console.log(JSON.stringify({ type: 'tokenmire_hit', ...event }));
        // The engine hands over events already MITRE-enriched and honey-scrubbed, so no raw BYO secret
        // ever reaches the Durable Object. pushEvent never rejects (fail-open).
        if (doClient) {
          const pushed = doClient.pushEvent(event);
          if (waitUntil) waitUntil(pushed);
          else void pushed;
        }
      },
    });

    cached = { engine, config, doClient };
    return cached;
  };
}

/**
 * Durable Object holding the global aggregate. Bind it as TARPIT_DO (see wrangler.toml). It is only reachable
 * through the binding: the public Worker never routes /_internal/* to it. Totals, sessions and the event ring
 * are persisted to `state.storage` (key tm:state:v1) and rehydrated on cold start, so eviction or a deploy
 * does not wipe the feed. Writes are batched: the first ingest after a quiet period is written at once, a
 * burst is coalesced into one write per flush interval by alarm(). Without storage (tests) it runs in memory.
 */
export class TokenMireStateDO {
  private readonly host: PersistentStateHost;

  constructor(state?: DurableObjectStateLike, _env?: unknown) {
    this.host = new PersistentStateHost(state);
  }

  async fetch(request: Request): Promise<Response> {
    return this.host.fetch(request);
  }

  /** Durable Object alarm: flushes ingests batched since the last write. Never throws. */
  async alarm(): Promise<void> {
    return this.host.alarm();
  }
}

/**
 * Safely builds an upstream proxy URL without allowing protocol-relative SSRF (`//evil.com`).
 */
export function buildSafeUpstreamUrl(incoming: URL, upstreamOrigin: string): URL | null {
  let base: URL;
  try {
    base = new URL(upstreamOrigin);
  } catch {
    return null;
  }
  if (base.protocol !== 'https:' && base.protocol !== 'http:') {
    return null;
  }

  // Collapse leading multiple slashes so `//evil.com/path` cannot hijack the origin
  const basePath = base.pathname.replace(/\/+$/, '');
  const safePath = '/' + incoming.pathname.replace(/^\/+/, '');
  const resolved = new URL(`${basePath}${safePath}${incoming.search}`, base.origin);
  if (resolved.origin !== base.origin) {
    return null;
  }
  return resolved;
}

/**
 * Header telling feed consumers which scope they received when TARPIT_DO is bound. Deliberately NOT exported:
 * workerd treats every named export of the main module as an entrypoint and refuses to start if one is not a
 * function, class or handler object (scripts/verify-workerd.ts guards this).
 */
const STATE_SCOPE_HEADER = 'X-TokenMire-State';

function withStateScope(res: Response, scope: 'global' | 'local'): Response {
  const out = new Response(res.body, res);
  out.headers.set(STATE_SCOPE_HEADER, scope);
  return out;
}

/** A plain-text status response with the mirror headers applied (the 404 every unknown route gets, 502/503/504). */
function plainResponse(config: TarpitConfig, status: number, text: string): Response {
  const headers = new Headers({ 'content-type': 'text/plain; charset=utf-8' });
  if (config.mirrorHeaders) {
    for (const [k, v] of Object.entries(config.mirrorHeaders)) headers.set(k, v);
  }
  return new Response(text, { status, headers });
}

function notFoundResponse(config: TarpitConfig): Response {
  return plainResponse(config, 404, 'Not Found');
}

/** A WebSocket handshake: GET with `Upgrade: websocket` (case-insensitive). No other upgrade token qualifies. */
function isWebSocketUpgrade(request: Request): boolean {
  return request.method.toUpperCase() === 'GET' && (request.headers.get('upgrade') ?? '').trim().toLowerCase() === 'websocket';
}

/**
 * Proxies a non-decoy request to UPSTREAM_ORIGIN. Hop-by-hop headers are stripped; only a WebSocket handshake
 * gets `Upgrade: websocket` + `Connection: Upgrade` back (any other token such as h2c stays stripped, so it
 * cannot be smuggled). Waiting for the upstream's response headers is bounded by upstreamTimeoutMs (504) and
 * follows the client's disconnect; a rejected fetch is a 502. The timer is cleared as soon as headers arrive,
 * so downloads, SSE and established WebSockets are never cut, and the upstream response is returned untouched
 * (re-wrapping would drop `response.webSocket`). Never retried: the request body is a one-shot stream.
 */
async function proxyToUpstream(request: Request, incoming: URL, config: TarpitConfig, fetchFn: typeof fetch): Promise<Response> {
  const upstream = buildSafeUpstreamUrl(incoming, config.upstreamOrigin ?? '');
  if (!upstream) {
    return new Response('Bad Request', { status: 400 });
  }
  const proxyHeaders = new Headers(request.headers);
  const webSocket = isWebSocketUpgrade(request);
  for (const h of HOP_BY_HOP_HEADERS) {
    proxyHeaders.delete(h);
  }
  if (webSocket) {
    proxyHeaders.set('Upgrade', 'websocket');
    proxyHeaders.set('Connection', 'Upgrade');
  }
  proxyHeaders.set('Host', upstream.host);

  const timeoutMs = clampUpstreamTimeoutMs(config.upstreamTimeoutMs);
  const controller = new AbortController();
  const clientSignal = request.signal as AbortSignal | undefined;
  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let onClientAbort: (() => void) | undefined;
  const gaveUp = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      timedOut = true;
      const err = new Error('upstream timeout');
      controller.abort(err);
      reject(err);
    }, timeoutMs);
    onClientAbort = () => {
      const err = new Error('client disconnected');
      controller.abort(err);
      reject(err);
    };
  });
  // Both exits are handled by the race below; this keeps a late rejection from surfacing as unhandled
  gaveUp.catch(() => undefined);
  try {
    if (clientSignal?.aborted) onClientAbort!();
    else clientSignal?.addEventListener('abort', onClientAbort!, { once: true });
    const hasBody = request.method !== 'GET' && request.method !== 'HEAD' && request.body !== null;
    const init: RequestInit & { duplex?: 'half' } = {
      method: request.method,
      headers: proxyHeaders,
      redirect: 'manual',
      signal: controller.signal,
    };
    if (hasBody) {
      init.body = request.body;
      init.duplex = 'half';
    }
    // The signal is also passed directly: a Request's own signal follows ours only weakly in some runtimes
    return await Promise.race([fetchFn(new Request(upstream.toString(), init), { signal: controller.signal }), gaveUp]);
  } catch (err) {
    if (timedOut) return plainResponse(config, 504, 'Gateway Timeout');
    console.error('[tokenmire] upstream fetch failed:', err instanceof Error ? err.message : 'unknown');
    return plainResponse(config, 502, 'Bad Gateway');
  } finally {
    clearTimeout(timer);
    if (onClientAbort) clientSignal?.removeEventListener('abort', onClientAbort);
  }
}

export interface CloudflareWorker {
  fetch(request: Request, env: CloudflareEnv, ctx: ExecutionContext, fetchFn?: typeof fetch): Promise<Response>;
}

/** Builds a Worker handler with its own isolate-scoped engine cache. */
export function createCloudflareWorker(): CloudflareWorker {
  const getIsolate = createEngineCache();
  return {
    async fetch(
      request: Request,
      env: CloudflareEnv,
      ctx: ExecutionContext,
      fetchFn: typeof fetch = fetch,
    ): Promise<Response> {
      const { engine, config, doClient } = getIsolate(env);
      const incoming = new URL(request.url);

      // REQUIRE_PERSISTENT_SEED refused the seed: no decoy, dashboard, robots lure or Durable Object is ever
      // served. A config mistake must not take the real site down, so the origin (if any) stays reachable.
      if (!engine) {
        return config.upstreamOrigin
          ? proxyToUpstream(request, incoming, config, fetchFn)
          : plainResponse(config, 503, 'Service Unavailable');
      }

      // Global stats / pull SIEM / IOC feeds from TARPIT_DO. Only AUTHENTICATED requests reach the Durable
      // Object; anything else (and any DO failure) falls through to the isolate-local, stealth 404 path below.
      const globalStateRequest = Boolean(doClient) && isAuthorizedGlobalStateRequest(request, incoming, config);
      if (doClient && globalStateRequest) {
        const snapshot = await doClient.fetchSnapshot();
        // A freshly restarted / evicted DO answers with a valid but (near-)empty aggregate: never let it
        // override a populated isolate (an IOC blocklist must not silently shrink to nothing).
        if (snapshot && snapshot.totals.totalHits >= engine.getTelemetryTotals().totalHits) {
          try {
            const kvHealth = engine.getKvHealth();
            const res = handleAdminAndSiemRequest(
              request,
              incoming,
              config,
              snapshotTelemetryView(snapshot),
              snapshot.sessions,
              [],
              snapshot.epoch,
              undefined,
              kvHealth.enabled ? kvHealth : undefined,
            );
            if (res) return withStateScope(res, 'global');
          } catch {
            // fail-open: a malformed snapshot must never break a feed; fall back to isolate-local state
          }
        }
      }

      // When UPSTREAM_ORIGIN is configured, merge decoy Disallow lines into the real site's /robots.txt instead of clobbering SEO
      if (
        config.upstreamOrigin &&
        config.enableRobotsLure &&
        incoming.pathname === '/robots.txt' &&
        (request.method === 'GET' || request.method === 'HEAD')
      ) {
        const upstreamRobotsUrl = buildSafeUpstreamUrl(incoming, config.upstreamOrigin);
        const catalog = engine.getCatalog();
        const decoyLines = catalog.robotsPaths.map((p) => `Disallow: ${p}`).join('\n');
        let upstreamText = '';
        if (upstreamRobotsUrl) {
          try {
            const upRes = await fetchFn(upstreamRobotsUrl.toString(), {
              method: 'GET',
              redirect: 'manual',
              signal: AbortSignal.timeout(2000),
            });
            if (upRes.ok) upstreamText = (await upRes.text()).trimEnd();
          } catch {
            // fall back to standalone robots.txt
          }
        }
        const merged = upstreamText
          ? `${upstreamText}\n\nUser-agent: *\n${decoyLines}\n`
          : `User-agent: *\n${decoyLines}\n`;
        const headers = new Headers(config.mirrorHeaders);
        headers.set('Content-Type', 'text/plain; charset=utf-8');
        headers.set('Cache-Control', 'public, max-age=3600');
        headers.set('Content-Length', String(new TextEncoder().encode(merged).length));
        return new Response(request.method === 'HEAD' ? null : merged, { status: 200, headers });
      }

      // Fail-open: the engine sits in front of the real site, so an unexpected engine error must never turn
      // into a Worker exception page for an ordinary visitor. The request then goes on exactly as a miss would
      // (proxied upstream, or the plain 404), unless its body was already consumed and cannot be replayed.
      let result: Awaited<ReturnType<TarpitEngine['handle']>>;
      try {
        result = await engine.handle(request, {
          waitUntil: (p) => ctx.waitUntil(p),
        });
      } catch (err) {
        console.error('[tokenmire] engine error:', err instanceof Error ? err.message : 'unknown');
        result = { matched: false };
        if (request.bodyUsed) return notFoundResponse(config);
      }

      if (result.matched && result.response) {
        return globalStateRequest ? withStateScope(result.response, 'local') : result.response;
      }

      if (config.upstreamOrigin) {
        return proxyToUpstream(request, incoming, config, fetchFn);
      }

      return notFoundResponse(config);
    },
  };
}

export default createCloudflareWorker();
