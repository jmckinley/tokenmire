/**
 * Runtime-neutral Web Standard Fetch / Edge Middleware adapter for TokenMire.
 * Works on Vercel Edge Middleware, Fastly Compute, Deno Deploy, Bun, and any WinterCG-compliant runtime.
 * Zero runtime dependencies; zero Node.js-only APIs (no node:*, Buffer, or process).
 */
import { configFromEnv, PersistentSeedRequiredError } from '../core/config.ts';
import { TarpitEngine } from '../core/tarpit-engine.ts';
import type { TarpitConfig, TarpitEvent } from '../core/types.ts';

export interface EdgeExecutionContext {
  waitUntil?(promise: Promise<unknown>): void;
  /**
   * Socket peer address supplied by the host runtime (Deno: `info.remoteAddr.hostname`, Bun:
   * `server.requestIP(req)?.address`). Used whenever no trusted proxy header applies.
   */
  remoteAddress?: string;
}

export interface EdgeAdapterOptions {
  /** Optional hook invoked on every recorded decoy or canary-replay event. */
  onEvent?: (event: TarpitEvent) => void | Promise<void>;
  /** Custom fetch implementation for outbound webhooks / SIEM pushes (tests). */
  fetchFn?: typeof fetch;
  /**
   * When true (default), TokenMire runs in middleware mode: real non-decoy routes return `null`
   * (or `undefined` in `createVercelEdgeMiddleware`) so the host framework serves the real app,
   * and fixed root lures (/mcp, /v1/*) are NOT claimed under ROOT_LURES=auto.
   */
  middlewareMode?: boolean;
}

type TrustedProxyDefault = 'none' | 'xff' | 'cloudflare';

function isTarpitConfig(v: TarpitConfig | Record<string, string | undefined>): v is TarpitConfig {
  return typeof (v as TarpitConfig).seed === 'string' && typeof (v as TarpitConfig).rotationWindowHours === 'number';
}

/**
 * Creates a reusable Web Standard Request -> Response | null handler.
 * Returns a Response when a decoy, lure, robots.txt, or authenticated admin/SIEM endpoint matched;
 * returns `null` when the request should pass through to the host application.
 * Always fails open on unexpected engine errors so real traffic is never disrupted.
 */
export function createEdgeHandler(
  envOrConfig: TarpitConfig | Record<string, string | undefined>,
  options: EdgeAdapterOptions = {},
): (request: Request, ctx?: EdgeExecutionContext) => Promise<Response | null> {
  // Generic runtimes (Deno Deploy, Bun, Fastly, self-hosted) may face the internet directly, where any client
  // can write X-Forwarded-For. Trusting it by default would let an attacker plant arbitrary IPs (a victim, a
  // CDN, 8.8.8.8) into the CrowdSec / IOC ban feeds. Default to 'none'; opt in with TRUSTED_PROXY=xff.
  return buildEdgeHandler(envOrConfig, options, 'none');
}

function buildEdgeHandler(
  envOrConfig: TarpitConfig | Record<string, string | undefined>,
  options: EdgeAdapterOptions,
  trustedProxyDefault: TrustedProxyDefault,
): (request: Request, ctx?: EdgeExecutionContext) => Promise<Response | null> {
  const middlewareMode = options.middlewareMode ?? true;
  let engine: TarpitEngine | null = null;
  let seedDisabled = false;

  try {
    const baseCfg = isTarpitConfig(envOrConfig)
      ? envOrConfig
      : configFromEnv({
          ...envOrConfig,
          TRUSTED_PROXY: envOrConfig.TRUSTED_PROXY ?? trustedProxyDefault,
          // Disable per-isolate epoch drift on stateless multi-isolate edge runtimes unless explicitly set > 0
          EPOCH_REFRESH_COOLDOWN_MIN: envOrConfig.EPOCH_REFRESH_COOLDOWN_MIN ?? '0',
        });
    engine = new TarpitEngine(baseCfg, {
      fetchFn: options.fetchFn,
      standalone: !middlewareMode,
      // A host hook must never break the trap: a synchronous throw here would otherwise abort engine.handle()
      // and the catch below would fail the decoy hit open to the real app.
      onEvent(event, waitUntil) {
        if (!options.onEvent) return;
        let p: Promise<unknown>;
        try {
          p = Promise.resolve(options.onEvent(event)).catch(() => undefined);
        } catch {
          return;
        }
        if (waitUntil) waitUntil(p);
      },
    });
  } catch (err) {
    if (err instanceof PersistentSeedRequiredError) {
      seedDisabled = true;
      console.error(`[tokenmire] ${err.message} (edge adapter failing open to passthrough)`);
    } else {
      throw err;
    }
  }

  return async (request: Request, ctx?: EdgeExecutionContext): Promise<Response | null> => {
    if (seedDisabled || !engine) {
      return middlewareMode ? null : new Response('Service Unavailable', { status: 503 });
    }
    try {
      const hostWaitUntil = typeof ctx?.waitUntil === 'function' ? ctx.waitUntil.bind(ctx) : undefined;
      const result = await engine.handle(request, {
        waitUntil: hostWaitUntil
          ? (p) => {
              try {
                hostWaitUntil(p);
              } catch {
                // Host rejected the background task (e.g. after the response was committed): drop it
              }
            }
          : undefined,
        remoteAddress: typeof ctx?.remoteAddress === 'string' ? ctx.remoteAddress : undefined,
      });
      return result.response ?? null;
    } catch (err) {
      console.error('[tokenmire] edge handler error (failing open):', err instanceof Error ? err.message : 'unknown');
      return null;
    }
  };
}

/**
 * Convenience wrapper for Vercel Edge Middleware (`middleware.ts`):
 * returns `Response` on trap/admin hits and `undefined` on pass-through so Vercel forwards to the origin.
 * Vercel's edge overwrites client-supplied X-Forwarded-For, so TRUSTED_PROXY defaults to 'xff' here only.
 */
export function createVercelEdgeMiddleware(
  envOrConfig: TarpitConfig | Record<string, string | undefined>,
  options: EdgeAdapterOptions = {},
): (request: Request, event?: EdgeExecutionContext) => Promise<Response | undefined> {
  const handler = buildEdgeHandler(envOrConfig, { ...options, middlewareMode: options.middlewareMode ?? true }, 'xff');
  return async (request: Request, event?: EdgeExecutionContext): Promise<Response | undefined> => {
    const res = await handler(request, event);
    return res ?? undefined;
  };
}
