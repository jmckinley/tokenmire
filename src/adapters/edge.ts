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
  const middlewareMode = options.middlewareMode ?? true;
  let engine: TarpitEngine | null = null;
  let seedDisabled = false;

  try {
    const baseCfg = isTarpitConfig(envOrConfig)
      ? envOrConfig
      : configFromEnv({
          ...envOrConfig,
          // Default to xff on generic edge proxies unless explicitly configured
          TRUSTED_PROXY: envOrConfig.TRUSTED_PROXY ?? 'xff',
          // Disable per-isolate epoch drift on stateless multi-isolate edge runtimes unless explicitly set > 0
          EPOCH_REFRESH_COOLDOWN_MIN: envOrConfig.EPOCH_REFRESH_COOLDOWN_MIN ?? '0',
        });
    engine = new TarpitEngine(baseCfg, {
      fetchFn: options.fetchFn,
      standalone: !middlewareMode,
      onEvent(event, waitUntil) {
        if (!options.onEvent) return;
        const p = Promise.resolve(options.onEvent(event)).catch(() => undefined);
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
      const result = await engine.handle(request, {
        waitUntil: ctx?.waitUntil ? (p) => ctx.waitUntil!(p) : undefined,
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
 */
export function createVercelEdgeMiddleware(
  envOrConfig: TarpitConfig | Record<string, string | undefined>,
  options: EdgeAdapterOptions = {},
): (request: Request, event?: EdgeExecutionContext) => Promise<Response | undefined> {
  const handler = createEdgeHandler(envOrConfig, { ...options, middlewareMode: options.middlewareMode ?? true });
  return async (request: Request, event?: EdgeExecutionContext): Promise<Response | undefined> => {
    const res = await handler(request, event);
    return res ?? undefined;
  };
}
