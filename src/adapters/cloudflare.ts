import { configFromEnv } from '../core/config.ts';
import { TarpitEngine } from '../core/tarpit-engine.ts';
import type { TarpitConfig } from '../core/types.ts';

interface ExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
}

// Hoist engine across warm isolate invocations so session tracking, epoch & cooldowns persist
let cachedKey = '';
let cachedEngine: TarpitEngine | null = null;
let cachedConfig: TarpitConfig | null = null;

function computeEnvKey(env: Record<string, string | undefined>): string {
  const keys = Object.keys(env).sort();
  return keys.map((k) => `${k}=${env[k] ?? ''}`).join('&');
}

function getEngine(env: Record<string, string | undefined>): { engine: TarpitEngine; config: TarpitConfig } {
  const key = computeEnvKey(env);
  if (cachedEngine && cachedConfig && cachedKey === key) {
    return { engine: cachedEngine, config: cachedConfig };
  }

  const config = configFromEnv({
    TRUSTED_PROXY: 'cloudflare',
    ...env,
  });

  cachedKey = key;
  cachedConfig = config;
  cachedEngine = new TarpitEngine(config, {
    onEvent(event) {
      console.log(JSON.stringify({ type: 'tokenmire_hit', ...event }));
    },
  });

  return { engine: cachedEngine, config: cachedConfig };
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
  const safePath = '/' + incoming.pathname.replace(/^\/+/, '');
  const resolved = new URL(safePath + incoming.search, base.origin);
  if (resolved.origin !== base.origin) {
    return null;
  }
  return resolved;
}

export default {
  async fetch(
    request: Request,
    env: Record<string, string | undefined>,
    ctx: ExecutionContext,
    fetchFn: typeof fetch = fetch,
  ): Promise<Response> {
    const { engine, config } = getEngine(env);

    const result = await engine.handle(request, {
      waitUntil: (p) => ctx.waitUntil(p),
    });

    if (result.matched && result.response) {
      return result.response;
    }

    if (config.upstreamOrigin) {
      const incoming = new URL(request.url);
      const upstream = buildSafeUpstreamUrl(incoming, config.upstreamOrigin);
      if (!upstream) {
        return new Response('Bad Request', { status: 400 });
      }
      const proxyHeaders = new Headers(request.headers);
      proxyHeaders.set('Host', upstream.host);
      return fetchFn(
        new Request(upstream.toString(), {
          method: request.method,
          headers: proxyHeaders,
          body: request.method !== 'GET' && request.method !== 'HEAD' ? request.body : undefined,
        }),
      );
    }

    return new Response('Not Found', { status: 404 });
  },
};
