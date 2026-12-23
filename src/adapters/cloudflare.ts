import { configFromEnv } from '../core/config.ts';
import { hashString } from '../core/prng.ts';
import { TarpitEngine } from '../core/tarpit-engine.ts';
import type { TarpitConfig } from '../core/types.ts';

interface ExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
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

// Hoist engine across warm isolate invocations so session tracking, epoch & cooldowns persist
let cachedKey = '';
let cachedEngine: TarpitEngine | null = null;
let cachedConfig: TarpitConfig | null = null;

function computeEnvKey(env: Record<string, string | undefined>): string {
  const keys = Object.keys(env).sort();
  const serialized = keys.map((k) => `${k}=${typeof env[k] === 'string' ? env[k] : ''}`).join('&');
  // Hash so raw secrets (TARPIT_SEED, DASHBOARD_TOKEN, AI_API_KEY) are not retained in a concatenated cache key
  return `${hashString(serialized, 0x811c9dc5).toString(16)}:${hashString(serialized, 0x9e3779b9).toString(16)}:${serialized.length}`;
}

function getEngine(env: Record<string, string | undefined>): { engine: TarpitEngine; config: TarpitConfig } {
  const key = computeEnvKey(env);
  if (cachedEngine && cachedConfig && cachedKey === key) {
    return { engine: cachedEngine, config: cachedConfig };
  }

  const config = configFromEnv({
    ...env,
    TRUSTED_PROXY: env.TRUSTED_PROXY?.trim() || 'cloudflare',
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
  const basePath = base.pathname.replace(/\/+$/, '');
  const safePath = '/' + incoming.pathname.replace(/^\/+/, '');
  const resolved = new URL(`${basePath}${safePath}${incoming.search}`, base.origin);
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
      for (const h of HOP_BY_HOP_HEADERS) {
        proxyHeaders.delete(h);
      }
      proxyHeaders.set('Host', upstream.host);
      return fetchFn(
        new Request(upstream.toString(), {
          method: request.method,
          headers: proxyHeaders,
          redirect: 'manual',
          body: request.method !== 'GET' && request.method !== 'HEAD' ? request.body : undefined,
        }),
      );
    }

    return new Response('Not Found', { status: 404 });
  },
};
