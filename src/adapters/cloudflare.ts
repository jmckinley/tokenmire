import { configFromEnv } from '../core/config.ts';
import { hashString } from '../core/prng.ts';
import { TarpitEngine } from '../core/tarpit-engine.ts';
import type { KvNamespaceLike, TarpitConfig } from '../core/types.ts';

interface ExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
}

function asKvNamespace(value: unknown): KvNamespaceLike | undefined {
  const kv = value as KvNamespaceLike | undefined;
  return kv && typeof kv.get === 'function' && typeof kv.put === 'function' ? kv : undefined;
}

type CloudflareEnv = Record<string, string | undefined | KvNamespaceLike>;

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
let cachedKv: KvNamespaceLike | undefined;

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

function getEngine(env: CloudflareEnv): { engine: TarpitEngine; config: TarpitConfig } {
  const key = computeEnvKey(env);
  const kv = asKvNamespace(env.TARPIT_KV);
  if (cachedEngine && cachedConfig && cachedKey === key && cachedKv === kv) {
    return { engine: cachedEngine, config: cachedConfig };
  }

  const strEnv = extractStringEnv(env);
  const config = configFromEnv({
    ...strEnv,
    TRUSTED_PROXY: strEnv.TRUSTED_PROXY?.trim() || 'cloudflare',
    // Prevent per-isolate epoch drift on multi-isolate Workers (KV syncs canaries, not epochs)
    EPOCH_REFRESH_COOLDOWN_MIN: strEnv.EPOCH_REFRESH_COOLDOWN_MIN ?? '0',
  });

  cachedKey = key;
  cachedKv = kv;
  cachedConfig = config;
  cachedEngine = new TarpitEngine(config, {
    // Shared KV lets canaries issued by one isolate be recognized when replayed against another
    canaryStore: kv,
    // No origin behind the Worker: under ROOT_LURES=auto the fixed lure paths can be claimed safely.
    // With UPSTREAM_ORIGIN they are never claimed unless ROOT_LURES=on, and nothing is probed or proxied first.
    standalone: !config.upstreamOrigin,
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
    env: CloudflareEnv,
    ctx: ExecutionContext,
    fetchFn: typeof fetch = fetch,
  ): Promise<Response> {
    const { engine, config } = getEngine(env);
    const incoming = new URL(request.url);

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

    const result = await engine.handle(request, {
      waitUntil: (p) => ctx.waitUntil(p),
    });

    if (result.matched && result.response) {
      return result.response;
    }

    if (config.upstreamOrigin) {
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

    const notFoundHeaders = new Headers({ 'content-type': 'text/plain; charset=utf-8' });
    if (config.mirrorHeaders) {
      for (const [k, v] of Object.entries(config.mirrorHeaders)) {
        notFoundHeaders.set(k, v);
      }
    }
    return new Response('Not Found', { status: 404, headers: notFoundHeaders });
  },
};
