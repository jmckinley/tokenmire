import { DEFAULT_CONFIG, INSECURE_DEFAULT_SEED } from './types.ts';
import type { AiProvider, AlertFormat, SiemFormat, TarpitConfig, TrustedProxyMode } from './types.ts';
import { generateEphemeralSeed } from './prng.ts';

const VALID_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

export function isValidHttpHeaderName(name: string): boolean {
  return VALID_HEADER_NAME_RE.test(name);
}

function parseNum(val: string | undefined, fallback: number): number {
  if (val === undefined || val.trim() === '') return fallback;
  const parsed = Number(val.trim());
  return Number.isFinite(parsed) ? parsed : fallback;
}

function parseBool(val: string | undefined, fallback: boolean): boolean {
  if (val === undefined || val.trim() === '') return fallback;
  const norm = val.trim().toLowerCase();
  if (norm === 'false' || norm === '0' || norm === 'off' || norm === 'no') return false;
  if (norm === 'true' || norm === '1' || norm === 'on' || norm === 'yes') return true;
  return fallback;
}

function parseProxyMode(val: string | undefined, fallback: TrustedProxyMode): TrustedProxyMode {
  const norm = val?.trim().toLowerCase();
  if (norm === 'cloudflare' || norm === 'xff' || norm === 'none') return norm;
  return fallback;
}

function parseAlertFormat(val: string | undefined, fallback: AlertFormat): AlertFormat {
  const norm = val?.trim().toLowerCase();
  if (norm === 'auto' || norm === 'slack' || norm === 'discord' || norm === 'pagerduty' || norm === 'generic') {
    return norm;
  }
  return fallback;
}

function parseAiProvider(val: string | undefined, fallback: AiProvider): AiProvider {
  const norm = val?.trim().toLowerCase();
  if (norm === 'none' || norm === 'gemini' || norm === 'openai') return norm;
  return fallback;
}

function parseSiemFormat(val: string | undefined, fallback: SiemFormat): SiemFormat {
  const norm = val?.trim().toLowerCase();
  if (norm === 'ndjson' || norm === 'cef' || norm === 'ecs' || norm === 'ocsf') return norm;
  return fallback;
}

function parseMirrorHeaders(raw: string | undefined): Record<string, string> | undefined {
  if (!raw || !raw.trim()) return undefined;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed)) {
        if (typeof v === 'string' && isValidHttpHeaderName(k) && !/[\r\n]/.test(v)) {
          out[k] = v;
        }
      }
      return Object.keys(out).length > 0 ? out : undefined;
    }
  } catch {
    // ignore invalid JSON
  }
  return undefined;
}

export function isPlaceholderSeed(seed: string): boolean {
  const lower = seed.trim().toLowerCase();
  return (
    !lower ||
    lower === INSECURE_DEFAULT_SEED ||
    lower.startsWith('replace-with-') ||
    lower.startsWith('change-me') ||
    lower.startsWith('your-secret')
  );
}

export function configFromEnv(env: Record<string, string | undefined>): TarpitConfig {
  let seed = env.TARPIT_SEED?.trim() || '';
  if (isPlaceholderSeed(seed)) {
    seed = generateEphemeralSeed();
    console.warn(
      '[tokenmire] WARNING: TARPIT_SEED is unset or using a placeholder/insecure default. ' +
      'Generated an ephemeral cryptographic seed for this process. Set a persistent TARPIT_SEED in production!',
    );
  }

  return {
    seed,
    organizationHint: env.TARPIT_ORG_HINT?.trim() || undefined,
    rotationWindowHours: parseNum(env.ROTATION_WINDOW_HOURS, DEFAULT_CONFIG.rotationWindowHours),
    epochRefreshCooldownMin: parseNum(env.EPOCH_REFRESH_COOLDOWN_MIN, DEFAULT_CONFIG.epochRefreshCooldownMin),
    decoysPerCategory: parseNum(env.DECOYS_PER_CATEGORY, DEFAULT_CONFIG.decoysPerCategory),
    baseTtfbMs: parseNum(env.BASE_TTFB_MS, DEFAULT_CONFIG.baseTtfbMs),
    dripDelayMs: parseNum(env.DRIP_DELAY_MS, DEFAULT_CONFIG.dripDelayMs),
    dripChunks: parseNum(env.DRIP_CHUNKS, DEFAULT_CONFIG.dripChunks),
    maxConcurrentPerIp: Math.max(1, parseNum(env.MAX_CONCURRENT_PER_IP, DEFAULT_CONFIG.maxConcurrentPerIp)),
    maxGlobalConcurrentStreams: Math.max(
      1,
      parseNum(env.MAX_GLOBAL_CONCURRENT_STREAMS, DEFAULT_CONFIG.maxGlobalConcurrentStreams),
    ),
    enableRobotsLure: parseBool(env.ENABLE_ROBOTS_LURE, DEFAULT_CONFIG.enableRobotsLure),
    alertWebhookUrl: env.ALERT_WEBHOOK_URL?.trim() || undefined,
    alertFormat: parseAlertFormat(env.ALERT_FORMAT, DEFAULT_CONFIG.alertFormat),
    pagerDutyRoutingKey: env.PAGERDUTY_ROUTING_KEY?.trim() || undefined,
    alertCooldownSec: parseNum(env.ALERT_COOLDOWN_SEC, DEFAULT_CONFIG.alertCooldownSec),
    trustedProxy: parseProxyMode(env.TRUSTED_PROXY, DEFAULT_CONFIG.trustedProxy),
    trustedProxyHops: Math.max(1, Math.floor(parseNum(env.TRUSTED_PROXY_HOPS, DEFAULT_CONFIG.trustedProxyHops))),
    mirrorHeaders: parseMirrorHeaders(env.MIRROR_HEADERS_JSON),
    upstreamOrigin: env.UPSTREAM_ORIGIN?.trim() || undefined,
    aiProvider: parseAiProvider(env.AI_PROVIDER, DEFAULT_CONFIG.aiProvider),
    aiApiKey: env.AI_API_KEY?.trim() || undefined,
    aiModel: env.AI_MODEL?.trim() || undefined,
    aiBaseUrl: env.AI_BASE_URL?.trim() || undefined,
    aiBusinessContext: env.AI_BUSINESS_CONTEXT?.trim() || undefined,
    aiMaxCallsPerHour: parseNum(env.AI_MAX_CALLS_PER_HOUR, DEFAULT_CONFIG.aiMaxCallsPerHour),
    aiTimeoutMs: parseNum(env.AI_TIMEOUT_MS, DEFAULT_CONFIG.aiTimeoutMs),
    dashboardToken: env.DASHBOARD_TOKEN?.trim() || undefined,
    adminPathPrefix: env.ADMIN_PATH_PREFIX?.trim() || DEFAULT_CONFIG.adminPathPrefix,
    siemPushUrl: env.SIEM_PUSH_URL?.trim() || undefined,
    siemPushToken: env.SIEM_PUSH_TOKEN?.trim() || undefined,
    siemPushFormat: parseSiemFormat(env.SIEM_PUSH_FORMAT, DEFAULT_CONFIG.siemPushFormat),
    throttleAfterHits: Math.max(1, Math.floor(parseNum(env.THROTTLE_AFTER_HITS, DEFAULT_CONFIG.throttleAfterHits ?? 1))),
    authGateLabyrinth: parseBool(env.AUTH_GATE_LABYRINTH, DEFAULT_CONFIG.authGateLabyrinth ?? false),
  };
}
