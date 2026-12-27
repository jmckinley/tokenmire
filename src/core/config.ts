import {
  DEFAULT_CONFIG,
  INSECURE_DEFAULT_SEED,
  MAX_KV_WRITES_PER_IP_PER_MIN_LIMIT,
  STEALTH_TIMING_DEFAULTS,
  UPSTREAM_TIMEOUT_MS_DEFAULT,
  UPSTREAM_TIMEOUT_MS_MAX,
  UPSTREAM_TIMEOUT_MS_MIN,
} from './types.ts';
import type {
  AiProvider,
  AlertFormat,
  AuthGateGraphqlMode,
  AuthGateMode,
  RootLureMode,
  SiemFormat,
  TarpitConfig,
  TarpitMode,
  TrustedProxyMode,
} from './types.ts';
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

function clampNum(val: number, min: number, max: number): number {
  if (!Number.isFinite(val)) return min;
  return Math.min(max, Math.max(min, val));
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

export function parseTarpitMode(val: string | undefined, fallback: TarpitMode = DEFAULT_CONFIG.tarpitMode): TarpitMode {
  const norm = val?.trim().toLowerCase();
  if (norm === 'tarpit' || norm === 'stealth') return norm;
  return fallback;
}

/** Parses AUTH_GATE_MODE; anything other than permissive/strict (including unset) is the fallback. */
export function parseAuthGateMode(val: string | undefined, fallback: AuthGateMode = DEFAULT_CONFIG.authGateMode ?? 'permissive'): AuthGateMode {
  const norm = val?.trim().toLowerCase();
  if (norm === 'permissive' || norm === 'strict') return norm;
  return fallback;
}

/** Parses AUTH_GATE_GRAPHQL: auto, or a boolean spelling (true/1/on/yes, false/0/off/no). Unknown values fall back. */
export function parseAuthGateGraphql(
  val: string | undefined,
  fallback: AuthGateGraphqlMode = DEFAULT_CONFIG.authGateGraphql ?? 'false',
): AuthGateGraphqlMode {
  const norm = val?.trim().toLowerCase();
  if (norm === 'auto') return 'auto';
  if (norm === 'true' || norm === '1' || norm === 'on' || norm === 'yes') return 'true';
  if (norm === 'false' || norm === '0' || norm === 'off' || norm === 'no') return 'false';
  return fallback;
}

/** Parses ROOT_LURES; anything other than on/off (including unset) is 'auto'. */
export function parseRootLureMode(val: string | undefined): RootLureMode {
  const norm = val?.trim().toLowerCase();
  return norm === 'on' || norm === 'off' ? norm : 'auto';
}

/** Clamps the per-IP KV write budget to a whole number in 0..1000 (non-finite values fall back to the default). */
export function clampKvWriteBudget(val: number | undefined): number {
  if (val === undefined || !Number.isFinite(val)) return DEFAULT_CONFIG.maxKvWritesPerIpPerMinute;
  return Math.min(MAX_KV_WRITES_PER_IP_PER_MIN_LIMIT, Math.max(0, Math.floor(val)));
}

/** Clamps the upstream header timeout to a whole number of ms in 1000..120000 (non-finite values: the default). */
export function clampUpstreamTimeoutMs(val: number | undefined): number {
  if (val === undefined || !Number.isFinite(val)) return UPSTREAM_TIMEOUT_MS_DEFAULT;
  return Math.min(UPSTREAM_TIMEOUT_MS_MAX, Math.max(UPSTREAM_TIMEOUT_MS_MIN, Math.floor(val)));
}

/**
 * Thrown by configFromEnv when REQUIRE_PERSISTENT_SEED is on and TARPIT_SEED is unset or a placeholder.
 * Adapters fail closed on it (Node: exit 1; Workers: engine off) rather than run on an ephemeral seed whose
 * decoy paths and canaries differ per process or isolate.
 */
export class PersistentSeedRequiredError extends Error {
  constructor() {
    super('REQUIRE_PERSISTENT_SEED is set but TARPIT_SEED is unset or a placeholder');
    this.name = 'PersistentSeedRequiredError';
  }
}

/**
 * Builds a full config from programmatic overrides on top of DEFAULT_CONFIG.
 * With tarpitMode 'stealth', timing defaults to zero latency unless the overrides set it explicitly.
 */
export function mergeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  const explicit = Object.fromEntries(
    Object.entries(overrides).filter(([, v]) => v !== undefined),
  ) as Partial<TarpitConfig>;
  const merged: TarpitConfig = {
    ...DEFAULT_CONFIG,
    ...(explicit.tarpitMode === 'stealth' ? STEALTH_TIMING_DEFAULTS : {}),
    ...explicit,
  };
  merged.maxKvWritesPerIpPerMinute = clampKvWriteBudget(merged.maxKvWritesPerIpPerMinute);
  return merged;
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
    if (parseBool(env.REQUIRE_PERSISTENT_SEED, false)) throw new PersistentSeedRequiredError();
    seed = generateEphemeralSeed();
    console.warn(
      '[tokenmire] WARNING: TARPIT_SEED is unset or using a placeholder/insecure default. ' +
      'Generated an ephemeral cryptographic seed for this process. Set a persistent TARPIT_SEED in production!',
    );
  }

  // Stealth preset: zero-latency timing defaults; explicit BASE_TTFB_MS / DRIP_DELAY_MS / DRIP_CHUNKS still win
  const tarpitMode = parseTarpitMode(env.TARPIT_MODE);
  const timingDefaults = tarpitMode === 'stealth' ? STEALTH_TIMING_DEFAULTS : DEFAULT_CONFIG;
  const authGateMode = parseAuthGateMode(env.AUTH_GATE_MODE);

  return {
    seed,
    tarpitMode,
    headMatchTtfb: parseBool(env.HEAD_MATCH_TTFB, DEFAULT_CONFIG.headMatchTtfb),
    maxKvWritesPerIpPerMinute: clampKvWriteBudget(
      parseNum(env.MAX_KV_WRITES_PER_IP_PER_MIN, DEFAULT_CONFIG.maxKvWritesPerIpPerMinute),
    ),
    organizationHint: env.TARPIT_ORG_HINT?.trim() || undefined,
    rotationWindowHours: clampNum(parseNum(env.ROTATION_WINDOW_HOURS, DEFAULT_CONFIG.rotationWindowHours), 0, 8760),
    epochRefreshCooldownMin: clampNum(parseNum(env.EPOCH_REFRESH_COOLDOWN_MIN, DEFAULT_CONFIG.epochRefreshCooldownMin), 0, 10_080),
    decoysPerCategory: Math.floor(clampNum(parseNum(env.DECOYS_PER_CATEGORY, DEFAULT_CONFIG.decoysPerCategory), 1, 50)),
    baseTtfbMs: Math.floor(clampNum(parseNum(env.BASE_TTFB_MS, timingDefaults.baseTtfbMs), 0, 60_000)),
    dripDelayMs: Math.floor(clampNum(parseNum(env.DRIP_DELAY_MS, timingDefaults.dripDelayMs), 0, 10_000)),
    dripChunks: Math.floor(clampNum(parseNum(env.DRIP_CHUNKS, timingDefaults.dripChunks), 1, 100)),
    maxConcurrentPerIp: Math.floor(clampNum(parseNum(env.MAX_CONCURRENT_PER_IP, DEFAULT_CONFIG.maxConcurrentPerIp), 1, 1000)),
    maxGlobalConcurrentStreams: Math.floor(
      clampNum(parseNum(env.MAX_GLOBAL_CONCURRENT_STREAMS, DEFAULT_CONFIG.maxGlobalConcurrentStreams), 1, 10_000),
    ),
    enableRobotsLure: parseBool(env.ENABLE_ROBOTS_LURE, DEFAULT_CONFIG.enableRobotsLure),
    alertWebhookUrl: env.ALERT_WEBHOOK_URL?.trim() || undefined,
    alertFormat: parseAlertFormat(env.ALERT_FORMAT, DEFAULT_CONFIG.alertFormat),
    pagerDutyRoutingKey: env.PAGERDUTY_ROUTING_KEY?.trim() || undefined,
    alertCooldownSec: Math.floor(clampNum(parseNum(env.ALERT_COOLDOWN_SEC, DEFAULT_CONFIG.alertCooldownSec), 0, 86_400)),
    trustedProxy: parseProxyMode(env.TRUSTED_PROXY, DEFAULT_CONFIG.trustedProxy),
    trustedProxyHops: Math.floor(clampNum(parseNum(env.TRUSTED_PROXY_HOPS, DEFAULT_CONFIG.trustedProxyHops), 1, 10)),
    mirrorHeaders: parseMirrorHeaders(env.MIRROR_HEADERS_JSON),
    upstreamOrigin: env.UPSTREAM_ORIGIN?.trim() || undefined,
    upstreamTimeoutMs: clampUpstreamTimeoutMs(parseNum(env.UPSTREAM_TIMEOUT_MS, UPSTREAM_TIMEOUT_MS_DEFAULT)),
    aiProvider: parseAiProvider(env.AI_PROVIDER, DEFAULT_CONFIG.aiProvider),
    aiApiKey: env.AI_API_KEY?.trim() || undefined,
    aiModel: env.AI_MODEL?.trim() || undefined,
    aiBaseUrl: env.AI_BASE_URL?.trim() || undefined,
    aiBusinessContext: env.AI_BUSINESS_CONTEXT?.trim() || undefined,
    aiMaxCallsPerHour: Math.floor(clampNum(parseNum(env.AI_MAX_CALLS_PER_HOUR, DEFAULT_CONFIG.aiMaxCallsPerHour), 0, 10_000)),
    aiTimeoutMs: Math.floor(clampNum(parseNum(env.AI_TIMEOUT_MS, DEFAULT_CONFIG.aiTimeoutMs), 100, 60_000)),
    dashboardToken: env.DASHBOARD_TOKEN?.trim() || undefined,
    // Query-string tokens leak into access logs, browser history and Referer: off by default under strict
    dashboardAllowQueryToken: parseBool(env.DASHBOARD_ALLOW_QUERY_TOKEN, authGateMode !== 'strict'),
    adminPathPrefix: env.ADMIN_PATH_PREFIX?.trim() || DEFAULT_CONFIG.adminPathPrefix,
    siemPushUrl: env.SIEM_PUSH_URL?.trim() || undefined,
    siemPushToken: env.SIEM_PUSH_TOKEN?.trim() || undefined,
    siemPushFormat: parseSiemFormat(env.SIEM_PUSH_FORMAT, DEFAULT_CONFIG.siemPushFormat),
    throttleAfterHits: Math.floor(clampNum(parseNum(env.THROTTLE_AFTER_HITS, DEFAULT_CONFIG.throttleAfterHits ?? 1), 1, 100)),
    authGateLabyrinth: parseBool(env.AUTH_GATE_LABYRINTH, DEFAULT_CONFIG.authGateLabyrinth ?? false),
    authGateMode,
    authGateGraphql: parseAuthGateGraphql(env.AUTH_GATE_GRAPHQL),
    enableAiLures: parseBool(env.ENABLE_AI_LURES, true),
    rootLures: parseRootLureMode(env.ROOT_LURES),
    honeyAwsAccessKeyId: env.HONEY_AWS_ACCESS_KEY_ID?.trim() || undefined,
    honeyAwsSecretAccessKey: env.HONEY_AWS_SECRET_ACCESS_KEY?.trim() || undefined,
    honeyGithubToken: env.HONEY_GITHUB_TOKEN?.trim() || undefined,
    honeyOpenaiApiKey: env.HONEY_OPENAI_API_KEY?.trim() || undefined,
    honeyAnthropicApiKey: env.HONEY_ANTHROPIC_API_KEY?.trim() || undefined,
  };
}
