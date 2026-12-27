export type DecoyCategory =
  | 'env_config'
  | 'admin_portal'
  | 'api_schema'
  | 'backup_dump'
  | 'debug_telemetry'
  | 'graphql_internal'
  | 'crypto_infra'
  | 'labyrinth_hop'
  | 'ai_mcp'
  | 'ai_llm_api'
  | 'ai_config'
  | 'oidc_discovery'
  /** Non-rotating planted canarytoken (/_c/<kind>/<label>/<tag>) placed outside the site, e.g. in a repo. */
  | 'planted_canary'
  /** Tripwire-depth MinIO / Ceph S3-compatible lure (SigV4-verified), prefix-matched under LureIndex.s3BasePath. */
  | 's3_storage'
  /** Tripwire-depth proxied Kubernetes API lure, prefix-matched under LureIndex.k8sBasePath. */
  | 'k8s_api'
  /** Passive stateless async export job (POST to queue, GET to poll), prefix-matched under LureIndex.jobBasePath. */
  | 'export_job';

/** Policy for the fixed well-known lure paths (ROOT_LURE_PATHS). 'auto' claims them only when standalone. */
export type RootLureMode = 'auto' | 'on' | 'off';
/** Protocol-level attacker actions observed on a v2 lure. */
export type AgentAction =
  | 'mcp_tool_call'
  | 'llm_inference'
  | 'graphql_mutation'
  | 'oidc_token_request'
  | 'llm_foreign_key_probe';

export type TrustedProxyMode = 'none' | 'cloudflare' | 'xff';
export type AlertFormat = 'auto' | 'slack' | 'discord' | 'pagerduty' | 'generic';
export type AlertSeverity = 'medium' | 'high' | 'critical';
export type AiProvider = 'none' | 'gemini' | 'openai';
export type SiemFormat = 'ndjson' | 'cef' | 'ecs' | 'ocsf';
export type TarpitMode = 'tarpit' | 'stealth';
/**
 * How auth-gated lures judge a credential. 'permissive' (default) accepts any plausibly shaped credential;
 * 'strict' accepts only credentials TokenMire can verify (our ES256 JWTs, stateless AI/gateway/MCP/HMAC-AKIA
 * canaries, or session tokens/cookies registered locally or in KV).
 */
export type AuthGateMode = 'permissive' | 'strict';
/** GraphQL auth gate: 'true' always, 'false' never, 'auto' when authGateMode is strict or tarpitMode is stealth. */
export type AuthGateGraphqlMode = 'auto' | 'true' | 'false';
export type CanaryType =
  | 'aws_access_key'
  | 'jwt_token'
  | 'jwt_jti'
  | 'api_secret'
  | 'session_cookie'
  | 'session_id'
  | 'git_token'
  | 'npm_token'
  | 'seed_password'
  | 'recovery_code'
  | 'openai_key'
  | 'anthropic_key'
  | 'google_ai_key'
  | 'hf_token'
  | 'llm_gateway_key'
  | 'mcp_token'
  /** Seed + window derived Kubernetes service-account token from the .kube/config decoy (verified statelessly). */
  | 'k8s_sa_token'
  /** Operator-supplied real honey credential (BYO). Event values carry a masked hint only. */
  | 'byo_honey_key';

export interface CanaryArtifact {
  type: CanaryType;
  value: string;
  issuedToIp: string;
  issuedPath: string;
  issuedAt: string;
}

export interface ClientFingerprint {
  ja4?: string;
  ja3?: string;
  asn?: number;
  asOrg?: string;
  country?: string;
}

export interface TarpitConfig {
  /** Unique per-deployment secret used to deterministically generate polymorphic decoy paths & assets. */
  seed: string;
  /** Optional company/app name hint (e.g. "acme") to blend decoys into your domain naming. */
  organizationHint?: string;
  /** Rotate generated paths automatically every N hours (0 = static per seed). Previous window stays valid for overlap. */
  rotationWindowHours: number;
  /** Minimum minutes between post-attack epoch refreshes triggered by CRITICAL events (0 = disabled). */
  epochRefreshCooldownMin: number;
  /** Number of root decoy paths generated per category. */
  decoysPerCategory: number;
  /** Base TTFB delay in ms before headers are sent (simulates slow DB/upstream). 0 disables throttling. */
  baseTtfbMs: number;
  /** Milliseconds to wait between bursty streamed chunks (0 disables throttling). */
  dripDelayMs: number;
  /** Number of variable-sized chunks to split streamed tarpit responses into. */
  dripChunks: number;
  /** Max concurrent open tarpit streams allowed per client IP (prevents socket exhaustion). */
  maxConcurrentPerIp: number;
  /** Max concurrent open tarpit streams allowed globally across all IPs (prevents distributed FD exhaustion). */
  maxGlobalConcurrentStreams: number;
  /** Serve a subtle dynamic robots.txt advertising a small subset of plausible directory/portal paths. */
  enableRobotsLure: boolean;
  /** Optional webhook URL (Slack, Discord, PagerDuty, or generic SIEM JSON) for zero-FP alerts. */
  alertWebhookUrl?: string;
  /** Webhook payload format ('auto' detects Slack/Discord/PagerDuty from URL). */
  alertFormat: AlertFormat;
  /** Optional PagerDuty routing key (when alertFormat is 'pagerduty'). */
  pagerDutyRoutingKey?: string;
  /** Per-IP alert cooldown in seconds for same-severity alerts (escalations bypass cooldown). */
  alertCooldownSec: number;
  /** How to extract client IP ('cloudflare' trusts CF-Connecting-IP, 'xff' trusts X-Forwarded-For, 'none' uses socket/unknown). */
  trustedProxy: TrustedProxyMode;
  /** Number of trusted reverse-proxy hops when trustedProxy='xff' (extracts Nth IP from the right; default 1). */
  trustedProxyHops: number;
  /** Optional headers to mirror from your real origin so decoy responses look like the rest of your site. */
  mirrorHeaders?: Record<string, string>;
  /** Optional upstream origin to proxy legitimate non-decoy requests to. */
  upstreamOrigin?: string;
  /**
   * Cloudflare adapter: max time in ms to wait for the upstream's response headers before answering 504
   * (default 30000, clamped to 1000..120000). The body, SSE streams and WebSockets are never cut by it.
   */
  upstreamTimeoutMs?: number;
  /** Optional AI provider ('none' | 'gemini' | 'openai') for synthesized decoys that match your domain. */
  aiProvider: AiProvider;
  /** API key for the chosen AI provider (kept server-side). */
  aiApiKey?: string;
  /** Optional model override (defaults to gemini-2.5-flash-lite or gpt-4o-mini). */
  aiModel?: string;
  /** Optional custom base URL (e.g. Ollama / OpenRouter / vLLM). */
  aiBaseUrl?: string;
  /** Short description of your company/app so AI decoys match your domain (e.g. "B2B payments SaaS"). */
  aiBusinessContext?: string;
  /** Strict cap on outbound AI synthesis calls per hour (protects defender's bill; cache handles repeats). */
  aiMaxCallsPerHour: number;
  /** Timeout in ms before falling back to the local deterministic generator. */
  aiTimeoutMs: number;
  /** Bearer/query token to enable the stealth live dashboard and SIEM pull feeds (unset = disabled / 404). */
  dashboardToken?: string;
  /**
   * Accept the dashboard token as a `?token=` query parameter. Undefined resolves by authGateMode: off under
   * 'strict', on under 'permissive'. When off, `?token=` is ignored entirely (stealth 404) and a browser logs
   * in by POSTing the token to `<prefix>/dashboard` instead; Bearer and the tm_auth cookie always work.
   */
  dashboardAllowQueryToken?: boolean;
  /** URL prefix for the stealth dashboard & SIEM feeds (default "/_tarpit"). */
  adminPathPrefix: string;
  /** Optional push SIEM endpoint (Splunk HEC, Sentinel DCR, Datadog Logs, Cribl). */
  siemPushUrl?: string;
  /** Optional auth header value or bearer token for push SIEM endpoint (e.g. "Splunk <hec-token>" or "<bearer>"). */
  siemPushToken?: string;
  /** Format for push SIEM forwarding ('ndjson' | 'cef' | 'ecs' | 'ocsf'). */
  siemPushFormat: SiemFormat;
  /**
   * Session hit number at which TTFB/drip throttling begins (default 1 = throttle every hit).
   * Hits with nextHitCount < throttleAfterHits respond fast unless they are labyrinth hops or canary replays.
   */
  throttleAfterHits?: number;
  /** Require auth credentials on ALL labyrinth hops (default false: only '/secrets/' and '/credentials/' hops are gated). */
  authGateLabyrinth?: boolean;
  /** Credential policy for auth-gated labyrinth hops and gated GraphQL (default 'permissive'). See AuthGateMode. */
  authGateMode?: AuthGateMode;
  /**
   * Require a credential before GraphQL queries, mutations or introspection execute (default 'false').
   * Unauthenticated POSTs get a 401 GraphQL error with extensions.code UNAUTHENTICATED.
   */
  authGateGraphql?: AuthGateGraphqlMode;
  /**
   * Operating preset. 'tarpit' (default) throttles decoys with TTFB + drip latency.
   * 'stealth' ("Silent Canary Mode") makes configFromEnv/mergeConfig default baseTtfbMs=0, dripDelayMs=0 and
   * dripChunks=1 so decoys answer at wire speed with no timing tell; every deception and detection layer stays on.
   */
  tarpitMode: TarpitMode;
  /**
   * Apply the GET TTFB delay to throttled decoy HEAD requests too (default false = HEAD answers immediately).
   * Depends on the effective baseTtfbMs, not on tarpitMode: no delay when baseTtfbMs is 0 (the stealth default),
   * on warm-up hits or on auth-gated 401s. When enabled, HEAD also mirrors GET's 429 at the concurrency cap.
   */
  headMatchTtfb: boolean;
  /**
   * Max canary writes to the shared KV store per client IP (IPv6: per /64) per minute (0..1000, default 20).
   * This is a per-isolate, per-IP rate limit that helps protect KV write volume; it is NOT a global or daily
   * quota (many IPs, or many isolates, each get their own budget).
   * 0 disables KV writes while KV reads keep working. Canaries over budget are still registered in memory
   * and are offered to KV again the next time they are served.
   */
  maxKvWritesPerIpPerMinute: number;
  /** Master switch for the MCP, LLM gateway, AI-config and OIDC lures (default true). */
  enableAiLures?: boolean;
  /**
   * Policy for the fixed paths /v1/models, /v1/chat/completions and /mcp (default 'auto').
   * 'auto' claims them only when the engine is standalone (no origin behind it); 'on' always; 'off' never.
   */
  rootLures?: RootLureMode;
  /**
   * BYO real honey credentials (all optional). Real-but-powerless keys whose provider-side use you already
   * monitor. Embedded in matching decoys (env_config, terraform-state, .git/config, AI config files) and
   * detected statelessly on decoy and real routes. Raw values never reach telemetry, the registry or KV.
   */
  honeyAwsAccessKeyId?: string;
  honeyAwsSecretAccessKey?: string;
  honeyGithubToken?: string;
  honeyOpenaiApiKey?: string;
  honeyAnthropicApiKey?: string;
}

/** Minimal Cloudflare Workers KV surface used for cross-isolate canary sharing. */
export interface KvNamespaceLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

export interface GeneratedDecoy {
  path: string;
  category: DecoyCategory;
  template: string;
  label: string;
  advertisedInRobots: boolean;
}

export interface DecoyCatalog {
  effectiveSeed: string;
  windowId: number;
  epoch: number;
  decoys: GeneratedDecoy[];
  byPath: Map<string, GeneratedDecoy>;
  robotsPaths: string[];
  /** v2 protocol lures (seed + window derived, epoch independent). Never counted in `decoys`; indexed in `byPath`. */
  lures: GeneratedDecoy[];
}

export interface AgentProtocolInfo {
  kind: 'mcp' | 'openai' | 'graphql' | 'oidc';
  /** JSON-RPC method, or 'chat.completions' / 'models' / 'token'. */
  method?: string;
  /** tools/call name, sanitised, <= 64 chars. */
  tool?: string;
  /** Only set when the model is in the served model list. */
  model?: string;
  operation?: 'query' | 'mutation' | 'subscription' | 'introspection';
  /** MCP clientInfo "name/version", sanitised, <= 64 chars. */
  client?: string;
  /** Masked foreign key plus 8 hex of its SHA-256. Never the full key. */
  foreignKeyHint?: string;
}

/** One MITRE ATT&CK (Enterprise) technique or sub-technique evidenced by an event. */
export interface MitreAttackTechnique {
  /** Technique id, e.g. "T1552.001". */
  id: string;
  /** ATT&CK name ("Parent: Sub-technique" for sub-techniques). */
  name: string;
  /** Primary ATT&CK tactic name, e.g. "Credential Access". */
  tactic: string;
}

/** MITRE Engage strategic goal served by the deception. */
export type MitreEngageGoal = 'Expose' | 'Elicit' | 'Affect';

export interface AttackerSessionSummary {
  ip: string;
  clusterKey: string;
  firstSeen: string;
  lastSeen: string;
  hitCount: number;
  labyrinthHits: number;
  credentialAttempts: number;
  canaryReplays: number;
  maxAiAgentScore: number;
  categoriesVisited: DecoyCategory[];
  totalBytesServed: number;
  totalTokensBurned: number;
  totalTimeTrappedMs: number;
  indicators: string[];
  fingerprint?: ClientFingerprint;
}

export interface TarpitEvent {
  timestamp: string;
  ip: string;
  method: string;
  path: string;
  query: string;
  category: DecoyCategory;
  statusCode: number;
  userAgent: string;
  artexIndicators: string[];
  aiAgentScore: number;
  interRequestMs: number | null;
  burstCount2s: number;
  canaryReplays: Array<{ type: CanaryType; value: string; originallyIssuedToIp: string }>;
  fingerprint?: ClientFingerprint;
  estimatedBytesServed: number;
  estimatedTokensBurned: number;
  estimatedDripMs: number;
  windowId: number;
  epoch: number;
  severity: AlertSeverity;
  triggerReason: string;
  capturedSnippet?: string;
  agentProtocol?: AgentProtocolInfo;
  /** MITRE ATT&CK techniques this event evidences (see mitre.ts). Set by the engine. */
  mitreAttack?: MitreAttackTechnique[];
  /** MITRE Engage goals this engagement served. Set by the engine. */
  mitreEngage?: MitreEngageGoal[];
  session: AttackerSessionSummary;
}

export const INSECURE_DEFAULT_SEED = 'default-dev-seed-change-in-production';

export const DEFAULT_CONFIG: TarpitConfig = {
  seed: INSECURE_DEFAULT_SEED,
  organizationHint: undefined,
  rotationWindowHours: 24,
  epochRefreshCooldownMin: 120,
  decoysPerCategory: 6,
  baseTtfbMs: 350,
  dripDelayMs: 180,
  dripChunks: 5,
  maxConcurrentPerIp: 4,
  maxGlobalConcurrentStreams: 500,
  enableRobotsLure: true,
  alertWebhookUrl: undefined,
  alertFormat: 'auto',
  pagerDutyRoutingKey: undefined,
  alertCooldownSec: 60,
  trustedProxy: 'none',
  trustedProxyHops: 1,
  mirrorHeaders: undefined,
  upstreamOrigin: undefined,
  upstreamTimeoutMs: 30_000,
  aiProvider: 'none',
  aiApiKey: undefined,
  aiModel: undefined,
  aiBaseUrl: undefined,
  aiBusinessContext: undefined,
  aiMaxCallsPerHour: 30,
  aiTimeoutMs: 2500,
  dashboardToken: undefined,
  adminPathPrefix: '/_tarpit',
  siemPushUrl: undefined,
  siemPushToken: undefined,
  siemPushFormat: 'ecs',
  throttleAfterHits: 1,
  authGateLabyrinth: false,
  authGateMode: 'permissive',
  authGateGraphql: 'false',
  tarpitMode: 'tarpit',
  headMatchTtfb: false,
  maxKvWritesPerIpPerMinute: 20,
  enableAiLures: true,
  rootLures: 'auto',
};

/**
 * Upper bound for maxKvWritesPerIpPerMinute. The budget is a per-isolate, per-IP rate limit, not a global
 * daily quota: it slows one client's KV write volume but cannot by itself keep a deployment under a plan-wide
 * limit such as the Cloudflare KV free tier's 1,000 writes/day.
 */
export const MAX_KV_WRITES_PER_IP_PER_MIN_LIMIT = 1000;

/** Bounds for upstreamTimeoutMs / UPSTREAM_TIMEOUT_MS. */
export const UPSTREAM_TIMEOUT_MS_MIN = 1_000;
export const UPSTREAM_TIMEOUT_MS_MAX = 120_000;
export const UPSTREAM_TIMEOUT_MS_DEFAULT = 30_000;

/** Timing defaults applied by the 'stealth' preset unless explicitly overridden. */
export const STEALTH_TIMING_DEFAULTS = { baseTtfbMs: 0, dripDelayMs: 0, dripChunks: 1 } as const;
