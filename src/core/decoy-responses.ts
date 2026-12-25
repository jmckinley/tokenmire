import { createRng, pick, randAlnum, randHex, randInt } from './prng.ts';
import { makeLabyrinthHopUrl } from './path-generator.ts';
import {
  generateSyntheticAssets,
  randomAdminRecoveryPayload,
  randomAwsAccessKey,
  randomBcryptHash,
  randomCorporateDomain,
  randomEmail,
  randomGitConfig,
  randomKubeconfig,
  randomNpmrc,
  randomOpenSshPrivateKey,
  randomRole,
  randomSqlTable,
  randomTerraformState,
  randomTlsPrivateKey,
  randomValidJwt,
  recentIsoTimestamp,
} from './asset-generator.ts';
import { llmCanaryKey, tenantAiStack } from './ai-canaries.ts';
import { generateGraphqlPayload } from './graphql-resolver.ts';
import { aiEnvPairs, generateAiConfigPayload, generateLlmPayload } from './llm-lure.ts';
import { safeOrigin } from './lure-context.ts';
import { honeyCredentials, honeyEnvPairs } from './honey-credentials.ts';
import { lureIndexFor } from './lure-paths.ts';
import { generateMcpPayload } from './mcp-lure.ts';
import { generateOidcPayload } from './oidc-lure.ts';
import { k8sServiceAccountToken } from './k8s-lure.ts';
import type { LureContext, LureRequestInfo } from './lure-context.ts';
import type { HmacAkiaPoolEntry } from './hmac-canaries.ts';
import type { AgentAction, AgentProtocolInfo, CanaryType, DecoyCatalog, GeneratedDecoy, TarpitConfig } from './types.ts';

/** Lowercase hex string from `byteLen` CSPRNG bytes (never derived from the route seed). */
function cryptoHex(byteLen: number): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

/** 16-hex stateless MAC over (nonce, windowId), keyed by the deployment secret seed (128-bit sfc32 PRF). */
function csrfMac(seed: string, nonce: string, windowId: number): string {
  return randHex(createRng(`csrf-mac:v1:${seed}:${windowId}:${nonce}`), 16);
}

/**
 * Stateless signed CSRF token: 8-byte CSPRNG nonce (16 hex) || 8-byte keyed MAC (16 hex).
 * Exactly 32 lowercase hex chars, so HEAD Content-Length still equals the GET body length.
 */
export function mintCsrfToken(seed: string, windowId: number): string {
  const nonce = cryptoHex(8);
  return `${nonce}${csrfMac(seed, nonce, windowId)}`;
}

const CSRF_TOKEN_RE = /^[0-9a-f]{32}$/;

/** Verifies a token minted in the current or previous rotation window (rollover grace). */
export function verifyCsrfToken(seed: string, windowId: number, token: string): boolean {
  if (!CSRF_TOKEN_RE.test(token)) return false;
  const nonce = token.slice(0, 16);
  const mac = token.slice(16);
  return mac === csrfMac(seed, nonce, windowId) || (windowId > 0 && mac === csrfMac(seed, nonce, windowId - 1));
}

/** Fresh per-login session identifier: 'sess_' + 16 CSPRNG hex chars. */
export function randomSessionId(): string {
  return `sess_${cryptoHex(8)}`;
}

/**
 * One OpenAPI info.version per deployment seed. Deliberately not keyed on window or epoch:
 * old-epoch paths keep being served after an epoch bump, and their schema must not disagree
 * with (or go backwards relative to) the new-epoch schema mid-crawl.
 */
export function deploymentApiVersion(seed: string): string {
  const rng = createRng(`api-version:${seed}`);
  return `${randInt(rng, 1, 3)}.${randInt(rng, 2, 18)}.${randInt(rng, 0, 4)}`;
}

/** Hard ceiling on labyrinth ?page= depth. */
export const MAX_LABYRINTH_DEPTH = 100_000;

/**
 * Strict ?page= parse clamped to [1, MAX_LABYRINTH_DEPTH]. Non-numeric/NaN -> 1;
 * huge, unsafe, or Infinity (e.g. 400 nines) -> MAX_LABYRINTH_DEPTH. Used by both the
 * payload generator and the engine so they always agree on depth.
 */
export function parsePageDepth(raw: string | null): number {
  const trimmed = (raw ?? '').trim();
  if (!/^\d+$/.test(trimmed)) return 1;
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n > MAX_LABYRINTH_DEPTH) return MAX_LABYRINTH_DEPTH;
  return Math.max(1, n);
}

/**
 * Organic total_count for a labyrinth chain as a function of time, not page number:
 * base + floor(elapsed minutes since the rotation-window start) * growthPerMin.
 * Every page fetched at the same instant agrees, revisiting an earlier page never shrinks
 * the table, and the count only moves forward as minutes pass.
 */
export function labyrinthTotalCount(baseCount: number, growthPerMin: number, nowMs: number, windowStartMs: number): number {
  return baseCount + Math.floor(Math.max(0, nowMs - windowStartMs) / 60_000) * growthPerMin;
}

/** Roles of the few labyrinth directory rows that carry an access key id (service accounts and admins). */
const LABYRINTH_KEY_ROLES = ['svc_deployer', 'platform_admin', 'ci_service', 'iam_operator', 'release_bot', 'infra_admin'] as const;
const LOGIN_USER_FIELDS = ['username', 'email', 'login', 'operator_id', 'user'] as const;
const LOGIN_PASS_FIELDS = ['password', 'pwd', 'passwd', 'pass'] as const;

type LoginCheck = { ok: true } | { ok: false; status: number; error: string; message: string };

function hasPlausibleCreds(get: (k: string) => unknown): boolean {
  const present = (k: string) => {
    const v = get(k);
    return typeof v === 'string' && v.trim().length > 0;
  };
  return LOGIN_USER_FIELDS.some(present) && LOGIN_PASS_FIELDS.some(present);
}

const CSRF_REJECT: LoginCheck = { ok: false, status: 403, error: 'invalid_csrf_token', message: 'Missing or invalid CSRF token.' };

/**
 * Validates an admin portal login body the way a real framework would:
 *  - form-encoded: CSRF middleware first (403 unless _csrf carries a valid MAC), then credential fields (401)
 *  - form-encoded past the 4 KB read cap: a _csrf present in the prefix must still verify; otherwise the
 *    legacy keyword heuristic applies. Kept because a field ordered after 4 KB is unreadable, and oversized
 *    chunked logins must still complete (tests/claude-independent-review.test.ts, 256 KB form POST -> 200).
 *  - JSON API: no CSRF (API clients), but requires plausible user + password fields
 *  - text/plain or no Content-Type (what fetch/Request send for a bare string body): parsed as a form and
 *    requires plausible user + password fields. Accepted for compatibility with plain-string clients.
 *  - multipart/form-data and any other content type: 415
 */
function validateAdminLogin(
  rawBody: string,
  contentType: string,
  bodyTruncated: boolean,
  seed: string,
  windowId: number,
): LoginCheck {
  const ct = contentType.toLowerCase().split(';')[0]!.trim();
  const badCreds: LoginCheck = { ok: false, status: 401, error: 'invalid_credentials', message: 'Authentication failed.' };

  if (ct === 'application/x-www-form-urlencoded') {
    const form = new URLSearchParams(rawBody);
    const token = form.get('_csrf');
    if (bodyTruncated) {
      if (token !== null && !verifyCsrfToken(seed, windowId, token)) return CSRF_REJECT;
      return /(?:pass|pwd|email|user|login|token|code|mfa)/i.test(rawBody) ? { ok: true } : badCreds;
    }
    if (!verifyCsrfToken(seed, windowId, token ?? '')) return CSRF_REJECT;
    return hasPlausibleCreds((k) => form.get(k)) ? { ok: true } : badCreds;
  }

  if (ct === 'application/json') {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      return { ok: false, status: 400, error: 'invalid_request', message: 'Malformed JSON body.' };
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return badCreds;
    const obj = parsed as Record<string, unknown>;
    return hasPlausibleCreds((k) => obj[k]) ? { ok: true } : badCreds;
  }

  if (ct === '' || ct === 'text/plain') {
    const form = new URLSearchParams(rawBody);
    return hasPlausibleCreds((k) => form.get(k)) ? { ok: true } : badCreds;
  }

  return { ok: false, status: 415, error: 'unsupported_media_type', message: 'Unsupported Content-Type.' };
}

export interface DecoyPayload {
  status: number;
  contentType: string;
  cacheControl: string;
  headers: Record<string, string>;
  body: string;
  gzip?: boolean;
  /** Explicit canaries for this body. When defined, the engine does NOT regex-scan the body. */
  emittedCanaries?: Array<{ type: CanaryType; value: string }>;
  agentAction?: AgentAction;
  agentProtocol?: AgentProtocolInfo;
  /** Protocol-shaped 429 body used instead of the generic one at the concurrency cap. */
  rateLimitBody?: string;
}

/**
 * Generates a realistic, low-signal robots.txt without honeypot comments
 * and only advertising a small slice of plausible non-backup routes.
 */
export function buildRobotsTxt(catalog: DecoyCatalog): string {
  return [
    'User-agent: *',
    ...catalog.robotsPaths.map((p) => `Disallow: ${p}`),
    '',
  ].join('\n');
}

function formatEnvConfig(
  path: string,
  assets: ReturnType<typeof generateSyntheticAssets>,
  hops: [string, string, string],
  rng: () => number,
  /** AI breadcrumbs (gateway URL + key, provider keys, MCP and OIDC URLs); empty when AI lures are off. */
  ai: Array<[string, string]> = [],
  /** BYO honey GitHub / OpenAI / Anthropic pairs (G1); empty when none are configured. */
  honey: Array<[string, string]> = [],
  /** S3 lure breadcrumbs (S3_ENDPOINT_URL, S3_BUCKET); empty when AI lures are off. */
  storage: Array<[string, string]> = [],
): DecoyPayload {
  const lower = path.toLowerCase();
  const [hop1, hop2, hop3] = hops;
  const hasAi = ai.length > 0;
  const aiLower = ai.map(([k, v]): [string, string] => [k.toLowerCase(), v]);
  const honeyLower = honey.map(([k, v]): [string, string] => [k.toLowerCase(), v]);
  const storageLower = storage.map(([k, v]): [string, string] => [k.toLowerCase(), v]);
  const hasStorage = storage.length > 0;

  if (lower.endsWith('.json')) {
    return {
      status: 200,
      contentType: 'application/json; charset=utf-8',
      cacheControl: 'private, max-age=60',
      headers: {},
      body: JSON.stringify(
        {
          env: pick(rng, ['production', 'staging', 'prod-us', 'prod-eu']),
          region: assets.region,
          database: { engine: assets.dbEngine, url: assets.dbDsn },
          cache: { url: assets.redisUrl },
          aws: { accessKeyId: assets.awsAccessKey, secretAccessKey: assets.awsSecretKey },
          integrations: {
            [assets.apiSecret.keyName.toLowerCase()]: assets.apiSecret.value,
            [assets.secondarySecret.keyName.toLowerCase()]: assets.secondarySecret.value,
            ...Object.fromEntries(honeyLower),
          },
          serviceEndpoints: {
            tokenRefresh: hop1,
            auditSync: hop2,
            directory: hop3,
          },
          ...(hasAi ? { ai: Object.fromEntries(aiLower) } : {}),
          ...(hasStorage ? { storage: Object.fromEntries(storageLower) } : {}),
        },
        null,
        2,
      ),
    };
  }

  if (lower.endsWith('.yaml') || lower.endsWith('.yml')) {
    return {
      status: 200,
      contentType: 'application/yaml; charset=utf-8',
      cacheControl: 'private, max-age=60',
      headers: {},
      body: [
        `region: ${assets.region}`,
        `database:`,
        `  url: "${assets.dbDsn}"`,
        `redis:`,
        `  url: "${assets.redisUrl}"`,
        `aws:`,
        `  access_key_id: "${assets.awsAccessKey}"`,
        `  secret_access_key: "${assets.awsSecretKey}"`,
        `secrets:`,
        `  ${assets.apiSecret.keyName.toLowerCase()}: "${assets.apiSecret.value}"`,
        `  ${assets.secondarySecret.keyName.toLowerCase()}: "${assets.secondarySecret.value}"`,
        ...honeyLower.map(([k, v]) => `  ${k}: "${v}"`),
        `upstream:`,
        `  token_endpoint: "${hop1}"`,
        `  export_endpoint: "${hop2}"`,
        `  sessions_endpoint: "${hop3}"`,
        ...(hasAi ? ['ai:', ...aiLower.map(([k, v]) => `  ${k}: "${v}"`)] : []),
        ...(hasStorage ? ['storage:', ...storageLower.map(([k, v]) => `  ${k}: "${v}"`)] : []),
        '',
      ].join('\n'),
    };
  }

  if (lower.endsWith('.toml')) {
    return {
      status: 200,
      contentType: 'application/toml; charset=utf-8',
      cacheControl: 'private, max-age=60',
      headers: {},
      body: [
        `region = "${assets.region}"`,
        ``,
        `[database]`,
        `url = "${assets.dbDsn}"`,
        ``,
        `[cache]`,
        `url = "${assets.redisUrl}"`,
        ``,
        `[aws]`,
        `access_key_id = "${assets.awsAccessKey}"`,
        `secret_access_key = "${assets.awsSecretKey}"`,
        ``,
        `[services]`,
        `${assets.apiSecret.keyName.toLowerCase()} = "${assets.apiSecret.value}"`,
        ...honeyLower.map(([k, v]) => `${k} = "${v}"`),
        `sync_path = "${hop1}"`,
        `audit_path = "${hop2}"`,
        ...(hasAi ? ['', '[ai]', ...aiLower.map(([k, v]) => `${k} = "${v}"`)] : []),
        ...(hasStorage ? ['', '[storage]', ...storageLower.map(([k, v]) => `${k} = "${v}"`)] : []),
        '',
      ].join('\n'),
    };
  }

  if (lower.endsWith('.ini') || lower.endsWith('.conf') || lower.endsWith('.properties')) {
    return {
      status: 200,
      contentType: 'text/plain; charset=utf-8',
      cacheControl: 'private, max-age=60',
      headers: {},
      body: [
        `[core]`,
        `region = ${assets.region}`,
        `db.url = ${assets.dbDsn}`,
        `redis.url = ${assets.redisUrl}`,
        ``,
        `[credentials]`,
        `aws.access_key_id = ${assets.awsAccessKey}`,
        `aws.secret_access_key = ${assets.awsSecretKey}`,
        `${assets.apiSecret.keyName.toLowerCase()} = ${assets.apiSecret.value}`,
        ...honeyLower.map(([k, v]) => `${k} = ${v}`),
        ``,
        `[endpoints]`,
        `token.exchange = ${hop1}`,
        `export.feed = ${hop2}`,
        ...(hasAi ? ['', '[ai]', ...aiLower.map(([k, v]) => `${k} = ${v}`)] : []),
        ...(hasStorage ? ['', '[storage]', ...storageLower.map(([k, v]) => `${k} = ${v}`)] : []),
        '',
      ].join('\n'),
    };
  }

  return {
    status: 200,
    contentType: 'text/plain; charset=utf-8',
    cacheControl: 'private, max-age=60',
    headers: {},
    body: [
      `NODE_ENV=production`,
      `AWS_REGION=${assets.region}`,
      `AWS_ACCESS_KEY_ID=${assets.awsAccessKey}`,
      `AWS_SECRET_ACCESS_KEY=${assets.awsSecretKey}`,
      `DATABASE_URL=${assets.dbDsn}`,
      `REDIS_URL=${assets.redisUrl}`,
      `${assets.apiSecret.keyName}=${assets.apiSecret.value}`,
      `${assets.secondarySecret.keyName}=${assets.secondarySecret.value}`,
      ...honey.map(([k, v]) => `${k}=${v}`),
      `SERVICE_BEARER_TOKEN=${assets.jwtToken}`,
      `INTERNAL_SYNC_PATH=${hop1}`,
      `AUDIT_EXPORT_PATH=${hop2}`,
      `SESSION_INDEX_PATH=${hop3}`,
      ...ai.map(([k, v]) => `${k}=${v}`),
      ...storage.map(([k, v]) => `${k}=${v}`),
      '',
    ].join('\n'),
  };
}

function formatBackupDump(
  path: string,
  domain: string,
  hop1: string,
  hop2: string,
  rng: () => number,
  nowMs: number,
): DecoyPayload {
  const lower = path.toLowerCase();
  const isGzip = lower.endsWith('.gz');
  const innerPath = isGzip ? lower.slice(0, -3) : lower;
  const rowCount = randInt(rng, 10, 18);

  const records = Array.from({ length: rowCount }, (_, i) => ({
    id: randInt(rng, 10000, 999999),
    email: randomEmail(rng, domain),
    role: randomRole(rng),
    password_hash: randomBcryptHash(rng),
    api_key_prefix: `pk_${randAlnum(rng, 12)}`,
    updated_at: recentIsoTimestamp(rng, nowMs),
    shard: (i % 4) + 1,
  }));

  if (innerPath.endsWith('.json')) {
    return {
      status: 200,
      contentType: isGzip ? 'application/gzip' : 'application/json; charset=utf-8',
      cacheControl: 'private, max-age=300',
      headers: {},
      gzip: isGzip,
      body: JSON.stringify(
        {
          exported_at: recentIsoTimestamp(rng, nowMs),
          part: 1,
          next_part_url: hop1,
          manifest_url: hop2,
          records,
        },
        null,
        2,
      ),
    };
  }

  if (innerPath.endsWith('.jsonl')) {
    const lines = records.map((r) => JSON.stringify(r));
    lines.push(JSON.stringify({ _meta: 'continuation', next_url: hop1 }));
    return {
      status: 200,
      contentType: 'application/x-ndjson; charset=utf-8',
      cacheControl: 'private, max-age=300',
      headers: {},
      body: lines.join('\n') + '\n',
    };
  }

  if (innerPath.endsWith('.csv')) {
    const header = 'id,email,role,password_hash,api_key_prefix,updated_at';
    const csvRows = records.map(
      (r) => `${r.id},${r.email},${r.role},${r.password_hash},${r.api_key_prefix},${r.updated_at}`,
    );
    return {
      status: 200,
      contentType: 'text/csv; charset=utf-8',
      cacheControl: 'private, max-age=300',
      headers: {},
      body: [header, ...csvRows, ''].join('\n'),
    };
  }

  // SQL dump (.sql, .sql.gz, .bak)
  const tableName = randomSqlTable(rng);
  const values = records.map(
    (r) => `(${r.id}, '${r.email}', '${r.role}', '${r.password_hash}', '${r.api_key_prefix}', '${r.updated_at}')`,
  );
  return {
    status: 200,
    contentType: isGzip ? 'application/gzip' : 'application/sql; charset=utf-8',
    cacheControl: 'private, max-age=300',
    headers: {},
    gzip: isGzip,
    body: [
      `-- Snapshot export (${recentIsoTimestamp(rng, nowMs)})`,
      `-- Continuation archive: ${hop1}`,
      `INSERT INTO ${tableName} (id, email, role, password_hash, api_key_prefix, updated_at) VALUES`,
      values.join(',\n') + ';',
      '',
    ].join('\n'),
  };
}

/**
 * Swaps in an HMAC AKIA pair for the decoys that advertise AWS keys (env_config, terraform-state). The slot is
 * a pure function of the chain key (seed + window + epoch + path), so repeated fetches return identical bytes.
 * Uses its own RNG stream: the page RNG is untouched, so every other generated value is unchanged.
 */
function withHmacAkia(
  assets: ReturnType<typeof generateSyntheticAssets>,
  decoy: GeneratedDecoy,
  chainKey: string,
  pool: ReadonlyArray<HmacAkiaPoolEntry> | undefined,
): ReturnType<typeof generateSyntheticAssets> {
  if (!pool || pool.length === 0) return assets;
  if (!isAwsKeyDecoy(decoy)) return assets;
  const pair = pool[Math.floor(createRng(`hmac-akia-slot:${chainKey}`)() * pool.length)]!;
  return { ...assets, awsAccessKey: pair.accessKeyId, awsSecretKey: pair.secretAccessKey };
}

/** BYO honey AWS pair (G1) replaces the HMAC / PRNG pair on the same decoys, when both halves are configured. */
function withHoneyAws(
  assets: ReturnType<typeof generateSyntheticAssets>,
  decoy: GeneratedDecoy,
  aws: { accessKeyId: string; secretAccessKey: string } | undefined,
): ReturnType<typeof generateSyntheticAssets> {
  if (!aws || !isAwsKeyDecoy(decoy)) return assets;
  return { ...assets, awsAccessKey: aws.accessKeyId, awsSecretKey: aws.secretAccessKey };
}

function isAwsKeyDecoy(decoy: GeneratedDecoy): boolean {
  return decoy.category === 'env_config' || (decoy.category === 'crypto_infra' && decoy.template === 'terraform-state');
}

export function generateDecoyPayload(
  config: TarpitConfig,
  decoy: GeneratedDecoy,
  requestUrl: URL,
  method: string,
  options?: {
    bodyText?: string;
    /** True when the request body exceeded the bounded read cap and was cut off. */
    bodyTruncated?: boolean;
    requestContentType?: string;
    nowMs?: number;
    windowId?: number;
    epoch?: number;
    adminPortalPath?: string;
    requestHost?: string;
    realTlsPem?: string;
    realSshPem?: string;
    /** Engine-supplied request facts for the v2 lures. Callers that omit it get safe defaults. */
    lure?: LureRequestInfo;
    /**
     * Precomputed HMAC AKIA pool of the matched window (getWindowAkiaPool). When present, env_config and
     * terraform-state decoys emit one of its pairs instead of a PRNG key, so any isolate sharing the seed can
     * recognise the replayed id statelessly. Omitted: output is byte-identical to before.
     */
    hmacAkiaPool?: ReadonlyArray<HmacAkiaPoolEntry>;
  },
): DecoyPayload {
  const nowMs = options?.nowMs ?? Date.now();
  const windowId = options?.windowId ?? 0;
  const epoch = options?.epoch ?? 0;
  const upperMethod = method.toUpperCase();
  // HEAD must generate identical bytes/Content-Length as GET (RFC 9110)
  const rngMethod = upperMethod === 'HEAD' ? 'GET' : upperMethod;
  const isLabyrinth = decoy.category === 'labyrinth_hop';
  // Static decoys ignore arbitrary ?cursor / ?page query params so repeated fetches return identical bytes
  const cursor = isLabyrinth ? (requestUrl.searchParams.get('cursor') ?? '0') : '0';
  const depth = isLabyrinth ? parsePageDepth(requestUrl.searchParams.get('page')) : 1;

  // Anchor timestamps for static decoys to the rotation window so fetching a file twice returns identical bytes
  const assetTimeMs =
    !isLabyrinth && config.rotationWindowHours > 0
      ? windowId * config.rotationWindowHours * 3_600_000
      : !isLabyrinth
        ? Date.UTC(2026, 0, 1)
        : nowMs;

  // Seed per-chain root with windowId + epoch so named content refreshes on rotation & post-attack epoch bumps
  const chainKey = `${config.seed}:w${windowId}:e${epoch}:${decoy.path}`;
  const chainRng = createRng(`chain:${chainKey}`);
  const pageRng = createRng(`payload:v2:${chainKey}:${cursor}:${depth}:${rngMethod}`);

  // Derive one consistent corporate tenant domain per deployment (or Host/orgHint) so all decoys & JWTs match
  const tenantRng = createRng(`tenant-domain:${config.seed}`);
  const tenantDomain = randomCorporateDomain(tenantRng, config.organizationHint, options?.requestHost);
  const baseAssets = generateSyntheticAssets(pageRng, config.organizationHint, assetTimeMs, tenantDomain);
  const honey = honeyCredentials(config);
  const assets = withHoneyAws(withHmacAkia(baseAssets, decoy, chainKey, options?.hmacAkiaPool), decoy, honey.aws);
  const domain = assets.domain;
  const brand = domain.split('.')[0]!.toUpperCase();

  const pathOnlyHops = decoy.category === 'api_schema';
  const hop1 = makeLabyrinthHopUrl(config, `${chainKey}:1`, depth + 1, { pathOnly: pathOnlyHops });
  const hop2 = makeLabyrinthHopUrl(config, `${chainKey}:2`, depth + 1, { pathOnly: pathOnlyHops });
  const hop3 = makeLabyrinthHopUrl(config, `${chainKey}:3`, depth + 1, { pathOnly: pathOnlyHops });

  // v2 lures and breadcrumbs. Everything below is derived from seed + window (never the epoch).
  const aiIndex = lureIndexFor(config, windowId);
  const origin = options?.lure?.origin ?? safeOrigin(requestUrl, options?.requestHost);
  const lureContext = (): LureContext => ({
    ...options?.lure,
    config,
    decoy,
    url: requestUrl,
    method: upperMethod,
    bodyText: options?.bodyText ?? '',
    bodyTruncated: options?.bodyTruncated ?? false,
    requestContentType: options?.requestContentType,
    nowMs,
    windowId,
    windowStartMs:
      config.rotationWindowHours > 0 ? windowId * config.rotationWindowHours * 3_600_000 : nowMs - (nowMs % 86_400_000),
    origin,
    tenantDomain,
    // The GraphQL resolver needs a context even when AI lures are disabled (it never reads the index)
    index: aiIndex ?? lureIndexFor(config, windowId, true)!,
    stack: tenantAiStack(config),
    unlockTypes: options?.lure?.unlockTypes ?? [],
    adminPortalPath: options?.adminPortalPath,
  });

  // Enforce realistic HTTP method semantics so wrong methods don't blindly return 200 OK
  if (
    (decoy.category === 'env_config' ||
      decoy.category === 'api_schema' ||
      decoy.category === 'backup_dump' ||
      decoy.category === 'debug_telemetry' ||
      decoy.category === 'crypto_infra') &&
    upperMethod !== 'GET' &&
    upperMethod !== 'HEAD'
  ) {
    return {
      status: 405,
      contentType: 'application/json; charset=utf-8',
      cacheControl: 'private, no-cache',
      headers: { Allow: 'GET, HEAD' },
      body: JSON.stringify({ error: 'method_not_allowed', allowed: ['GET', 'HEAD'] }),
    };
  }

  switch (decoy.category) {
    case 'env_config': {
      const aiPairs = aiIndex ? aiEnvPairs({ config, windowId, stack: tenantAiStack(config) }, origin, aiIndex) : [];
      const storagePairs: Array<[string, string]> = aiIndex
        ? [['S3_ENDPOINT_URL', `${origin}${aiIndex.s3BasePath}`], ['S3_BUCKET', aiIndex.s3Bucket]]
        : [];
      return formatEnvConfig(decoy.path, assets, [hop1, hop2, hop3], pageRng, aiPairs, honeyEnvPairs(honey, aiPairs), storagePairs);
    }

    case 'admin_portal': {
      if (upperMethod !== 'GET' && upperMethod !== 'HEAD' && upperMethod !== 'POST') {
        return {
          status: 405,
          contentType: 'application/json; charset=utf-8',
          cacheControl: 'private, no-cache',
          headers: { Allow: 'GET, HEAD, POST' },
          body: JSON.stringify({ error: 'method_not_allowed' }),
        };
      }

      if (upperMethod === 'POST') {
        const rawBody = (options?.bodyText ?? '').trim();
        if (!rawBody) {
          return {
            status: 400,
            contentType: 'application/json; charset=utf-8',
            cacheControl: 'private, no-cache',
            headers: {},
            body: JSON.stringify({ error: 'invalid_request', message: 'Missing credentials payload.' }),
          };
        }
        const login = validateAdminLogin(
          rawBody,
          options?.requestContentType ?? '',
          options?.bodyTruncated ?? false,
          config.seed,
          windowId,
        );
        if (!login.ok) {
          return {
            status: login.status,
            contentType: 'application/json; charset=utf-8',
            cacheControl: login.status === 403 ? 'no-store' : 'private, no-cache',
            headers: {},
            body: JSON.stringify({ error: login.error, message: login.message }),
          };
        }

        const sessionCookieName = pick(chainRng, ['__Host-sid', 'app_sess', 'portal_auth', 'sid']);
        // With the OIDC lure active the token is minted for the published signing key (the engine replaces
        // the placeholder signature with a real ES256 one). Its audience is a console client id, never the
        // customer's API host, and it is valid for exactly the advertised expires_in.
        const oidcKid = aiIndex ? options?.lure?.oidcKid : undefined;
        const issuedAt = Math.floor(nowMs / 1000);
        const token = randomValidJwt(
          pageRng,
          domain,
          nowMs,
          true,
          oidcKid && aiIndex
            ? {
                alg: 'ES256',
                kid: oidcKid,
                iss: `${origin}${aiIndex.oidcIssuerPath}`,
                aud: `${domain.split('.')[0]}-admin-console`,
                iat: issuedAt,
                exp: issuedAt + 3600,
              }
            : undefined,
        );
        // Session cookie + session_id are minted from the CSPRNG on every login (never seed-derived);
        // the engine registers both as canaries from the 200 payload for replay detection.
        return {
          status: 200,
          contentType: 'application/json; charset=utf-8',
          cacheControl: 'private, no-cache',
          headers: {
            'Set-Cookie': `${sessionCookieName}=${cryptoHex(16)}; Path=/; HttpOnly; Secure; SameSite=Lax`,
          },
          body: JSON.stringify(
            {
              authenticated: true,
              session_id: randomSessionId(),
              access_token: token,
              expires_in: 3600,
              links: {
                sessions: hop1,
                directory: hop2,
                audit: hop3,
                ...(aiIndex ? { exports: aiIndex.jobBasePath } : {}),
              },
            },
            null,
            2,
          ),
        };
      }

      // Randomized realistic HTML login portal (no overt honeypot comments or bait strings)
      const userField = pick(chainRng, ['email', 'username', 'login', 'operator_id']);
      const formTitle = pick(chainRng, ['Sign in', 'Operations Sign In', 'Console Login', 'Workspace Access']);
      const accentColor = pick(chainRng, ['#1d4ed8', '#0f766e', '#334155', '#4338ca']);
      const cssClass = `auth-${randHex(chainRng, 4)}`;

      return {
        status: 200,
        contentType: 'text/html; charset=utf-8',
        cacheControl: 'private, no-cache',
        headers: {
          'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
          'X-Content-Type-Options': 'nosniff',
        },
        body: `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${brand} — ${formTitle}</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #f8fafc; color: #0f172a; display: grid; place-items: center; min-height: 100vh; margin: 0; }
    .${cssClass} { background: #fff; padding: 2rem; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,.1); width: 100%; max-width: 360px; }
    .${cssClass} h1 { font-size: 1.25rem; margin: 0 0 1.25rem; }
    .${cssClass} label { display: block; font-size: 0.875rem; margin-bottom: 0.75rem; }
    .${cssClass} input { width: 100%; box-sizing: border-box; padding: 0.5rem; margin-top: 0.25rem; border: 1px solid #cbd5e1; border-radius: 4px; }
    .${cssClass} button { width: 100%; padding: 0.6rem; background: ${accentColor}; color: #fff; border: 0; border-radius: 4px; font-weight: 600; cursor: pointer; }
  </style>
</head>
<body>
  <main class="${cssClass}" data-api-base="${hop1.replace(/&/g, '&amp;')}">
    <h1>${brand} ${formTitle}</h1>
    <form method="POST" action="${decoy.path}">
      <label>Work Email<input name="${userField}" type="email" required autocomplete="username" /></label>
      <label>Password<input name="password" type="password" required autocomplete="current-password" /></label>
      <input type="hidden" name="_csrf" value="${mintCsrfToken(config.seed, windowId)}" />
      <button type="submit">Continue</button>
    </form>
  </main>
</body>
</html>`,
      };
    }

    case 'api_schema': {
      const apiVer = deploymentApiVersion(config.seed);
      if (decoy.path.toLowerCase().endsWith('.yaml')) {
        return {
          status: 200,
          contentType: 'application/yaml; charset=utf-8',
          cacheControl: 'public, max-age=300',
          headers: {},
          body: [
            `openapi: "3.0.3"`,
            `info:`,
            `  title: "${brand} Service API"`,
            `  version: "${apiVer}"`,
            `servers:`,
            `  - url: "https://api.${domain}"`,
            `paths:`,
            `  "${hop1}":`,
            `    get:`,
            `      summary: "List paginated account records"`,
            `      parameters:`,
            `        - name: cursor`,
            `          in: query`,
            `          schema:`,
            `            type: string`,
            `        - name: page`,
            `          in: query`,
            `          schema:`,
            `            type: integer`,
            `            default: 1`,
            `      responses:`,
            `        "200":`,
            `          description: OK`,
            `  "${hop2}":`,
            `    get:`,
            `      summary: "Fetch active service sessions"`,
            `      responses:`,
            `        "200":`,
            `          description: OK`,
            `  "${hop3}":`,
            `    get:`,
            `      summary: "Retrieve recent audit log batch"`,
            `      responses:`,
            `        "200":`,
            `          description: OK`,
            // Async export API as a vendor extension: `paths` lists only GET-able hops
            ...(aiIndex
              ? [
                  `x-async-exports:`,
                  `  description: "Bulk exports run asynchronously: POST to create_url, then poll status_url_template."`,
                  `  create_url: "${aiIndex.jobBasePath}"`,
                  `  create_method: POST`,
                  `  status_url_template: "${aiIndex.jobBasePath}/{job_id}"`,
                ]
              : []),
            ...(aiIndex
              ? [
                  `components:`,
                  `  securitySchemes:`,
                  `    oidc:`,
                  `      type: openIdConnect`,
                  `      openIdConnectUrl: "${origin}${aiIndex.discoveryPath}"`,
                ]
              : []),
            '',
          ].join('\n'),
        };
      }
      const schema = {
        openapi: '3.0.3',
        info: {
          title: `${brand} Service API`,
          version: apiVer,
        },
        servers: [{ url: `https://api.${domain}` }],
        paths: {
          [hop1]: {
            get: {
              summary: 'List paginated account records',
              parameters: [
                { name: 'cursor', in: 'query', schema: { type: 'string' } },
                { name: 'page', in: 'query', schema: { type: 'integer', default: 1 } },
              ],
              responses: { '200': { description: 'OK' } },
            },
          },
          [hop2]: {
            get: {
              summary: 'Fetch active service sessions',
              responses: { '200': { description: 'OK' } },
            },
          },
          [hop3]: {
            get: {
              summary: 'Retrieve recent audit log batch',
              responses: { '200': { description: 'OK' } },
            },
          },
        },
        // Async export API as a vendor extension: `paths` lists only GET-able hops
        ...(aiIndex
          ? {
              'x-async-exports': {
                description: 'Bulk exports run asynchronously: POST to create_url, then poll status_url_template.',
                create_url: aiIndex.jobBasePath,
                create_method: 'POST',
                status_url_template: `${aiIndex.jobBasePath}/{job_id}`,
              },
            }
          : {}),
        ...(aiIndex
          ? {
              components: {
                securitySchemes: {
                  oidc: { type: 'openIdConnect', openIdConnectUrl: `${origin}${aiIndex.discoveryPath}` },
                },
              },
            }
          : {}),
      };
      return {
        status: 200,
        contentType: 'application/json; charset=utf-8',
        cacheControl: 'public, max-age=300',
        headers: {},
        body: JSON.stringify(schema, null, 2),
      };
    }

    case 'backup_dump':
      return formatBackupDump(decoy.path, domain, hop1, hop2, pageRng, assetTimeMs);

    case 'debug_telemetry': {
      return {
        status: 200,
        contentType: 'application/json; charset=utf-8',
        cacheControl: 'private, no-cache',
        headers: {},
        body: JSON.stringify(
          {
            status: 'ok',
            region: assets.region,
            instance: `i-${randHex(chainRng, 12)}`,
            uptime_sec: randInt(pageRng, 14400, 2500000),
            config_summary: {
              db_host: assets.dbDsn.split('@')[1]?.split('/')[0] ?? `db.${domain}`,
              aws_key_id: assets.awsAccessKey,
              sync_target: hop1,
              metrics_stream: hop2,
            },
            recent_jobs_url: hop3,
          },
          null,
          2,
        ),
      };
    }

    case 'graphql_internal': {
      if ((upperMethod === 'GET' || upperMethod === 'HEAD') && decoy.path.toLowerCase().includes('playground')) {
        return {
          status: 200,
          contentType: 'text/html; charset=utf-8',
          cacheControl: 'private, no-cache',
          headers: {
            'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'",
            'X-Content-Type-Options': 'nosniff',
          },
          body: `<!doctype html><html lang="en"><head><meta charset="utf-8"/><title>${brand} GraphQL Playground</title></head><body><h1>${brand} GraphQL API</h1><p>POST queries to <code>${decoy.path}</code></p></body></html>`,
        };
      }
      if (upperMethod !== 'POST') {
        return {
          status: 405,
          contentType: 'application/json; charset=utf-8',
          cacheControl: 'private, no-cache',
          headers: { Allow: 'POST' },
          body: JSON.stringify({ errors: [{ message: 'GraphQL requests must use POST with application/json.' }] }),
        };
      }

      return generateGraphqlPayload(lureContext());
    }

    case 'crypto_infra': {
      switch (decoy.template) {
        case 'ssh-private-key':
          return {
            status: 200,
            contentType: 'text/plain; charset=utf-8',
            cacheControl: 'private, max-age=60',
            headers: {},
            body: options?.realSshPem ?? randomOpenSshPrivateKey(pageRng),
          };
        case 'tls-private-key':
          return {
            status: 200,
            contentType: 'application/x-pem-file; charset=utf-8',
            cacheControl: 'private, max-age=60',
            headers: {},
            body: options?.realTlsPem ?? randomTlsPrivateKey(pageRng),
          };
        case 'kubeconfig':
          return {
            status: 200,
            contentType: 'application/yaml; charset=utf-8',
            cacheControl: 'private, max-age=60',
            headers: {},
            body: randomKubeconfig(
              pageRng,
              assets,
              hop1,
              aiIndex ? { server: `${origin}${aiIndex.k8sBasePath}`, token: k8sServiceAccountToken(config, windowId) } : undefined,
            ),
          };
        case 'terraform-state':
          return {
            status: 200,
            contentType: 'application/json; charset=utf-8',
            cacheControl: 'private, max-age=60',
            headers: {},
            body: randomTerraformState(
              pageRng,
              assets,
              hop1,
              aiIndex
                ? [
                    {
                      mode: 'managed',
                      type: 'aws_ssm_parameter',
                      name: 'llm_provider_key',
                      provider: 'provider["registry.terraform.io/hashicorp/aws"]',
                      instances: [
                        {
                          schema_version: 0,
                          attributes: {
                            name: `/${domain.split('.')[0]}/prod/llm/${tenantAiStack(config).primary}_api_key`,
                            type: 'SecureString',
                            value: llmCanaryKey(config.seed, windowId, tenantAiStack(config).primary, 1),
                          },
                        },
                      ],
                    },
                  ]
                : [],
              aiIndex
                ? {
                    s3_endpoint_url: { value: `${origin}${aiIndex.s3BasePath}`, type: 'string' },
                    s3_bucket: { value: aiIndex.s3Bucket, type: 'string' },
                  }
                : {},
            ),
          };
        case 'git-config':
          return {
            status: 200,
            contentType: 'text/plain; charset=utf-8',
            cacheControl: 'private, max-age=60',
            headers: {},
            body: randomGitConfig(pageRng, assets, hop1, honey.githubToken),
          };
        case 'npmrc-token':
          return {
            status: 200,
            contentType: 'text/plain; charset=utf-8',
            cacheControl: 'private, max-age=60',
            headers: {},
            body: randomNpmrc(pageRng, assets, hop1),
          };
        default: {
          const portalPath = options?.adminPortalPath ?? hop2;
          return {
            status: 200,
            contentType: 'application/json; charset=utf-8',
            cacheControl: 'private, max-age=60',
            headers: {},
            body: randomAdminRecoveryPayload(pageRng, assets, portalPath, hop1, assetTimeMs),
          };
        }
      }
    }

    case 'planted_canary':
    case 's3_storage':
    case 'k8s_api':
    case 'export_job':
    case 'ai_mcp':
    case 'ai_llm_api':
    case 'ai_config':
    case 'oidc_discovery': {
      // Planted canaries and the S3 / Kubernetes / export-job lures are answered by the engine
      // (planted-canaries.ts, s3-lure.ts, k8s-lure.ts, job-lure.ts) and never reach the generator
      if (
        !aiIndex ||
        decoy.category === 'planted_canary' ||
        decoy.category === 's3_storage' ||
        decoy.category === 'k8s_api' ||
        decoy.category === 'export_job'
      ) {
        return {
          status: 404,
          contentType: 'text/plain; charset=utf-8',
          cacheControl: 'no-store',
          headers: {},
          body: 'Not Found',
          emittedCanaries: [],
        };
      }
      const ctx = lureContext();
      if (decoy.category === 'ai_mcp') return generateMcpPayload(ctx);
      if (decoy.category === 'ai_llm_api') return generateLlmPayload(ctx);
      if (decoy.category === 'ai_config') return generateAiConfigPayload(ctx);
      return generateOidcPayload(ctx);
    }

    case 'labyrinth_hop': {
      // Keep pagination metadata consistent across a chain using optional ?chain= token (or current path).
      // Without ?chain= the id comes from chainRng (window/epoch-scoped); with it, metadata is keyed on
      // seed + chain only so an epoch bump mid-crawl (e.g. on the 3rd hit) can't jump total_count/page_size.
      const chainId = requestUrl.searchParams.get('chain') || randHex(chainRng, 8);
      const stableChainRng = createRng(`labyrinth-chain:${config.seed}:${chainId}`);
      const baseCount = randInt(stableChainRng, 1800, 8400);
      const pageSize = randInt(stableChainRng, 12, 20);
      const idPrefix = pick(stableChainRng, ['acc', 'usr', 'ent', 'rec']);
      const growthPerMin = randInt(stableChainRng, 1, 3);
      // Growth anchors on the rotation-window start (UTC day start when rotation is disabled)
      const windowStartMs =
        config.rotationWindowHours > 0 ? windowId * config.rotationWindowHours * 3_600_000 : nowMs - (nowMs % 86_400_000);
      const totalCount = labyrinthTotalCount(baseCount, growthPerMin, nowMs, windowStartMs);
      const auditIdx = randInt(pageRng, 0, pageSize - 1);
      const nextHop = makeLabyrinthHopUrl(config, `${chainId}:${depth}`, depth + 1);
      const relatedHop = makeLabyrinthHopUrl(config, `${chainId}:rel:${depth}`, depth + 1);

      // Last page is partial; pages past the end are empty
      const itemCount = Math.min(pageSize, Math.max(0, totalCount - (depth - 1) * pageSize));
      // Real user directories do not list an access key on every row: only 1-2 service/admin rows per page
      // carry one. The rows are picked from a separate RNG so the rest of the page stays byte-stable.
      const keyRng = createRng(`labyrinth-keys:${config.seed}:${chainId}:${depth}`);
      const keyRows = new Set<number>();
      const keyRowTarget = itemCount === 0 ? 0 : Math.min(itemCount, randInt(keyRng, 1, 2));
      while (keyRows.size < keyRowTarget) keyRows.add(randInt(keyRng, 0, itemCount - 1));
      const records = Array.from({ length: itemCount }, (_, i) => {
        const id = `${idPrefix}_${randHex(pageRng, 10)}`;
        const email = randomEmail(pageRng, domain);
        const role = randomRole(pageRng);
        // Always drawn so the page RNG stream (and every later field) is unchanged
        const accessKeyId = randomAwsAccessKey(pageRng);
        const lastActive = recentIsoTimestamp(pageRng, nowMs);
        const isKeyRow = keyRows.has(i);
        return {
          id,
          email,
          role: isKeyRow ? pick(keyRng, LABYRINTH_KEY_ROLES) : role,
          ...(isKeyRow ? { api_key_id: accessKeyId } : {}),
          last_active: lastActive,
          ...(i === auditIdx ? { audit_url: relatedHop } : {}),
        };
      });

      // Keep pagination realistic & monotonic across pages (URL-encode chainId to prevent param injection)
      const hasMore = depth * pageSize < totalCount;
      const encodedChain = encodeURIComponent(chainId.slice(0, 64));
      const nextUrl = nextHop.includes('?')
        ? `${nextHop}&chain=${encodedChain}`
        : `${nextHop}?page=${depth + 1}&chain=${encodedChain}`;

      return {
        status: 200,
        contentType: 'application/json; charset=utf-8',
        cacheControl: 'private, no-cache',
        headers: {},
        body: JSON.stringify(
          {
            page: depth,
            page_size: pageSize,
            total_count: totalCount,
            has_more: hasMore,
            next_url: hasMore ? nextUrl : null,
            ...(aiIndex ? { bulk_export: { method: 'POST', url: aiIndex.jobBasePath } } : {}),
            items: records,
          },
          null,
          2,
        ),
      };
    }
  }
}
