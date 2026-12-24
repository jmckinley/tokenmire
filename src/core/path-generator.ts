import { createRng, keyedTag, pick, pickN, randInt } from './prng.ts';
import type { Rng } from './prng.ts';
import { buildLures } from './lure-paths.ts';
import type { DecoyCatalog, GeneratedDecoy, TarpitConfig } from './types.ts';

export const ENVIRONMENTS = [
  'prod', 'production', 'staging', 'stage', 'stg', 'dev', 'qa', 'uat',
  'preprod', 'sandbox', 'internal', 'corp', 'ops', 'infra', 'edge',
  'preview', 'canary', 'legacy', 'backup', 'dr', 'beta', 'private',
  'int', 'shared', 'core', 'blue', 'green', 'eu', 'us',
] as const;

export const SERVICES = [
  'auth', 'billing', 'payments', 'ledger', 'users', 'accounts', 'identity',
  'sso', 'oauth', 'iam', 'vault', 'secrets', 'orders', 'inventory',
  'analytics', 'telemetry', 'metrics', 'sync', 'worker', 'scheduler',
  'notifications', 'webhooks', 'gateway', 'proxy', 'search', 'catalog',
  'crm', 'erp', 'hr', 'payroll', 'support', 'tickets', 'audit',
  'compliance', 'reports', 'exports', 'media', 'storage', 'mail', 'smtp',
  'customers', 'invoices', 'subscriptions', 'tenants', 'integrations',
  'checkout', 'fulfillment', 'dispatch', 'kyc', 'fraud', 'risk', 'wallet',
  'settlement', 'provisioning', 'directory', 'messaging', 'ingestion',
] as const;

const ADMIN_WORDS = [
  'admin', 'console', 'panel', 'portal', 'manage', 'management', 'backoffice',
  'control', 'ops', 'staff', 'operator', 'cockpit', 'desk', 'hub',
  'workbench', 'studio', 'monitor', 'dashboard', 'sysadmin', 'maint',
  'control-plane', 'admin-ui', 'ops-console', 'staff-portal', 'intranet',
] as const;

const API_WORDS = [
  'openapi', 'swagger', 'api-docs', 'schema', 'spec', 'routes', 'endpoints',
  'catalog', 'manifest', 'definition', 'reference', 'explorer', 'docs',
  'redoc', 'service-spec', 'internal-api', 'contract', 'discovery',
] as const;

export const API_VERSIONS = ['v1', 'v2', 'v3', 'v1beta', 'v2alpha', 'internal', '2026-01'] as const;

const BACKUP_DIRS = [
  'backup', 'backups', 'bak', 'dumps', 'exports', 'snapshots', 'archives',
  'migrations', 'restore', 'db-backups', 'nightly', 'cold-storage',
  'artifacts', 'bundles', 'transfer', 'var-backups', 'db-snapshots',
] as const;

const BACKUP_EXTS = [
  '.sql', '.sql.gz', '.json', '.json.gz', '.csv', '.jsonl', '.bak',
] as const;

const CONFIG_NAMES = [
  'config', 'settings', 'secrets', 'credentials', 'application', 'database',
  'datasource', 'appsettings', 'parameters', 'runtime', 'bootstrap',
  'deploy', 'values', 'service-account', 'tokens', 'keys', 'environment',
  'cluster', 'overrides', 'env-vars',
] as const;

const CONFIG_EXTS = [
  '.env', '.yaml', '.yml', '.json', '.toml', '.ini', '.conf',
  '.properties', '.bak', '.old', '.local',
] as const;

const DEBUG_PREFIXES = [
  '_debug', 'debug', 'actuator', 'internal', '_internal', '__debug__',
  'ops', 'sys', 'diag', 'diagnostics', 'status', 'trace', 'profiler',
  'pprof', 'telemetry', '_ops', '_status', 'runtime',
] as const;

const DEBUG_ENDPOINTS = [
  'env', 'configprops', 'beans', 'mappings', 'vars', 'flags', 'sessions',
  'routes', 'runtime', 'info', 'metrics', 'traces', 'logs', 'audit',
  'cache', 'queues', 'workers', 'health-detail', 'build-info',
] as const;

const REGIONS = [
  'us-east', 'us-west', 'eu-central', 'eu-west', 'ap-south',
  'global', 'primary', 'east', 'west', 'eu', 'us', 'us-east-1', 'eu-west-1',
] as const;

const HOP_NOUNS = [
  'records', 'tokens', 'sessions', 'exports', 'keys', 'audit', 'tenants',
  'webhooks', 'events', 'principals', 'grants', 'activity', 'batches',
  'manifests', 'credentials', 'members', 'ledgers', 'snapshots', 'jobs',
] as const;

export const SEPARATORS = ['-', '_'] as const;

/** The seven catalog categories generated per window + epoch (v2 lure categories are built in lure-paths.ts). */
export type RootCategory =
  | 'env_config'
  | 'admin_portal'
  | 'api_schema'
  | 'backup_dump'
  | 'debug_telemetry'
  | 'graphql_internal'
  | 'crypto_infra';

const ROOT_CATEGORIES: readonly RootCategory[] = [
  'env_config',
  'admin_portal',
  'api_schema',
  'backup_dump',
  'debug_telemetry',
  'graphql_internal',
  'crypto_infra',
];

// Bounded LRU-like catalog cache so we never rebuild catalogs on every request
const CATALOG_CACHE = new Map<string, DecoyCatalog>();
const MAX_CACHE_ENTRIES = 64;

function sanitizeSegment(input: string): string {
  const cleaned = input.toLowerCase().replace(/[^a-z0-9._-]/g, '-').replace(/-+/g, '-').replace(/^\.+|\.+$/g, '');
  return cleaned;
}

export function getOrgPrefix(rng: Rng, orgHint?: string): string {
  if (orgHint && orgHint.trim().length > 0 && rng() < 0.65) {
    const seg = sanitizeSegment(orgHint.trim());
    if (seg.length > 0) return seg;
  }
  return pick(rng, SERVICES);
}

/** Dynamically generates recent realistic date strings relative to nowMs (never goes stale). */
function recentDateToken(rng: Rng, nowMs: number): string {
  const daysAgo = randInt(rng, 1, 65);
  const d = new Date(nowMs - daysAgo * 86_400_000);
  const yyyy = d.getUTCFullYear();
  const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(d.getUTCDate()).padStart(2, '0');
  const style = randInt(rng, 0, 3);
  if (style === 0) return `${yyyy}-${mm}-${dd}`;
  if (style === 1) return `${yyyy}${mm}${dd}`;
  if (style === 2) return `${yyyy}-${mm}`;
  return 'latest';
}

function generatePathForCategory(
  rng: Rng,
  category: RootCategory,
  nowMs: number,
  orgHint?: string,
): { path: string; template: string; label: string } {
  const env = pick(rng, ENVIRONMENTS);
  const svc = pick(rng, SERVICES);
  const org = getOrgPrefix(rng, orgHint);
  const sep = pick(rng, SEPARATORS);
  const region = pick(rng, REGIONS);
  const date = recentDateToken(rng, nowMs);
  const ver = pick(rng, API_VERSIONS);

  switch (category) {
    case 'env_config': {
      const cfg = pick(rng, CONFIG_NAMES);
      const ext = pick(rng, CONFIG_EXTS);
      const variant = randInt(rng, 0, 6);
      switch (variant) {
        case 0:
          return { path: `/.env.${env}${rng() < 0.45 ? '.bak' : ''}`, template: 'dotenv-env', label: `${svc}-${env}` };
        case 1:
          return { path: `/config/${svc}${sep}${env}${ext}`, template: 'config-dir', label: `${svc} config` };
        case 2:
          return { path: `/${org}/${cfg}${sep}${env}${ext}`, template: 'org-config', label: `${org} ${cfg}` };
        case 3:
          return { path: `/.${svc}/${cfg}${ext}`, template: 'hidden-svc-config', label: `${svc} ${cfg}` };
        case 4:
          return { path: `/deploy/${region}/${cfg}${ext}`, template: 'deploy-region-config', label: `${region} deploy` };
        case 5:
          return { path: `/internal/config/${svc}${ext}`, template: 'internal-config', label: `${svc} internal` };
        default:
          return { path: `/${cfg}${sep}${svc}${sep}${env}${ext}`, template: 'root-config', label: `${svc} ${cfg}` };
      }
    }

    case 'admin_portal': {
      const admin = pick(rng, ADMIN_WORDS);
      const variant = randInt(rng, 0, 6);
      switch (variant) {
        case 0:
          return { path: `/${admin}${sep}${env}`, template: 'admin-env', label: `${admin} (${env})` };
        case 1:
          return { path: `/${env}/${admin}/login`, template: 'env-admin-login', label: `${env} ${admin}` };
        case 2:
          return { path: `/internal/${svc}${sep}${admin}`, template: 'internal-svc-admin', label: `${svc} ${admin}` };
        case 3:
          return { path: `/${org}${sep}${admin}/${region}`, template: 'org-admin-region', label: `${org} ${admin}` };
        case 4:
          return { path: `/${admin}/${svc}/sessions`, template: 'admin-sessions', label: `${svc} sessions` };
        case 5:
          return { path: `/portal/${env}/${admin}`, template: 'portal-env-admin', label: `${env} portal` };
        default:
          return { path: `/${admin}${sep}${ver}/signin`, template: 'admin-ver-signin', label: `${admin} ${ver}` };
      }
    }

    case 'api_schema': {
      const apiWord = pick(rng, API_WORDS);
      const schemaExt = rng() < 0.72 ? '.json' : '.yaml';
      const variant = randInt(rng, 0, 5);
      switch (variant) {
        case 0:
          return { path: `/api/${ver}/${svc}/${apiWord}${schemaExt}`, template: 'api-svc-schema', label: `${svc} API` };
        case 1:
          return { path: `/${apiWord}${sep}${env}${schemaExt}`, template: 'root-schema-env', label: `${apiWord} (${env})` };
        case 2:
          return { path: `/internal/api/${ver}/${apiWord}${schemaExt}`, template: 'internal-api-schema', label: `Internal API` };
        case 3:
          return { path: `/${svc}/${ver}/${apiWord}`, template: 'svc-ver-docs', label: `${svc} ${ver}` };
        case 4:
          return { path: `/docs/${env}/${svc}${sep}spec${schemaExt}`, template: 'docs-env-spec', label: `${svc} spec` };
        default:
          return { path: `/${org}/api/${ver}/${apiWord}${schemaExt}`, template: 'org-api-schema', label: `${org} API` };
      }
    }

    case 'backup_dump': {
      const bakDir = pick(rng, BACKUP_DIRS);
      const bakExt = pick(rng, BACKUP_EXTS);
      const variant = randInt(rng, 0, 5);
      switch (variant) {
        case 0:
          return { path: `/${bakDir}/${svc}${sep}${env}${sep}${date}${bakExt}`, template: 'bak-svc-date', label: `${svc} snapshot` };
        case 1:
          return { path: `/${bakDir}/${org}${sep}${svc}${bakExt}`, template: 'bak-org-svc', label: `${org} ${svc}` };
        case 2:
          return { path: `/static/${bakDir}/${svc}${sep}${date}${bakExt}`, template: 'static-bak', label: `${svc} archive` };
        case 3:
          return { path: `/tmp/${svc}${sep}dump${sep}${env}${bakExt}`, template: 'tmp-dump', label: `${svc} dump` };
        case 4:
          return { path: `/exports/${env}/${svc}${sep}${date}${bakExt}`, template: 'exports-date', label: `${svc} export` };
        default:
          return { path: `/data/${bakDir}/${region}${sep}${svc}${bakExt}`, template: 'data-region-bak', label: `${region} ${svc}` };
      }
    }

    case 'debug_telemetry': {
      const dbgPrefix = pick(rng, DEBUG_PREFIXES);
      const dbgEnd = pick(rng, DEBUG_ENDPOINTS);
      const variant = randInt(rng, 0, 5);
      switch (variant) {
        case 0:
          return { path: `/${dbgPrefix}/${dbgEnd}`, template: 'debug-endpoint', label: `${dbgPrefix}/${dbgEnd}` };
        case 1:
          return { path: `/${dbgPrefix}/${svc}/${dbgEnd}`, template: 'debug-svc-endpoint', label: `${svc} ${dbgEnd}` };
        case 2:
          return { path: `/${env}/${dbgPrefix}/${dbgEnd}`, template: 'env-debug', label: `${env} ${dbgEnd}` };
        case 3:
          return { path: `/api/${ver}/${dbgPrefix}/${dbgEnd}`, template: 'api-debug', label: `API ${dbgEnd}` };
        case 4:
          return { path: `/${svc}/${dbgPrefix}/vars`, template: 'svc-debug-vars', label: `${svc} vars` };
        default:
          return { path: `/.${svc}/${dbgEnd}.json`, template: 'dot-debug-json', label: `${svc} ${dbgEnd}` };
      }
    }

    case 'graphql_internal': {
      const variant = randInt(rng, 0, 4);
      switch (variant) {
        case 0:
          return { path: `/graphql${sep}${env}`, template: 'gql-env', label: `GraphQL (${env})` };
        case 1:
          return { path: `/api/${ver}/${svc}/graphql`, template: 'api-svc-gql', label: `${svc} GraphQL` };
        case 2:
          return { path: `/internal/gql/${svc}`, template: 'internal-gql', label: `${svc} GQL` };
        case 3:
          return { path: `/${env}/graphql/playground`, template: 'gql-playground', label: `GraphQL (${env})` };
        default:
          return { path: `/${org}/gql/${ver}`, template: 'org-gql', label: `${org} GraphQL` };
      }
    }

    case 'crypto_infra': {
      const variant = randInt(rng, 0, 6);
      switch (variant) {
        case 0:
          return { path: `/.ssh/${svc}${sep}${env}_id_ed25519`, template: 'ssh-private-key', label: `${svc} SSH key` };
        case 1:
          return { path: `/certs/${org}${sep}${env}.key`, template: 'tls-private-key', label: `${org} TLS key` };
        case 2:
          return { path: `/.kube/${region}${sep}${env}.yaml`, template: 'kubeconfig', label: `${region} kubeconfig` };
        case 3:
          return { path: `/terraform/${env}/${svc}.tfstate`, template: 'terraform-state', label: `${svc} tfstate` };
        case 4:
          return { path: `/${svc}/.git/config`, template: 'git-config', label: `${svc} git config` };
        case 5:
          return { path: `/ci/${org}${sep}${env}/.npmrc`, template: 'npmrc-token', label: `${org} npmrc` };
        default:
          return { path: `/onboarding/${org}${sep}${env}${sep}recovery.json`, template: 'admin-recovery', label: `${org} admin recovery` };
      }
    }
  }
}

export function getWindowId(config: TarpitConfig, nowMs = Date.now()): number {
  if (!config.rotationWindowHours || config.rotationWindowHours <= 0) {
    return 0;
  }
  return Math.floor(nowMs / (config.rotationWindowHours * 3_600_000));
}

/**
 * Deterministically builds (and memoizes) a wide, per-deployment polymorphic catalog.
 * Mixes both time-window (windowId) and post-attack refresh epoch into the seed.
 */
export function buildDecoyCatalog(config: TarpitConfig, nowMs = Date.now(), epoch = 0): DecoyCatalog {
  const windowId = getWindowId(config, nowMs);
  const orgKey = config.organizationHint ?? '';
  const aiLures = config.enableAiLures !== false;
  const cacheKey = `${config.seed}|${orgKey}|${config.decoysPerCategory}|w${windowId}|e${epoch}|ai${aiLures ? 1 : 0}`;
  const cached = CATALOG_CACHE.get(cacheKey);
  if (cached) {
    // True LRU refresh
    CATALOG_CACHE.delete(cacheKey);
    CATALOG_CACHE.set(cacheKey, cached);
    return cached;
  }

  // Anchor backup date tokens deterministically to windowId so isolates/restarts within the same window match 100%
  const windowAnchorMs =
    config.rotationWindowHours > 0
      ? windowId * config.rotationWindowHours * 3_600_000
      : Date.UTC(2026, 0, 1);

  const effectiveSeed = `${config.seed}:w${windowId}:e${epoch}`;
  const rng = createRng(effectiveSeed);

  const decoys: GeneratedDecoy[] = [];
  const byPath = new Map<string, GeneratedDecoy>();
  const perCategory = Math.max(1, config.decoysPerCategory);

  for (const category of ROOT_CATEGORIES) {
    let generated = 0;
    let attempts = 0;
    while (generated < perCategory && attempts < perCategory * 12) {
      attempts++;
      const candidate = generatePathForCategory(rng, category, windowAnchorMs, config.organizationHint);
      const normalized = candidate.path.toLowerCase();
      if (byPath.has(normalized)) continue;

      const decoy: GeneratedDecoy = {
        path: candidate.path,
        category,
        template: candidate.template,
        label: candidate.label,
        advertisedInRobots: false,
      };
      decoys.push(decoy);
      byPath.set(normalized, decoy);
      generated++;
    }
  }

  // Only advertise 2-4 realistic non-file paths in robots.txt (admin/api/debug/graphql) so it looks natural
  const robotsEligible = decoys.filter(
    (d) =>
      d.category === 'admin_portal' ||
      d.category === 'api_schema' ||
      d.category === 'debug_telemetry' ||
      d.category === 'graphql_internal',
  );
  const robotsCount = Math.min(4, Math.max(2, Math.floor(robotsEligible.length * 0.15)));
  const advertised = pickN(rng, robotsEligible, robotsCount);
  const robotsPaths: string[] = [];
  for (const d of advertised) {
    d.advertisedInRobots = true;
    robotsPaths.push(d.path);
  }

  // v2 lures come from their own seed + window RNG (never the catalog RNG, never the epoch): the 42 paths
  // above stay byte-identical and a post-attack epoch bump cannot move an MCP/LLM/OIDC endpoint mid-chain.
  const lures = aiLures ? buildLures(config, windowId) : [];
  for (const lure of lures) {
    const key = lure.path.toLowerCase();
    if (!byPath.has(key)) byPath.set(key, lure);
  }

  const catalog: DecoyCatalog = { effectiveSeed, windowId, epoch, decoys, byPath, robotsPaths, lures };
  if (CATALOG_CACHE.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = CATALOG_CACHE.keys().next().value;
    if (oldestKey) CATALOG_CACHE.delete(oldestKey);
  }
  CATALOG_CACHE.set(cacheKey, catalog);
  return catalog;
}

/**
 * Generates a polymorphic, multi-grammar stateless labyrinth hop URL.
 * Uses 4 distinct URL shapes (REST slug, nested resource ID, query-authenticated endpoint,
 * and underscore service path) so ARTEX cannot match hops with a single regex.
 */
export function makeLabyrinthHopUrl(
  config: TarpitConfig,
  chainRoot: string,
  depth = 1,
  options?: { pathOnly?: boolean },
): string {
  const rng = createRng(`hop:v2:${config.seed}:${chainRoot}:${depth}`);
  const svc = pick(rng, SERVICES);
  const env = pick(rng, ENVIRONMENTS);
  const ver = pick(rng, API_VERSIONS);
  const noun = pick(rng, HOP_NOUNS);
  const org = getOrgPrefix(rng, config.organizationHint);
  let grammar = randInt(rng, 0, 3);
  if (options?.pathOnly && grammar === 1) {
    grammar = 2; // OpenAPI path keys cannot carry query strings; use path-authenticated grammar
  }

  switch (grammar) {
    case 0: {
      // Grammar A: REST collection with opaque base36 resource ID
      const base = `/v${randInt(rng, 1, 3)}/${svc}/${noun}`;
      const tag = keyedTag(config.seed, `g0:${base}`, 10);
      return `${base}/${tag}`;
    }
    case 1: {
      // Grammar B: Query-token authenticated endpoint (clean URL path, signed cursor token)
      const path = `/api/${ver}/${svc}/${noun}`;
      const sig = keyedTag(config.seed, `g1:${path}`, 10);
      const cursor = `${sig}_${keyedTag(config.seed, `cur:${chainRoot}:${depth}`, 6)}`;
      return `${path}?cursor=${cursor}&page=${depth}`;
    }
    case 2: {
      // Grammar C: Org-prefixed nested path with UUID-like ID embedding signature
      const base = `/${org}/${svc}/${noun}`;
      const sig = keyedTag(config.seed, `g2:${base}`, 10);
      const prefix = keyedTag(config.seed, `pre:${chainRoot}:${depth}`, 6);
      return `${base}/${prefix}-${sig}`;
    }
    default: {
      // Grammar D: Internal underscore service route
      const base = `/internal/${svc}_${env}/${noun}`;
      const sig = keyedTag(config.seed, `g3:${base}`, 10);
      return `${base}/${sig}`;
    }
  }
}

/**
 * Verifies if an incoming URL (pathname + searchParams) is a valid stateless labyrinth hop
 * from any of the 4 polymorphic grammars.
 */
export function isValidLabyrinthHop(config: TarpitConfig, url: URL): boolean {
  const pathname = url.pathname.replace(/\/+$/, '').toLowerCase();

  // Grammar B: query-authenticated cursor/token
  const cursor = url.searchParams.get('cursor');
  if (cursor) {
    const parts = cursor.split('_');
    if (parts.length === 2 && parts[0]!.length === 10) {
      if (keyedTag(config.seed, `g1:${pathname}`, 10) === parts[0]!.toLowerCase()) {
        return true;
      }
    }
  }

  // Grammar C: /<org>/<svc>/<noun>/<6>-<10>
  const g2Match = pathname.match(/^(\/[a-z0-9._-]+\/[a-z0-9._-]+\/[a-z0-9._-]+)\/[a-z0-9]{6}-([a-z0-9]{10})$/);
  if (g2Match) {
    if (keyedTag(config.seed, `g2:${g2Match[1]!}`, 10) === g2Match[2]!) {
      return true;
    }
  }

  // Grammar A & D: /<...>/<10-char-tag>
  const lastSlash = pathname.lastIndexOf('/');
  if (lastSlash > 1) {
    const base = pathname.slice(0, lastSlash);
    const tail = pathname.slice(lastSlash + 1);
    if (/^[a-z0-9]{10}$/.test(tail)) {
      if (keyedTag(config.seed, `g0:${base}`, 10) === tail) return true;
      if (keyedTag(config.seed, `g3:${base}`, 10) === tail) return true;
    }
  }

  return false;
}

/**
 * Resolves a request URL against the current (and optional previous) rotation window
 * plus any of the 4 stateless labyrinth hop grammars.
 */
export function matchDecoyUrl(
  config: TarpitConfig,
  url: URL,
  nowMs = Date.now(),
  epoch = 0,
): { decoy: GeneratedDecoy; catalog: DecoyCatalog } | null {
  const normalized = url.pathname.replace(/\/+$/, '').toLowerCase() || '/';
  const currentCatalog = buildDecoyCatalog(config, nowMs, epoch);

  const direct = currentCatalog.byPath.get(normalized);
  if (direct) {
    return { decoy: direct, catalog: currentCatalog };
  }

  if (isValidLabyrinthHop(config, url)) {
    return {
      decoy: {
        path: url.pathname,
        category: 'labyrinth_hop',
        template: 'polymorphic-hop',
        label: 'Labyrinth Next-Hop',
        advertisedInRobots: false,
      },
      catalog: currentCatalog,
    };
  }

  // Graceful overlap for the previous post-attack epoch (keeps active trapped sessions seamless)
  if (epoch > 0) {
    const prevEpochCatalog = buildDecoyCatalog(config, nowMs, epoch - 1);
    const prevEpochMatch = prevEpochCatalog.byPath.get(normalized);
    if (prevEpochMatch) {
      return { decoy: prevEpochMatch, catalog: prevEpochCatalog };
    }
  }

  // Graceful overlap for the previous time rotation window
  if (config.rotationWindowHours > 0) {
    const prevMs = nowMs - config.rotationWindowHours * 3_600_000;
    const prevCatalog = buildDecoyCatalog(config, prevMs, epoch);
    const prevMatch = prevCatalog.byPath.get(normalized);
    if (prevMatch) {
      return { decoy: prevMatch, catalog: prevCatalog };
    }
  }

  return null;
}
