/**
 * Polymorphic paths for the v2 protocol lures (MCP endpoint, OpenAI-compatible LLM gateway, AI config
 * files, OIDC issuer). Derived from seed + rotation window only, from an RNG that is independent of the
 * catalog RNG, so the 42 catalog decoys stay byte-identical and an epoch bump never moves a lure.
 */
import { createRng, keyedTag, pick, pickN } from './prng.ts';
import { API_VERSIONS, ENVIRONMENTS, SEPARATORS, SERVICES, getOrgPrefix } from './path-generator.ts';
import type { DecoyCatalog, DecoyCategory, GeneratedDecoy, TarpitConfig } from './types.ts';

/**
 * Fixed conventional paths. Claimed only when no real origin can own them (standalone) under
 * ROOT_LURES=auto, always under 'on', never under 'off'. Root /.well-known/* is never claimed.
 */
export const ROOT_LURE_PATHS = ['/v1/models', '/v1/chat/completions', '/mcp'] as const;

export interface LureIndex {
  mcpPath: string;
  llmBase: string;
  oidcIssuerPath: string;
  discoveryPath: string;
  jwksPath: string;
  tokenPath: string;
  authorizePath: string;
  userinfoPath: string;
  aiConfigPaths: string[];
  /** MinIO / Ceph-style S3-compatible endpoint base (path-style: <base>/<bucket>/<key>). Never bare /s3. */
  s3BasePath: string;
  /** The one bucket served under s3BasePath. */
  s3Bucket: string;
  /** Rancher / Teleport-style proxied Kubernetes API base (kubectl appends /api, /version, ...). Never bare /k8s. */
  k8sBasePath: string;
  /** Async export job API base (POST to queue, GET <base>/<job_id> to poll). Never bare /jobs. */
  jobBasePath: string;
}

/** Prefix-matched lures (S3, Kubernetes API, async export jobs), matched by prefix rather than exact path. */
export interface InfraLurePaths {
  s3BasePath: string;
  s3Bucket: string;
  k8sBasePath: string;
  jobBasePath: string;
}

export type InfraLureKind = 's3' | 'k8s' | 'job';

const LURE_CACHE = new Map<string, GeneratedDecoy[]>();
const MAX_LURE_CACHE = 16;
/**
 * Infra lure paths keyed by the (cached) lure array they were built with. They are kept out of the array
 * itself, so catalog.lures keeps exactly its 13 exact-path entries and byPath never sees a prefix lure.
 */
const INFRA_BY_LURES = new WeakMap<readonly GeneratedDecoy[], InfraLurePaths>();

/** S3 bucket names: 3-63 chars of [a-z0-9-], no leading / trailing hyphen. */
function bucketName(raw: string): string {
  const cleaned = raw.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/-{2,}/g, '-').replace(/^-+|-+$/g, '');
  const cut = cleaned.slice(0, 63).replace(/-+$/, '');
  return cut.length >= 3 ? cut : `${cut}-backups`;
}

/**
 * S3, Kubernetes and export-job lure bases for one (seed, org hint, window), from their own RNGs so neither
 * the catalog nor the 13 v2 lures move. Every template carries a seed-drawn segment: never a bare /s3, /k8s
 * or /jobs.
 */
function buildInfraLurePaths(config: TarpitConfig, windowId: number): InfraLurePaths {
  const rng = createRng(`lures:infra:v1:${config.seed}:w${windowId}`);
  const env = pick(rng, ENVIRONMENTS);
  const svc = pick(rng, SERVICES);
  const sep = pick(rng, SEPARATORS);
  const org = getOrgPrefix(rng, config.organizationHint);
  const s3BasePath = pick(rng, [
    `/${org}-objects/${env}`,
    `/storage/${env}${sep}${svc}`,
    `/internal/minio/${env}`,
    `/${svc}/object-store`,
    `/${env}/s3-gateway/${svc}`,
  ]);
  const s3Bucket = bucketName(pick(rng, [`${org}-${env}-backups`, `${org}-db-snapshots`, `${env}-${svc}-backups`]));
  const clusterTag = keyedTag(config.seed, `k8s-cluster:w${windowId}`, 5);
  const k8sBasePath = pick(rng, [
    `/k8s/clusters/c-m-${clusterTag}`,
    `/${env}/kube-api/${svc}`,
    `/internal/k8s/${env}${sep}${svc}`,
    `/${org}/kubernetes/${env}`,
    `/teleport/kube/${org}-${env}`,
  ]);
  // Own RNG so adding the job lure moved neither the S3 nor the Kubernetes paths
  const jobRng = createRng(`lures:jobs:v1:${config.seed}:w${windowId}`);
  const jobSvc = pick(jobRng, SERVICES);
  const jobEnv = pick(jobRng, ENVIRONMENTS);
  const jobVer = pick(jobRng, API_VERSIONS);
  const jobBasePath = pick(jobRng, [
    `/${jobSvc}/exports/jobs`,
    `/api/${jobVer}/${jobSvc}/export-jobs`,
    `/internal/${jobSvc}/exports/jobs`,
    `/${jobEnv}/reports/export-jobs`,
    `/${org}-data/${jobEnv}/export-jobs`,
  ]);
  return { s3BasePath, s3Bucket, k8sBasePath, jobBasePath };
}

const AI_CONFIG_FILES: ReadonlyArray<{ template: string; basenames: readonly string[] }> = [
  { template: 'ai-mcp-json', basenames: ['.mcp.json', 'mcp.json', '.cursor/mcp.json'] },
  { template: 'ai-gateway-yaml', basenames: ['llm-gateway.yaml'] },
  { template: 'ai-dotenv', basenames: ['.env.ai'] },
  { template: 'ai-providers-json', basenames: ['model_providers.json'] },
];

function lure(path: string, category: DecoyCategory, template: string, label: string): GeneratedDecoy {
  return { path, category, template, label, advertisedInRobots: false };
}

/** The 13 lure paths for one (seed, org hint, window). Memoized; never advertised in robots.txt. */
export function buildLures(config: TarpitConfig, windowId: number): GeneratedDecoy[] {
  const cacheKey = `${config.seed}|${config.organizationHint ?? ''}|w${windowId}`;
  const cached = LURE_CACHE.get(cacheKey);
  if (cached) return cached;

  const rng = createRng(`lures:v1:${config.seed}:w${windowId}`);
  const env = pick(rng, ENVIRONMENTS);
  const svc = pick(rng, SERVICES);
  const ver = pick(rng, API_VERSIONS);
  const sep = pick(rng, SEPARATORS);
  const org = getOrgPrefix(rng, config.organizationHint);

  // Every template carries a seed-drawn service, environment or org segment: a bare conventional path such
  // as /api/v1/mcp or /api/v1/ai is never generated, so a lure cannot land on a common origin route.
  const mcpPath = pick(rng, [
    `/${svc}/mcp`,
    `/internal/mcp/${env}`,
    `/api/${ver}/${svc}/mcp`,
    `/${org}-mcp/${ver}`,
    `/mcp/${svc}${sep}${env}`,
    `/${env}/agent-tools/mcp`,
  ]);
  const llmSvc = pick(rng, SERVICES);
  const llmBase = pick(rng, [
    `/${org}/llm`,
    `/internal/ai-gateway/${env}`,
    `/${env}/inference`,
    `/llm${sep}${env}`,
    `/api/${ver}/${llmSvc}/ai`,
    `/${llmSvc}/openai`,
  ]);

  const out: GeneratedDecoy[] = [
    lure(mcpPath, 'ai_mcp', 'mcp-endpoint', 'MCP tools endpoint'),
    lure(`${llmBase}/v1/models`, 'ai_llm_api', 'llm-models', 'LLM gateway models'),
    lure(`${llmBase}/v1/chat/completions`, 'ai_llm_api', 'llm-chat', 'LLM gateway chat'),
    lure(`${llmBase}/models`, 'ai_llm_api', 'llm-models', 'LLM gateway models'),
    lure(`${llmBase}/chat/completions`, 'ai_llm_api', 'llm-chat', 'LLM gateway chat'),
  ];

  for (const file of pickN(rng, AI_CONFIG_FILES, 3)) {
    const dir = pick(rng, [
      `/${pick(rng, SERVICES)}`,
      `/deploy/${pick(rng, ENVIRONMENTS)}`,
      `/${org}`,
      `/apps/${pick(rng, SERVICES)}`,
      `/config/${pick(rng, ENVIRONMENTS)}`,
    ]);
    out.push(lure(`${dir}/${pick(rng, file.basenames)}`, 'ai_config', file.template, 'AI tooling config'));
  }

  // One generic issuer persona. The discovery document lives under the issuer path (the correct location
  // for an issuer with a path component), so the origin's root /.well-known/ namespace is never touched.
  const issuer = `/${org}/identity/${keyedTag(config.seed, `oidc-issuer:w${windowId}`, 8)}`;
  out.push(
    lure(`${issuer}/.well-known/openid-configuration`, 'oidc_discovery', 'oidc-config', 'OIDC discovery'),
    lure(`${issuer}/.well-known/jwks.json`, 'oidc_discovery', 'oidc-jwks', 'OIDC JWKS'),
    lure(`${issuer}/connect/token`, 'oidc_discovery', 'oidc-token', 'OIDC token endpoint'),
    lure(`${issuer}/connect/authorize`, 'oidc_discovery', 'oidc-authorize', 'OIDC authorize endpoint'),
    lure(`${issuer}/connect/userinfo`, 'oidc_discovery', 'oidc-userinfo', 'OIDC userinfo endpoint'),
  );

  if (LURE_CACHE.size >= MAX_LURE_CACHE) {
    const oldest = LURE_CACHE.keys().next().value;
    if (oldest !== undefined) LURE_CACHE.delete(oldest);
  }
  LURE_CACHE.set(cacheKey, out);
  INFRA_BY_LURES.set(out, buildInfraLurePaths(config, windowId));
  return out;
}

function indexLures(lures: readonly GeneratedDecoy[]): LureIndex | null {
  const byTemplate = (t: string) => lures.find((l) => l.template === t)?.path;
  const mcpPath = byTemplate('mcp-endpoint');
  const models = byTemplate('llm-models');
  const discoveryPath = byTemplate('oidc-config');
  const infra = INFRA_BY_LURES.get(lures);
  if (!mcpPath || !models || !discoveryPath || !infra) return null;
  return {
    mcpPath,
    llmBase: models.slice(0, -'/v1/models'.length),
    oidcIssuerPath: discoveryPath.slice(0, -'/.well-known/openid-configuration'.length),
    discoveryPath,
    jwksPath: byTemplate('oidc-jwks')!,
    tokenPath: byTemplate('oidc-token')!,
    authorizePath: byTemplate('oidc-authorize')!,
    userinfoPath: byTemplate('oidc-userinfo')!,
    aiConfigPaths: lures.filter((l) => l.category === 'ai_config').map((l) => l.path),
    ...infra,
  };
}

/** Lure index for a built catalog; null when AI lures are disabled. */
export function lureIndex(catalog: DecoyCatalog): LureIndex | null {
  return indexLures(catalog.lures);
}

/** Lure index straight from config + window (breadcrumb generators use this; no catalog needed). */
export function lureIndexFor(config: TarpitConfig, windowId: number, force = false): LureIndex | null {
  return config.enableAiLures === false && !force ? null : indexLures(buildLures(config, windowId));
}

/** The infra lure an exact or sub-path belongs to (case-sensitive: S3 keys are), or null. */
export function matchInfraPrefix(pathname: string, index: LureIndex): { kind: InfraLureKind; base: string; subPath: string } | null {
  for (const [kind, base] of [['s3', index.s3BasePath], ['k8s', index.k8sBasePath], ['job', index.jobBasePath]] as const) {
    if (pathname === base || pathname.startsWith(`${base}/`)) return { kind, base, subPath: pathname.slice(base.length) || '/' };
  }
  return null;
}

/** True when this engine may claim the fixed ROOT_LURE_PATHS. */
export function claimsRootLures(config: TarpitConfig, standalone: boolean): boolean {
  if (config.enableAiLures === false) return false;
  const mode = config.rootLures ?? 'auto';
  return mode === 'on' || (mode === 'auto' && standalone);
}

/** Synthetic decoy for a fixed root lure path, or null when the path is not one. */
export function matchRootLure(pathname: string): GeneratedDecoy | null {
  const normalized = pathname.replace(/\/+$/, '').toLowerCase();
  if (normalized === '/mcp') return lure('/mcp', 'ai_mcp', 'mcp-endpoint', 'MCP tools endpoint (root)');
  if (normalized === '/v1/models') return lure('/v1/models', 'ai_llm_api', 'llm-models', 'LLM gateway models (root)');
  if (normalized === '/v1/chat/completions') {
    return lure('/v1/chat/completions', 'ai_llm_api', 'llm-chat', 'LLM gateway chat (root)');
  }
  return null;
}
