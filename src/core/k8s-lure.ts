/**
 * Tripwire-depth Kubernetes API lure (v1.2.0 Phase 4, E1): a Rancher / Teleport-style proxied kube-apiserver
 * under a seed-drawn base path (LureIndex.k8sBasePath), advertised by the .kube/config decoy together with a
 * service-account bearer token.
 *
 * kubectl's own first calls are answered exactly like a real apiserver: /version anonymously, /api and
 * /apis (discovery) only with a credential, everything else as a Status object. A credential TokenMire
 * issued (the stateless service-account token below, an ES256 login JWT, or any registered canary) unlocks
 * namespaces and secrets; listing or reading secrets is CRITICAL.
 */
import { constantTimeEqual } from './hmac-canaries.ts';
import { createRng, pick, randInt } from './prng.ts';
import type { HmacAkiaPoolEntry } from './hmac-canaries.ts';
import type { TarpitConfig } from './types.ts';

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const K8S_VERSIONS = [
  { minor: '29', patch: '29.10', go: 'go1.22.8' },
  { minor: '30', patch: '30.6', go: 'go1.22.8' },
  { minor: '31', patch: '31.2', go: 'go1.22.9' },
] as const;
const NAMESPACE_RE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const SECRET_NAME_RE = /^[a-z0-9]([-.a-z0-9]{0,251}[a-z0-9])?$/;

function b64urlJson(value: unknown): string {
  return btoa(JSON.stringify(value)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function randB64url(rng: () => number, len: number): string {
  let out = '';
  for (let i = 0; i < len; i++) out += B64URL[Math.floor(rng() * 64)];
  return out;
}

function uuidFrom(rng: () => number): string {
  const h = Array.from({ length: 32 }, () => '0123456789abcdef'[Math.floor(rng() * 16)]).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

function randomUuid(): string {
  return crypto.randomUUID();
}

/** Start of a rotation window (anchors token iat / object timestamps so a window's output is byte-stable). */
export function k8sWindowStartMs(config: TarpitConfig, windowId: number): number {
  return config.rotationWindowHours > 0 ? windowId * config.rotationWindowHours * 3_600_000 : Date.UTC(2026, 0, 1);
}

/** Seed + window drawn service account the token (and every 403 message) names. */
export interface K8sServiceAccountIdentity {
  namespace: string;
  name: string;
  /** system:serviceaccount:<namespace>:<name> */
  subject: string;
}

/** Draws the identity in the token RNG's exact order, so the token and the identity always agree. */
function drawIdentity(rng: () => number, config: TarpitConfig, windowId: number): K8sServiceAccountIdentity & { iat: number } {
  const iat = Math.floor(k8sWindowStartMs(config, windowId) / 1000) - randInt(rng, 3, 40) * 86_400;
  const namespace = pick(rng, ['ci', 'gitlab-runner', 'argocd', 'deploy']);
  const name = pick(rng, ['ci-deployer', 'release-bot', 'cluster-admin-sa', 'pipeline']);
  return { iat, namespace, name, subject: `system:serviceaccount:${namespace}:${name}` };
}

/** The service account behind k8sServiceAccountToken(config, windowId). */
export function k8sServiceAccountIdentity(config: TarpitConfig, windowId: number): K8sServiceAccountIdentity {
  const { namespace, name, subject } = drawIdentity(createRng(`k8s-sa:v1:${config.seed}:w${windowId}`), config, windowId);
  return { namespace, name, subject };
}

/** Last base64url character of a 256-byte value: its low 4 bits are padding and must be zero (A, Q, g, w). */
const CANONICAL_LAST_B64URL = 'AQgw';

const TOKEN_CACHE = new Map<string, string>();
const MAX_TOKEN_CACHE = 64;

/**
 * Stateless, seed + window derived service-account token: the RS256 JWT shape a kube-apiserver mints for a
 * legacy service-account secret. Recognised by recomputing it (no KV, no registry), so any isolate accepts
 * it. It never verifies anywhere else: there is no public key behind the kid. Memoized per (seed, window).
 */
export function k8sServiceAccountToken(config: TarpitConfig, windowId: number): string {
  const cacheKey = `${config.seed}|${config.rotationWindowHours}|w${windowId}`;
  const cached = TOKEN_CACHE.get(cacheKey);
  if (cached) return cached;
  const rng = createRng(`k8s-sa:v1:${config.seed}:w${windowId}`);
  const { iat, namespace, name, subject } = drawIdentity(rng, config, windowId);
  const header = b64urlJson({ alg: 'RS256', kid: randB64url(rng, 43) });
  const payload = b64urlJson({
    iss: 'kubernetes/serviceaccount',
    'kubernetes.io/serviceaccount/namespace': namespace,
    'kubernetes.io/serviceaccount/secret.name': `${name}-token-${randB64url(rng, 5).toLowerCase().replace(/[-_]/g, 'x')}`,
    'kubernetes.io/serviceaccount/service-account.name': name,
    'kubernetes.io/serviceaccount/service-account.uid': uuidFrom(rng),
    sub: subject,
    iat,
  });
  // 2048-bit RSA signature: 256 bytes, 342 base64url characters, the last one canonical (zero padding bits)
  const signature = randB64url(rng, 341) + CANONICAL_LAST_B64URL[Math.floor(rng() * 4)]!;
  const token = `${header}.${payload}.${signature}`;
  if (TOKEN_CACHE.size >= MAX_TOKEN_CACHE) {
    const oldest = TOKEN_CACHE.keys().next().value;
    if (oldest !== undefined) TOKEN_CACHE.delete(oldest);
  }
  TOKEN_CACHE.set(cacheKey, token);
  return token;
}

/** Cheap shape gate run before any recomputation: a JWT-shaped value of the service-account token's width. */
export function isK8sServiceAccountTokenShape(token: string): boolean {
  return token.length >= 400 && token.length <= 2048 && token.startsWith('eyJ');
}

/** True when `token` is the service-account token of one of `windows` (constant-time per comparison). */
export function isK8sServiceAccountToken(config: TarpitConfig, windows: readonly number[], token: string): boolean {
  return verifyK8sServiceAccountToken(config, windows, token) !== null;
}

/**
 * Stateless verification: the window whose service-account token `token` is, or null. Zero KV, no registry;
 * every window is compared (constant-time each) so the timing does not reveal which one matched.
 */
export function verifyK8sServiceAccountToken(config: TarpitConfig, windows: readonly number[], token: string): { windowId: number } | null {
  if (!isK8sServiceAccountTokenShape(token)) return null;
  let match: number | null = null;
  for (const w of windows) if (constantTimeEqual(k8sServiceAccountToken(config, w), token) && match === null) match = w;
  return match === null ? null : { windowId: match };
}

export type K8sAction =
  | 'version'
  | 'discovery'
  | 'namespaces_list'
  /** An empty core list (pods, configmaps, services, serviceaccounts) of a namespace. */
  | 'resource_list'
  | 'secrets_list'
  | 'secret_get'
  | 'unauthorized'
  | 'forbidden'
  | 'not_found';

export interface K8sLureResponse {
  status: number;
  contentType: string;
  headers: Record<string, string>;
  body: string;
  action: K8sAction;
  /** Set when secrets were read with a credential we issued: the hit is CRITICAL on its own. */
  triggerReason?: 'k8s_secrets_accessed_in_tarpit';
}

function apiHeaders(): Record<string, string> {
  return {
    'Audit-Id': randomUuid(),
    'Cache-Control': 'no-cache, private',
    'X-Kubernetes-Pf-Flowschema-Uid': randomUuid(),
    'X-Kubernetes-Pf-Prioritylevel-Uid': randomUuid(),
  };
}

function json(status: number, value: unknown, action: K8sAction, extra: Partial<K8sLureResponse> = {}): K8sLureResponse {
  return { status, contentType: 'application/json', headers: apiHeaders(), body: JSON.stringify(value), action, ...extra };
}

function status(code: number, reason: string, message: string, action: K8sAction, details?: Record<string, string>): K8sLureResponse {
  return json(
    code,
    { kind: 'Status', apiVersion: 'v1', metadata: {}, status: 'Failure', message, reason, ...(details ? { details } : {}), code },
    action,
  );
}

const NOT_FOUND_MESSAGE = 'the server could not find the requested resource';

function b64(text: string): string {
  return btoa(text);
}

/** Namespaces of the decoy cluster (seed + window derived). */
function namespacesFor(rng: () => number, org: string): string[] {
  return ['default', 'kube-system', 'kube-public', 'kube-node-lease', 'prod', 'staging', `${org}-ci`, pick(rng, ['monitoring', 'ingress-nginx', 'cert-manager'])];
}

interface DecoySecret {
  name: string;
  type: string;
  data: Record<string, string>;
}

/** Decoy secrets of one namespace. AWS keys come from the window's HMAC pool, so replaying them fires too. */
function secretsFor(rng: () => number, ns: string, org: string, pool: ReadonlyArray<HmacAkiaPoolEntry>): DecoySecret[] {
  const pass = randB64url(rng, 28).replace(/[-_]/g, 'q');
  const pair = pool.length > 0 ? pool[randInt(rng, 0, pool.length - 1)]! : undefined;
  const registry = `registry.${org}.internal`;
  const secrets: DecoySecret[] = [
    {
      name: `${org}-db-credentials`,
      type: 'Opaque',
      data: {
        DB_HOST: b64(`${org}-${ns}-db.cluster-${randB64url(rng, 12).toLowerCase().replace(/[-_]/g, 'x')}.us-east-1.rds.amazonaws.com`),
        DB_USER: b64('app_rw'),
        DB_PASSWORD: b64(pass),
      },
    },
    {
      name: 'registry-pull-secret',
      type: 'kubernetes.io/dockerconfigjson',
      data: { '.dockerconfigjson': b64(JSON.stringify({ auths: { [registry]: { auth: b64(`robot$ci:${randB64url(rng, 32)}`) } } })) },
    },
  ];
  if (pair) {
    secrets.push({
      name: 'backup-s3-credentials',
      type: 'Opaque',
      data: { AWS_ACCESS_KEY_ID: b64(pair.accessKeyId), AWS_SECRET_ACCESS_KEY: b64(pair.secretAccessKey) },
    });
  }
  return secrets;
}

/** Object metadata keyed on (seed, window, namespace, name): a list entry and a single GET always agree. */
function objectMeta(config: TarpitConfig, windowId: number, ns: string, name: string) {
  const rng = createRng(`k8s-meta:v1:${config.seed}:w${windowId}:${ns}:${name}`);
  return { uid: uuidFrom(rng), resourceVersion: String(randInt(rng, 100_000, 9_999_999)) };
}

function secretObject(config: TarpitConfig, windowId: number, s: DecoySecret, ns: string, createdAt: string) {
  return {
    metadata: { name: s.name, namespace: ns, ...objectMeta(config, windowId, ns, s.name), creationTimestamp: createdAt },
    data: s.data,
    type: s.type,
  };
}

interface ApiResource {
  name: string;
  singularName: string;
  namespaced: boolean;
  kind: string;
  verbs: string[];
  shortNames?: string[];
}

const RW_VERBS = ['create', 'delete', 'deletecollection', 'get', 'list', 'patch', 'update', 'watch'];

function res(name: string, kind: string, namespaced: boolean, shortNames?: string[]): ApiResource {
  return { name, singularName: kind.toLowerCase(), namespaced, kind, verbs: RW_VERBS, ...(shortNames ? { shortNames } : {}) };
}

/** Legacy discovery documents (kubectl's memcached discovery fetches every group version listed in /apis). */
const API_RESOURCES: Readonly<Record<string, readonly ApiResource[]>> = {
  v1: [
    res('configmaps', 'ConfigMap', true, ['cm']),
    res('namespaces', 'Namespace', false, ['ns']),
    res('pods', 'Pod', true, ['po']),
    res('secrets', 'Secret', true),
    res('serviceaccounts', 'ServiceAccount', true, ['sa']),
    res('services', 'Service', true, ['svc']),
  ],
  'apps/v1': [
    res('daemonsets', 'DaemonSet', true, ['ds']),
    res('deployments', 'Deployment', true, ['deploy']),
    res('replicasets', 'ReplicaSet', true, ['rs']),
    res('statefulsets', 'StatefulSet', true, ['sts']),
  ],
  'batch/v1': [res('cronjobs', 'CronJob', true, ['cj']), res('jobs', 'Job', true)],
  'networking.k8s.io/v1': [res('ingresses', 'Ingress', true, ['ing']), res('networkpolicies', 'NetworkPolicy', true, ['netpol'])],
  'rbac.authorization.k8s.io/v1': [
    res('clusterrolebindings', 'ClusterRoleBinding', false),
    res('clusterroles', 'ClusterRole', false),
    res('rolebindings', 'RoleBinding', true),
    res('roles', 'Role', true),
  ],
  'autoscaling/v2': [res('horizontalpodautoscalers', 'HorizontalPodAutoscaler', true, ['hpa'])],
  'autoscaling/v1': [res('horizontalpodautoscalers', 'HorizontalPodAutoscaler', true, ['hpa'])],
  'cert-manager.io/v1': [
    res('certificates', 'Certificate', true, ['cert', 'certs']),
    res('clusterissuers', 'ClusterIssuer', false),
    res('issuers', 'Issuer', true),
  ],
};

/** Core resources listed per namespace: secrets carry decoys, the rest list empty (as on a quiet namespace). */
const EMPTY_NAMESPACED_LISTS: Readonly<Record<string, string>> = {
  configmaps: 'ConfigMapList',
  pods: 'PodList',
  serviceaccounts: 'ServiceAccountList',
  services: 'ServiceList',
};

const VERB_BY_METHOD: Readonly<Record<string, string>> = { POST: 'create', PUT: 'update', PATCH: 'patch', DELETE: 'delete' };

/** apiserver RBAC denial text for the request (resource form, or the non-resource URL form). */
function forbiddenMessage(subject: string, method: string, segs: readonly string[], path: string): string {
  if (segs[0] === 'api' && segs[1] === 'v1' && segs.length >= 3) {
    const verb = VERB_BY_METHOD[method] ?? method.toLowerCase();
    if (segs[2] === 'namespaces' && segs.length >= 5) {
      const resource = segs[4]!.slice(0, 63);
      const name = segs[5] ? `${resource} "${segs[5].slice(0, 253)}"` : resource;
      return `${name} is forbidden: User "${subject}" cannot ${verb} resource "${resource}" in API group "" in the namespace "${segs[3]!.slice(0, 63)}"`;
    }
    const resource = segs[2]!.slice(0, 63);
    const name = segs[3] ? `${resource} "${segs[3].slice(0, 253)}"` : resource;
    return `${name} is forbidden: User "${subject}" cannot ${verb} resource "${resource}" in API group "" at the cluster scope`;
  }
  return `forbidden: User "${subject}" cannot ${method.toLowerCase()} path "${path.slice(0, 256)}"`;
}

/**
 * Answers one request under the Kubernetes base path. `authenticated` is decided by the engine (stateless
 * service-account token, ES256 JWT or registered canary). Like a real apiserver, authentication comes first:
 * without a credential everything but /version and the health probes is a 401, whatever the path.
 */
export function buildK8sLureResponse(params: {
  config: TarpitConfig;
  windowId: number;
  method: string;
  subPath: string;
  authenticated: boolean;
  org: string;
  pool: ReadonlyArray<HmacAkiaPoolEntry>;
}): K8sLureResponse {
  const { config, windowId, method, authenticated, org } = params;
  const path = params.subPath.replace(/\/+$/, '') || '/';
  const rng = createRng(`k8s-lure:v1:${config.seed}:w${windowId}`);
  const version = pick(rng, K8S_VERSIONS);
  const createdAt = new Date(k8sWindowStartMs(config, windowId) - randInt(rng, 20, 400) * 86_400_000)
    .toISOString()
    .replace(/\.\d{3}Z$/, 'Z');
  const read = method === 'GET' || method === 'HEAD';

  if (path === '/version' || path === '/healthz' || path === '/livez' || path === '/readyz') {
    if (!read) return status(405, 'MethodNotAllowed', 'the server does not allow this method on the requested resource', 'not_found');
    if (path !== '/version') return { status: 200, contentType: 'text/plain; charset=utf-8', headers: apiHeaders(), body: 'ok', action: 'version' };
    return json(
      200,
      {
        major: '1',
        minor: version.minor,
        gitVersion: `v1.${version.patch}`,
        gitCommit: Array.from({ length: 40 }, () => '0123456789abcdef'[Math.floor(rng() * 16)]).join(''),
        gitTreeState: 'clean',
        buildDate: createdAt,
        goVersion: version.go,
        compiler: 'gc',
        platform: 'linux/amd64',
      },
      'version',
    );
  }

  // Authentication precedes routing on a real apiserver: an anonymous probe learns nothing about the paths
  if (!authenticated) return status(401, 'Unauthorized', 'Unauthorized', 'unauthorized');
  const segs = path.split('/').filter(Boolean);
  if (!read) {
    const subject = k8sServiceAccountIdentity(config, windowId).subject;
    return status(403, 'Forbidden', forbiddenMessage(subject, method, segs, path), 'forbidden');
  }

  if (path === '/') {
    const groupPaths = Object.keys(API_RESOURCES).filter((gv) => gv !== 'v1').map((gv) => `/apis/${gv}`);
    return json(200, { paths: ['/api', '/api/v1', '/apis', ...groupPaths, '/healthz', '/livez', '/readyz', '/version'] }, 'discovery');
  }
  if (path === '/api') {
    return json(
      200,
      { kind: 'APIVersions', versions: ['v1'], serverAddressByClientCIDRs: [{ clientCIDR: '0.0.0.0/0', serverAddress: `10.${randInt(rng, 0, 255)}.${randInt(rng, 0, 255)}.10:6443` }] },
      'discovery',
    );
  }
  if (path === '/apis') {
    const group = (name: string, versions: string[]) => ({
      name,
      versions: versions.map((v) => ({ groupVersion: `${name}/${v}`, version: v })),
      preferredVersion: { groupVersion: `${name}/${versions[0]}`, version: versions[0] },
    });
    return json(
      200,
      {
        kind: 'APIGroupList',
        apiVersion: 'v1',
        groups: [
          group('apps', ['v1']),
          group('batch', ['v1']),
          group('networking.k8s.io', ['v1']),
          group('rbac.authorization.k8s.io', ['v1']),
          group('autoscaling', ['v2', 'v1']),
          group('cert-manager.io', ['v1']),
        ],
      },
      'discovery',
    );
  }
  // Legacy discovery resource lists: /api/v1 and /apis/<group>/<version>
  const groupVersion = path === '/api/v1' ? 'v1' : segs.length === 3 && segs[0] === 'apis' ? `${segs[1]}/${segs[2]}` : null;
  if (groupVersion !== null && Object.hasOwn(API_RESOURCES, groupVersion)) {
    return json(200, { kind: 'APIResourceList', apiVersion: 'v1', groupVersion, resources: API_RESOURCES[groupVersion] }, 'discovery');
  }

  const namespaces = namespacesFor(rng, org);
  if (path === '/api/v1/namespaces') {
    return json(
      200,
      {
        kind: 'NamespaceList',
        apiVersion: 'v1',
        metadata: { resourceVersion: String(randInt(rng, 1_000_000, 9_999_999)) },
        items: namespaces.map((name) => ({
          metadata: { name, ...objectMeta(config, windowId, '', name), creationTimestamp: createdAt, labels: { 'kubernetes.io/metadata.name': name } },
          spec: { finalizers: ['kubernetes'] },
          status: { phase: 'Active' },
        })),
      },
      'namespaces_list',
    );
  }

  const inNamespace = segs.length >= 4 && segs.length <= 6 && segs[0] === 'api' && segs[1] === 'v1' && segs[2] === 'namespaces';
  if (!inNamespace) return status(404, 'NotFound', NOT_FOUND_MESSAGE, 'not_found', {});
  const ns = segs[3]!;
  if (!NAMESPACE_RE.test(ns)) return status(404, 'NotFound', NOT_FOUND_MESSAGE, 'not_found', {});
  if (segs.length === 4) {
    if (!namespaces.includes(ns)) return status(404, 'NotFound', `namespaces "${ns}" not found`, 'not_found', { name: ns, kind: 'namespaces' });
    return json(
      200,
      { kind: 'Namespace', apiVersion: 'v1', metadata: { name: ns, ...objectMeta(config, windowId, '', ns), creationTimestamp: createdAt }, status: { phase: 'Active' } },
      'namespaces_list',
    );
  }
  const resource = segs[4]!;
  const listVersion = () => String(randInt(createRng(`k8s-list-rv:v1:${config.seed}:w${windowId}:${ns}:${resource}`), 1_000_000, 9_999_999));
  if (segs.length === 5 && Object.hasOwn(EMPTY_NAMESPACED_LISTS, resource)) {
    return json(200, { kind: EMPTY_NAMESPACED_LISTS[resource], apiVersion: 'v1', metadata: { resourceVersion: listVersion() }, items: [] }, 'resource_list');
  }
  if (resource !== 'secrets') return status(404, 'NotFound', NOT_FOUND_MESSAGE, 'not_found', {});

  // A real apiserver lists an unknown namespace's secrets as an empty list; known namespaces carry decoys
  const secretRng = createRng(`k8s-secrets:v1:${config.seed}:w${windowId}:${ns}`);
  const secrets = namespaces.includes(ns) ? secretsFor(secretRng, ns, org, params.pool) : [];
  if (segs.length === 6) {
    const name = segs[5]!;
    const found = SECRET_NAME_RE.test(name) ? secrets.find((s) => s.name === name) : undefined;
    if (!found) return status(404, 'NotFound', `secrets "${name.slice(0, 253)}" not found`, 'not_found', { name: name.slice(0, 253), kind: 'secrets' });
    return json(200, { kind: 'Secret', apiVersion: 'v1', ...secretObject(config, windowId, found, ns, createdAt) }, 'secret_get', {
      triggerReason: 'k8s_secrets_accessed_in_tarpit',
    });
  }
  return json(
    200,
    {
      kind: 'SecretList',
      apiVersion: 'v1',
      metadata: { resourceVersion: listVersion() },
      items: secrets.map((s) => secretObject(config, windowId, s, ns, createdAt)),
    },
    'secrets_list',
    { triggerReason: 'k8s_secrets_accessed_in_tarpit' },
  );
}
