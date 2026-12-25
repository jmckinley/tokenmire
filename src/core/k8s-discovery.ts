/**
 * Kubernetes API discovery documents for the K8s lure: the legacy per-group-version APIResourceLists and the
 * kubectl v1.30+ aggregated discovery (apidiscovery.k8s.io/v2 APIGroupDiscoveryList). Zero dependencies.
 */

export interface ApiResource {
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
export const API_RESOURCES: Readonly<Record<string, readonly ApiResource[]>> = {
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

export type AggregatedDiscoveryVersion = 'v2' | 'v2beta1';

/** Media type for an APIGroupDiscoveryList of the given version (what a real apiserver answers with). */
export function aggregatedDiscoveryContentType(version: AggregatedDiscoveryVersion): string {
  return `application/json;g=apidiscovery.k8s.io;v=${version};as=APIGroupDiscoveryList`;
}

/** Media type kubectl v1.30+ (client-go aggregated discovery) prefers and a v1.30+ apiserver answers with. */
export const AGGREGATED_DISCOVERY_CONTENT_TYPE = aggregatedDiscoveryContentType('v2');

/**
 * Picks the APIGroupDiscoveryList version to serve: 'v2' whenever the Accept header offers it, 'v2beta1' when
 * only v2beta1 is offered (kubectl 1.26-1.29, which cannot parse v2 and would see zero groups), else null.
 */
export function negotiateAggregatedDiscovery(accept: string | null | undefined): AggregatedDiscoveryVersion | null {
  if (!accept) return null;
  let beta = false;
  for (const range of accept.slice(0, 1024).split(',')) {
    const params = range.split(';').map((p) => p.trim().toLowerCase());
    if (!params.includes('as=apigroupdiscoverylist') || !params.includes('g=apidiscovery.k8s.io')) continue;
    if (params.includes('v=v2')) return 'v2';
    if (params.includes('v=v2beta1')) beta = true;
  }
  return beta ? 'v2beta1' : null;
}

/** True when the Accept header lists an APIGroupDiscoveryList media type (v2, or the v2beta1 kubectl 1.26-1.29 send). */
export function wantsAggregatedDiscovery(accept: string | null | undefined): boolean {
  return negotiateAggregatedDiscovery(accept) !== null;
}

function discoveryResource(groupVersion: string, r: ApiResource): Record<string, unknown> {
  const slash = groupVersion.indexOf('/');
  const group = slash < 0 ? '' : groupVersion.slice(0, slash);
  const version = slash < 0 ? groupVersion : groupVersion.slice(slash + 1);
  return {
    resource: r.name,
    responseKind: { group, version, kind: r.kind },
    scope: r.namespaced ? 'Namespaced' : 'Cluster',
    singularResource: r.singularName,
    verbs: r.verbs,
    ...(r.shortNames ? { shortNames: r.shortNames } : {}),
  };
}

/**
 * apidiscovery.k8s.io/v2 (or v2beta1, same schema) APIGroupDiscoveryList: /api carries the core ("") group, /apis every named group with
 * its versions in preference order, all resources inline, so kubectl needs no per-group-version round trips.
 */
export function aggregatedDiscovery(core: boolean, version: AggregatedDiscoveryVersion = 'v2'): Record<string, unknown> {
  const groups = new Map<string, Array<{ version: string; resources: Array<Record<string, unknown>>; freshness: 'Current' }>>();
  for (const [gv, resources] of Object.entries(API_RESOURCES)) {
    const isCore = !gv.includes('/');
    if (isCore !== core) continue;
    const name = isCore ? '' : gv.slice(0, gv.indexOf('/'));
    const version = isCore ? gv : gv.slice(gv.indexOf('/') + 1);
    const list = groups.get(name) ?? [];
    list.push({ version, resources: resources.map((r) => discoveryResource(gv, r)), freshness: 'Current' });
    groups.set(name, list);
  }
  return {
    kind: 'APIGroupDiscoveryList',
    apiVersion: `apidiscovery.k8s.io/${version}`,
    metadata: {},
    items: [...groups].map(([name, versions]) => ({
      metadata: { ...(name ? { name } : {}), creationTimestamp: null },
      versions,
    })),
  };
}
