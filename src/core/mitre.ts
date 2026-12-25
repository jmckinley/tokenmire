/**
 * Native MITRE ATT&CK (Enterprise) and MITRE Engage enrichment for TarpitEvents (v1.2.0 Phase 5, E3).
 *
 * A static, reviewable mapping from what TokenMire observed (decoy category, trigger reason, agent protocol
 * action, replayed canary types) to the ATT&CK techniques that behaviour evidences, plus the MITRE Engage
 * goals the deception served. Pure and synchronous: no I/O, no clock, no randomness.
 *
 * Mapping principles:
 * - Only what the request itself proves. A hit on an unlinked decoy path is reconnaissance (T1595.002), never
 *   post-compromise discovery: T1087 Account Discovery and friends are deliberately absent.
 * - Reading a credential-bearing decoy file is T1552.001; listing secrets through the Kubernetes API is
 *   T1552.007 (Container API); container / cluster enumeration is T1613.
 * - Replaying a canary is the USE of stolen material: tokens map to T1528 (Steal Application Access Token)
 *   plus T1550.001 (Use Alternate Authentication Material: Application Access Token); session cookies to
 *   T1539 + T1550.004; cloud keys to T1078.004; passwords / recovery codes to T1078.
 * - Interactive lures: S3 object reads are T1530 (bucket listing adds T1619), LLM inference with a stolen key
 *   is T1496.004 (Cloud Service Hijacking, i.e. LLMjacking), an OIDC token request is T1528, a portal login
 *   is T1110 (T1078 when it carries a canary credential).
 *
 * Technique names follow ATT&CK v16 ("Parent: Sub-technique" for sub-techniques). Review on each release.
 */
import type { MitreAttackTechnique, MitreEngageGoal, TarpitEvent } from './types.ts';

export type { MitreAttackTechnique, MitreEngageGoal };

/** ATT&CK Enterprise matrix version the table was reviewed against. */
export const MITRE_ATTACK_VERSION = '16.1';

/** Tactic name -> ATT&CK tactic id (TA00xx). */
export const MITRE_TACTIC_IDS: Readonly<Record<string, string>> = {
  Reconnaissance: 'TA0043',
  'Initial Access': 'TA0001',
  'Defense Evasion': 'TA0005',
  'Credential Access': 'TA0006',
  Discovery: 'TA0007',
  Collection: 'TA0009',
  Impact: 'TA0040',
};

function t(id: string, name: string, tactic: keyof typeof MITRE_TACTIC_IDS): MitreAttackTechnique {
  return { id, name, tactic };
}

/** Every technique TokenMire can attach, keyed by id. The single source of truth for names and tactics. */
export const MITRE_TECHNIQUES = {
  'T1595.002': t('T1595.002', 'Active Scanning: Vulnerability Scanning', 'Reconnaissance'),
  T1594: t('T1594', 'Search Victim-Owned Websites', 'Reconnaissance'),
  T1078: t('T1078', 'Valid Accounts', 'Initial Access'),
  'T1078.004': t('T1078.004', 'Valid Accounts: Cloud Accounts', 'Initial Access'),
  'T1550.001': t('T1550.001', 'Use Alternate Authentication Material: Application Access Token', 'Defense Evasion'),
  'T1550.004': t('T1550.004', 'Use Alternate Authentication Material: Web Session Cookie', 'Defense Evasion'),
  T1110: t('T1110', 'Brute Force', 'Credential Access'),
  'T1110.004': t('T1110.004', 'Brute Force: Credential Stuffing', 'Credential Access'),
  'T1552.001': t('T1552.001', 'Unsecured Credentials: Credentials In Files', 'Credential Access'),
  'T1552.007': t('T1552.007', 'Unsecured Credentials: Container API', 'Credential Access'),
  T1528: t('T1528', 'Steal Application Access Token', 'Credential Access'),
  T1539: t('T1539', 'Steal Web Session Cookie', 'Credential Access'),
  T1613: t('T1613', 'Container and Resource Discovery', 'Discovery'),
  T1619: t('T1619', 'Cloud Storage Object Discovery', 'Discovery'),
  T1530: t('T1530', 'Data from Cloud Storage', 'Collection'),
  T1213: t('T1213', 'Data from Information Repositories', 'Collection'),
  'T1496.004': t('T1496.004', 'Resource Hijacking: Cloud Service Hijacking', 'Impact'),
} as const satisfies Record<string, MitreAttackTechnique>;

export type MitreTechniqueId = keyof typeof MITRE_TECHNIQUES;

/** Decoy categories whose content is a credential-bearing file (env, IaC state, kubeconfig, AI tool config). */
const CREDENTIAL_FILE_CATEGORIES: ReadonlySet<string> = new Set(['env_config', 'crypto_infra', 'ai_config', 'planted_canary']);

/** Interactive protocol lures: the engagement elicits further attacker behaviour. */
const ELICIT_CATEGORIES: ReadonlySet<string> = new Set([
  'ai_mcp',
  'ai_llm_api',
  'graphql_internal',
  'oidc_discovery',
  'k8s_api',
  's3_storage',
  'export_job',
]);

/** Reasons that describe reconnaissance-phase traffic (no credential use, no protocol action). */
const RECON_REASONS: ReadonlySet<string> = new Set([
  'initial_decoy_hit',
  'known_aof_indicator_in_tarpit',
  'sustained_autonomous_agent_loop',
  'labyrinth_breadcrumb_followed',
]);

/** Replayed canary type -> techniques its use evidences. */
const REPLAY_TECHNIQUES: Readonly<Record<string, readonly MitreTechniqueId[]>> = {
  aws_access_key: ['T1078.004'],
  session_cookie: ['T1539', 'T1550.004'],
  session_id: ['T1539', 'T1550.004'],
  seed_password: ['T1078'],
  recovery_code: ['T1078'],
  byo_honey_key: ['T1078'],
};
const TOKEN_REPLAY: readonly MitreTechniqueId[] = ['T1528', 'T1550.001'];

export interface MitreClassification {
  mitreAttack: MitreAttackTechnique[];
  mitreEngage: MitreEngageGoal[];
}

export type MitreClassifierInput = Pick<TarpitEvent, 'category' | 'triggerReason' | 'agentProtocol' | 'canaryReplays'> &
  Partial<Pick<TarpitEvent, 'estimatedDripMs' | 'statusCode'>>;

/**
 * ATT&CK techniques and Engage goals for one event. Deterministic; techniques are de-duplicated and kept in
 * first-evidence order (recon, then the category's own behaviour, then credential use).
 */
export function classifyMitre(event: MitreClassifierInput): MitreClassification {
  const ids = new Set<MitreTechniqueId>();
  const add = (...list: readonly MitreTechniqueId[]) => {
    for (const id of list) ids.add(id);
  };
  const reason = event.triggerReason;
  const replays = event.canaryReplays ?? [];
  const action = event.agentProtocol;
  const realRouteReplay = event.category === 'labyrinth_hop' && event.statusCode === 0;

  // 1. Reconnaissance: an unlinked decoy / lure found by scanning, with nothing stolen used yet
  if (RECON_REASONS.has(reason) && replays.length === 0 && !realRouteReplay) {
    add(event.category === 'labyrinth_hop' ? 'T1594' : 'T1595.002');
  }

  // 2. What the category itself evidences
  switch (event.category) {
    case 's3_storage':
      if (reason === 's3_bucket_listed_in_tarpit') add('T1619', 'T1530');
      else if (reason === 's3_object_fetched_in_tarpit') add('T1530');
      else if (replays.length === 0) add('T1595.002');
      break;
    case 'k8s_api':
      add('T1613');
      if (reason === 'k8s_secrets_accessed_in_tarpit') add('T1552.007');
      break;
    case 'admin_portal':
      if (reason === 'credential_submission_in_tarpit') add(replays.length > 0 ? 'T1078' : 'T1110');
      break;
    case 'oidc_discovery':
      if (action?.kind === 'oidc' && action.method === 'token') add('T1528');
      break;
    case 'ai_llm_api':
      if (reason === 'llmjacking_inference_attempt') add('T1496.004');
      else if (reason === 'llm_foreign_key_probe') add('T1110.004');
      break;
    case 'export_job':
      add('T1213');
      break;
    default:
      if (CREDENTIAL_FILE_CATEGORIES.has(event.category)) add('T1552.001');
  }

  // 3. Use of stolen material (one entry per distinct canary type)
  for (const type of new Set(replays.map((r) => r.type))) add(...(REPLAY_TECHNIQUES[type] ?? TOKEN_REPLAY));

  // Engage: every hit exposes the adversary; interactive lures elicit; throttling, the labyrinth and the
  // async export job affect (cost the adversary time and tokens)
  const engage: MitreEngageGoal[] = ['Expose'];
  if (ELICIT_CATEGORIES.has(event.category) || action !== undefined || reason === 'credential_submission_in_tarpit') {
    engage.push('Elicit');
  }
  if ((event.estimatedDripMs ?? 0) > 0 || (event.category === 'labyrinth_hop' && !realRouteReplay) || event.category === 'export_job') {
    engage.push('Affect');
  }

  return { mitreAttack: [...ids].map((id) => ({ ...MITRE_TECHNIQUES[id] })), mitreEngage: engage };
}

/** Parent technique id (T1552 for T1552.001). */
export function parentTechniqueId(id: string): string {
  const dot = id.indexOf('.');
  return dot < 0 ? id : id.slice(0, dot);
}

/** Parent technique name ("Unsecured Credentials" for "Unsecured Credentials: Credentials In Files"). */
export function parentTechniqueName(name: string): string {
  const colon = name.indexOf(': ');
  return colon < 0 ? name : name.slice(0, colon);
}

/** Sub-technique part of a name ("Credentials In Files"), or undefined for a parent technique. */
export function subTechniqueName(name: string): string | undefined {
  const colon = name.indexOf(': ');
  return colon < 0 ? undefined : name.slice(colon + 2);
}

/** attack.mitre.org URL of a technique or sub-technique. */
export function techniqueUrl(id: string): string {
  return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
}

/** ATT&CK techniques of an event: the stored enrichment, or a fresh classification for older events. */
export function mitreOf(event: TarpitEvent): MitreClassification {
  if (event.mitreAttack && event.mitreEngage) return { mitreAttack: event.mitreAttack, mitreEngage: event.mitreEngage };
  return classifyMitre(event);
}
