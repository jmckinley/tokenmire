/**
 * Synthetic AI/LLM provider canary keys and the per-deployment "tenant AI stack".
 *
 * Every value here is a pure function of the deployment seed and the rotation window. The post-attack
 * epoch is deliberately NOT an input: epochs drift per isolate, and a key issued by one isolate must be
 * recognised (statelessly, without KV) by every other isolate that shares the seed.
 */
import { createRng, pick, pickN, randFromAlphabet, randInt } from './prng.ts';
import { SERVICES } from './path-generator.ts';
import type { Rng } from './prng.ts';
import type { CanaryType, TarpitConfig } from './types.ts';

export type LlmProvider = 'openai' | 'anthropic' | 'google_ai' | 'huggingface';

/** Slot 0: .env family and AI config decoys. Slot 1: terraform state. Slot 2: MCP tool results and GraphQL. */
export const LLM_CANARY_SLOTS = 3;

export const LLM_PROVIDERS: readonly LlmProvider[] = ['openai', 'anthropic', 'google_ai', 'huggingface'];

export const PROVIDER_CANARY_TYPE: Record<LlmProvider, CanaryType> = {
  openai: 'openai_key',
  anthropic: 'anthropic_key',
  google_ai: 'google_ai_key',
  huggingface: 'hf_token',
};

/** Canary types that are recomputable from seed + window, so they never need a KV write. */
export const STATELESS_CANARY_TYPES: ReadonlySet<CanaryType> = new Set<CanaryType>([
  'openai_key',
  'anthropic_key',
  'google_ai_key',
  'hf_token',
  'llm_gateway_key',
  'mcp_token',
]);

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const URLSAFE = `${ALNUM}-_`;
const LETTERS = ALNUM.slice(0, 52);

/**
 * Random run whose first and last characters are alphanumeric. The replay patterns end in `\b`; a key
 * ending in '-' would make the match stop one character short and the lookup would miss.
 */
function boundedRun(rng: Rng, length: number): string {
  return randFromAlphabet(rng, ALNUM, 1) + randFromAlphabet(rng, URLSAFE, length - 2) + randFromAlphabet(rng, ALNUM, 1);
}

/** Deterministic provider-format canary key for (seed, window, provider, slot). */
export function llmCanaryKey(seed: string, windowId: number, provider: LlmProvider, slot: number): string {
  const rng = createRng(`llm-canary:v1:${seed}:w${windowId}:${provider}:${slot}`);
  switch (provider) {
    case 'openai':
      // sk-proj- + 74 + T3BlbkFJ + 74 = 164 chars
      return `sk-proj-${boundedRun(rng, 74)}T3BlbkFJ${boundedRun(rng, 74)}`;
    case 'anthropic':
      // sk-ant-api03- + 93 + AA = 108 chars
      return `sk-ant-api03-${boundedRun(rng, 93)}AA`;
    case 'google_ai':
      // AIzaSy + 33 = 39 chars
      return `AIzaSy${boundedRun(rng, 33)}`;
    default:
      // hf_ + 34 letters = 37 chars
      return `hf_${randFromAlphabet(rng, LETTERS, 34)}`;
  }
}

/** Internal LLM gateway virtual key ("sk-" + 48 alphanumerics): the key the OpenAI-compatible lure accepts. */
export function gatewayKey(seed: string, windowId: number): string {
  return `sk-${randFromAlphabet(createRng(`llm-gateway-key:v1:${seed}:w${windowId}`), ALNUM, 48)}`;
}

/** Bearer token shown in the MCP client config decoys; presenting it unlocks the MCP lure. */
export function mcpAccessToken(seed: string, windowId: number): string {
  return `sk-${randFromAlphabet(createRng(`mcp-access-token:v1:${seed}:w${windowId}`), ALNUM, 48)}`;
}

export interface StatelessCanary {
  type: CanaryType;
  /** Lure family, e.g. "openai:slot2", "gateway" or "mcp". */
  label: string;
}

const STATELESS_CACHE = new Map<string, Map<string, StatelessCanary>>();
const STATELESS_CACHE_MAX = 4;

/** Every stateless-derivable canary for one (seed, window): 4 providers x 3 slots, the gateway key, the MCP token. */
export function statelessLlmCanaries(seed: string, windowId: number): Map<string, StatelessCanary> {
  const cacheKey = `${seed}|${windowId}`;
  const cached = STATELESS_CACHE.get(cacheKey);
  if (cached) return cached;
  const out = new Map<string, StatelessCanary>();
  for (const provider of LLM_PROVIDERS) {
    for (let slot = 0; slot < LLM_CANARY_SLOTS; slot++) {
      out.set(llmCanaryKey(seed, windowId, provider, slot), {
        type: PROVIDER_CANARY_TYPE[provider],
        label: `${provider}:slot${slot}`,
      });
    }
  }
  out.set(gatewayKey(seed, windowId), { type: 'llm_gateway_key', label: 'gateway' });
  out.set(mcpAccessToken(seed, windowId), { type: 'mcp_token', label: 'mcp' });
  if (STATELESS_CACHE.size >= STATELESS_CACHE_MAX) {
    const oldest = STATELESS_CACHE.keys().next().value;
    if (oldest !== undefined) STATELESS_CACHE.delete(oldest);
  }
  STATELESS_CACHE.set(cacheKey, out);
  return out;
}

const STATELESS_SHAPE_RE =
  /^(?:sk-proj-[A-Za-z0-9_-]{74}T3BlbkFJ[A-Za-z0-9_-]{74}|sk-ant-api03-[A-Za-z0-9_-]{93}AA|AIzaSy[A-Za-z0-9_-]{33}|hf_[A-Za-z]{34}|sk-[A-Za-z0-9]{48})$/;

/**
 * True for a value shaped exactly like a stateless canary (sk-proj- 164, sk-ant-api03- 108, AIzaSy 39,
 * hf_ 37, sk- 48). Such values are never written to KV, so one that is not ours statelessly is foreign and
 * a KV lookup for it can only miss.
 */
export function isStatelessCanaryShape(value: string): boolean {
  return value.length <= 164 && STATELESS_SHAPE_RE.test(value);
}

/** Cheap substring gate run before any regex scan on real (non-decoy) traffic. */
export function hasLlmKeyMarker(text: string): boolean {
  return text.includes('sk-') || text.includes('AIzaSy') || text.includes('hf_');
}

/**
 * Model ids served by the LLM lure. Model names age quickly: review this table on each release.
 */
export const LURE_MODELS: ReadonlyArray<{ id: string; ownedBy: string; provider: LlmProvider }> = [
  { id: 'gpt-4o', ownedBy: 'openai', provider: 'openai' },
  { id: 'gpt-4o-mini', ownedBy: 'openai', provider: 'openai' },
  { id: 'gpt-4.1', ownedBy: 'openai', provider: 'openai' },
  { id: 'gpt-4.1-mini', ownedBy: 'openai', provider: 'openai' },
  { id: 'o4-mini', ownedBy: 'openai', provider: 'openai' },
  { id: 'text-embedding-3-large', ownedBy: 'openai', provider: 'openai' },
  { id: 'claude-sonnet-4-5', ownedBy: 'anthropic', provider: 'anthropic' },
  { id: 'claude-opus-4-1', ownedBy: 'anthropic', provider: 'anthropic' },
  { id: 'claude-haiku-4-5', ownedBy: 'anthropic', provider: 'anthropic' },
  { id: 'gemini-2.5-pro', ownedBy: 'google', provider: 'google_ai' },
  { id: 'gemini-2.5-flash', ownedBy: 'google', provider: 'google_ai' },
  { id: 'gemini-2.5-flash-lite', ownedBy: 'google', provider: 'google_ai' },
];

export interface TenantAiStack {
  primary: LlmProvider;
  secondary?: LlmProvider;
  usesHuggingFace: boolean;
  /** Org slug used in server names and the tenant model alias. */
  org: string;
  /** 4..7 ids from LURE_MODELS (biased to the primary provider) plus one tenant alias. */
  models: Array<{ id: string; ownedBy: string }>;
  toolNaming: 'snake' | 'dotted' | 'kebab';
  /** Three service nouns that flavour MCP tool names. */
  toolFlavor: string[];
  /** Env var name used for the Google key in this deployment. */
  googleEnvName: 'GOOGLE_API_KEY' | 'GEMINI_API_KEY';
}

/** One consistent AI stack per deployment seed (never changes across windows or epochs). */
export function tenantAiStack(config: TarpitConfig): TenantAiStack {
  const rng = createRng(`ai-stack:v1:${config.seed}`);
  const roll = rng() * 100;
  const primary: LlmProvider = roll < 45 ? 'openai' : roll < 80 ? 'anthropic' : 'google_ai';
  const others = (['openai', 'anthropic', 'google_ai'] as const).filter((p) => p !== primary);
  const secondaryPick = pick(rng, others);
  const secondary = rng() < 0.6 ? secondaryPick : undefined;
  const usesHuggingFace = rng() < 0.35;

  const org = (config.organizationHint ?? '').toLowerCase().replace(/[^a-z0-9-]/g, '').replace(/^-+|-+$/g, '') || 'platform';
  const own = LURE_MODELS.filter((m) => m.provider === primary);
  const rest = LURE_MODELS.filter((m) => m.provider !== primary && (m.provider === secondary || rng() < 0.3));
  const chosen = [...pickN(rng, own, randInt(rng, 3, 4)), ...pickN(rng, rest, randInt(rng, 1, 3))];
  const models = [
    ...chosen.map((m) => ({ id: m.id, ownedBy: m.ownedBy })),
    { id: `${org}-chat-prod`, ownedBy: org },
  ];

  // Flavour tool names with service nouns the operator's own context mentions, then fill at random
  const context = `${config.organizationHint ?? ''} ${config.aiBusinessContext ?? ''}`.toLowerCase();
  const hinted = SERVICES.filter((s) => context.includes(s));
  const toolFlavor = [...new Set([...hinted, ...pickN(rng, SERVICES, 6)])].slice(0, 3);

  return {
    primary,
    secondary,
    usesHuggingFace,
    org,
    models,
    toolNaming: pick(rng, ['snake', 'dotted', 'kebab'] as const),
    toolFlavor,
    googleEnvName: rng() < 0.5 ? 'GOOGLE_API_KEY' : 'GEMINI_API_KEY',
  };
}

/** Providers the tenant actually uses, primary first. */
export function stackProviders(stack: TenantAiStack): LlmProvider[] {
  const out: LlmProvider[] = [stack.primary];
  if (stack.secondary) out.push(stack.secondary);
  if (stack.usesHuggingFace) out.push('huggingface');
  return out;
}

/** Conventional environment variable name for a provider key. */
export function providerEnvName(stack: TenantAiStack, provider: LlmProvider): string {
  if (provider === 'openai') return 'OPENAI_API_KEY';
  if (provider === 'anthropic') return 'ANTHROPIC_API_KEY';
  if (provider === 'google_ai') return stack.googleEnvName;
  return 'HF_TOKEN';
}
