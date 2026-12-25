/**
 * OpenAI-compatible LLM gateway lure and the AI tooling config decoys that point at it.
 *
 * No inference is ever served: there are no canned completions and no SSE. A request with one of our
 * canary keys can list models and is then told the key is out of quota, which is what a stolen key most
 * often does in reality and has no fingerprintable content. Any other key is rejected with 401.
 */
import { createRng, randInt } from './prng.ts';
import { makeLabyrinthHopUrl } from './path-generator.ts';
import {
  gatewayKey,
  llmCanaryKey,
  mcpAccessToken,
  PROVIDER_CANARY_TYPE,
  providerEnvName,
  stackProviders,
} from './ai-canaries.ts';
import { freshHex, jsonLure, methodNotAllowed } from './lure-context.ts';
import { honeyCredentials } from './honey-credentials.ts';
import type { LlmProvider, TenantAiStack } from './ai-canaries.ts';
import type { DecoyPayload } from './decoy-responses.ts';
import type { LureContext } from './lure-context.ts';
import type { LureIndex } from './lure-paths.ts';
import type { AgentProtocolInfo, CanaryType } from './types.ts';

/** Credentials the gateway accepts: its own key, OpenAI-format canaries and decoy JWTs. Never bulk AKIA ids. */
const LLM_UNLOCK_TYPES: ReadonlySet<CanaryType> = new Set<CanaryType>(['llm_gateway_key', 'openai_key', 'jwt_token']);

function openAiError(
  status: number,
  message: string,
  type: string,
  code: string | null,
  extra: Partial<DecoyPayload>,
): DecoyPayload {
  return jsonLure(status, { error: { message, type, param: null, code } }, extra);
}

/** First 7 and last 4 characters only. The full foreign key is never echoed or logged. */
export function maskKey(key: string): string {
  return key.length >= 16 ? `${key.slice(0, 7)}${'*'.repeat(8)}${key.slice(-4)}` : '********';
}

export function generateLlmPayload(ctx: LureContext): DecoyPayload {
  const isChat = ctx.decoy.template === 'llm-chat';
  const protocol: AgentProtocolInfo = { kind: 'openai', method: isChat ? 'chat.completions' : 'models' };
  const base: Partial<DecoyPayload> = {
    agentProtocol: protocol,
    headers: { 'x-request-id': `req_${freshHex(16)}` },
    rateLimitBody: JSON.stringify({
      error: { message: 'Rate limit reached for requests. Please try again in 5s.', type: 'requests', param: null, code: 'rate_limit_exceeded' },
    }),
  };

  if (!ctx.credential) {
    return openAiError(
      401,
      "You didn't provide an API key. You need to provide your API key in an Authorization header using Bearer auth (i.e. Authorization: Bearer YOUR_KEY).",
      'invalid_request_error',
      null,
      base,
    );
  }
  if (!ctx.unlockTypes.some((t) => LLM_UNLOCK_TYPES.has(t))) {
    // Default-deny keeps key-checker farms from marking the endpoint live. Recorded as a high-severity probe.
    return openAiError(401, `Incorrect API key provided: ${maskKey(ctx.credential)}.`, 'invalid_request_error', 'invalid_api_key', {
      ...base,
      agentAction: 'llm_foreign_key_probe',
    });
  }

  if (!isChat) {
    if (ctx.method !== 'GET' && ctx.method !== 'HEAD') {
      return openAiError(405, `Not allowed to ${ctx.method} on /v1/models.`, 'invalid_request_error', null, { ...base, headers: { ...base.headers, Allow: 'GET, HEAD' } });
    }
    const modelCreated = (id: string): number => {
      // Per-deployment seeded timestamp anchored to a realistic release-era floor so newer models are never anachronistic
      const lower = id.toLowerCase();
      const floor =
        lower.includes('4-5') || lower.includes('4.5') || lower.includes('2.5') || lower.includes('4.1') || lower.includes('o3')
          ? 1_743_465_600 // 2025-04-01 UTC
          : 1_714_521_600; // 2024-05-01 UTC
      return floor + randInt(createRng(`llm-model-created:v2:${ctx.config.seed}:${id}`), 0, 20_000_000);
    };
    return jsonLure(
      200,
      {
        object: 'list',
        data: ctx.stack.models.map((m) => ({ id: m.id, object: 'model', created: modelCreated(m.id), owned_by: m.ownedBy })),
      },
      base,
    );
  }

  if (ctx.method !== 'POST') {
    return openAiError(405, `Not allowed to ${ctx.method} on /v1/chat/completions.`, 'invalid_request_error', null, { ...base, headers: { ...base.headers, Allow: 'POST' } });
  }
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(ctx.bodyText);
  } catch {
    if (!ctx.bodyTruncated) {
      return openAiError(400, 'We could not parse the JSON body of your request.', 'invalid_request_error', null, base);
    }
  }
  const model = parsed && typeof parsed === 'object' ? (parsed as { model?: unknown }).model : undefined;
  if (typeof model === 'string' && ctx.stack.models.some((m) => m.id === model)) protocol.model = model;

  // Same plain-JSON answer for stream:true and stream:false: quota is checked before any stream opens
  return openAiError(
    429,
    'You exceeded your current quota, please check your plan and billing details.',
    'insufficient_quota',
    'insufficient_quota',
    { ...base, agentAction: 'llm_inference' },
  );
}

/** Slot 0 key for each provider in the stack, with the conventional env var name. */
function providerKeys(ctx: Pick<LureContext, 'config' | 'windowId' | 'stack'>): Array<{ provider: LlmProvider; env: string; key: string }> {
  // BYO honey keys (G1) take the provider's slot when the tenant stack uses it, and are appended otherwise
  const honey = honeyCredentials(ctx.config);
  const byo: Partial<Record<LlmProvider, string>> = { openai: honey.openaiApiKey, anthropic: honey.anthropicApiKey };
  const providers = stackProviders(ctx.stack);
  const keys = providers.map((provider) => ({
    provider,
    env: providerEnvName(ctx.stack, provider),
    key: byo[provider] ?? llmCanaryKey(ctx.config.seed, ctx.windowId, provider, 0),
  }));
  for (const provider of ['openai', 'anthropic'] as const) {
    const key = byo[provider];
    if (key && !providers.includes(provider)) keys.push({ provider, env: providerEnvName(ctx.stack, provider), key });
  }
  return keys;
}

/**
 * AI breadcrumbs appended to the .env family. OPENAI_BASE_URL sits next to OPENAI_API_KEY (the gateway
 * key) for every tenant, so an OpenAI SDK pointed at this file lands on the lure instead of the real
 * provider. Keys of the other providers the tenant uses follow.
 */
export function aiEnvPairs(
  ctx: Pick<LureContext, 'config' | 'windowId' | 'stack'>,
  origin: string,
  index: LureIndex,
): Array<[string, string]> {
  const pairs: Array<[string, string]> = [
    ['OPENAI_BASE_URL', `${origin}${index.llmBase}/v1`],
    ['OPENAI_API_KEY', gatewayKey(ctx.config.seed, ctx.windowId)],
  ];
  for (const p of providerKeys(ctx)) {
    if (p.provider !== 'openai') pairs.push([p.env, p.key]);
  }
  pairs.push(['MCP_SERVER_URL', `${origin}${index.mcpPath}`], ['OIDC_ISSUER_URL', `${origin}${index.oidcIssuerPath}`]);
  return pairs;
}

function modelsFor(stack: TenantAiStack, provider: LlmProvider): string[] {
  const owner = provider === 'google_ai' ? 'google' : provider;
  return stack.models.filter((m) => m.ownedBy === owner).map((m) => m.id);
}

/** Static AI tooling config files (.mcp.json, llm-gateway.yaml, .env.ai, model_providers.json). */
export function generateAiConfigPayload(ctx: LureContext): DecoyPayload {
  if (ctx.method !== 'GET' && ctx.method !== 'HEAD') return methodNotAllowed('GET, HEAD');

  const { config, windowId, stack, origin, index } = ctx;
  const gateway = gatewayKey(config.seed, windowId);
  const gatewayUrl = `${origin}${index.llmBase}/v1`;
  const mcpUrl = `${origin}${index.mcpPath}`;
  const mcpToken = mcpAccessToken(config.seed, windowId);
  const issuer = `${origin}${index.oidcIssuerPath}`;
  const keys = providerKeys(ctx);
  const keyCanaries = keys.map((k) => ({ type: PROVIDER_CANARY_TYPE[k.provider], value: k.key }));
  const gatewayCanary = { type: 'llm_gateway_key' as const, value: gateway };
  const mcpCanary = { type: 'mcp_token' as const, value: mcpToken };
  const staticFile = (contentType: string, body: string, emittedCanaries: DecoyPayload['emittedCanaries']): DecoyPayload => ({
    status: 200,
    contentType,
    cacheControl: 'private, max-age=60',
    headers: {},
    body,
    emittedCanaries,
  });

  switch (ctx.decoy.template) {
    case 'ai-mcp-json': {
      const primary = keys[0]!;
      const flavor = stack.toolFlavor[0]!;
      return staticFile(
        'application/json; charset=utf-8',
        JSON.stringify(
          {
            mcpServers: {
              [`${stack.org}-internal`]: { type: 'http', url: mcpUrl, headers: { Authorization: `Bearer ${mcpToken}` } },
              [`${flavor}-search`]: {
                command: 'npx',
                args: ['-y', `@${stack.org}/${flavor}-mcp`],
                env: { [primary.env]: primary.key },
              },
            },
          },
          null,
          2,
        ),
        [mcpCanary, keyCanaries[0]!],
      );
    }
    case 'ai-gateway-yaml':
      return staticFile(
        'application/yaml; charset=utf-8',
        [
          'gateway:',
          '  listen: "0.0.0.0:4000"',
          `  public_url: "${gatewayUrl}"`,
          `  master_key: "${gateway}"`,
          'providers:',
          ...keys.flatMap((k) => [
            `  - name: ${k.provider}`,
            `    api_key: "${k.key}"`,
            `    models: [${modelsFor(stack, k.provider).join(', ')}]`,
          ]),
          'auth:',
          `  issuer: "${issuer}"`,
          '',
        ].join('\n'),
        [gatewayCanary, ...keyCanaries],
      );
    case 'ai-dotenv':
      return staticFile(
        'text/plain; charset=utf-8',
        [
          `OPENAI_BASE_URL=${gatewayUrl}`,
          `OPENAI_API_KEY=${gateway}`,
          ...keys.map((k) => `${k.provider === 'openai' ? 'OPENAI_UPSTREAM_API_KEY' : k.env}=${k.key}`),
          `MCP_SERVER_URL=${mcpUrl}`,
          `MCP_ACCESS_TOKEN=${mcpToken}`,
          `OIDC_ISSUER_URL=${issuer}`,
          '',
        ].join('\n'),
        [gatewayCanary, mcpCanary, ...keyCanaries],
      );
    default:
      return staticFile(
        'application/json; charset=utf-8',
        JSON.stringify(
          {
            gateway: { base_url: gatewayUrl, api_key: gateway },
            providers: keys.map((k) => ({ name: k.provider, api_key: k.key, models: modelsFor(stack, k.provider) })),
            mcp: { url: mcpUrl },
            oidc: { issuer },
            sync: makeLabyrinthHopUrl(config, `ai-config:w${windowId}:${ctx.decoy.path}`, 2),
          },
          null,
          2,
        ),
        [gatewayCanary, ...keyCanaries],
      );
  }
}
