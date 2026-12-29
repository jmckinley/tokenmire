import { isPlaceholderSeed, isValidHttpHeaderName } from './config.ts';
import {
  MAX_KV_WRITES_PER_IP_PER_MIN_LIMIT,
  UPSTREAM_TIMEOUT_MS_MAX,
  UPSTREAM_TIMEOUT_MS_MIN,
} from './types.ts';

export type CheckStatus = 'pass' | 'warn' | 'fail';

export interface DoctorCheck {
  id: string;
  status: CheckStatus;
  message: string;
  fix?: string;
}

export interface DoctorReport {
  ok: boolean;
  passCount: number;
  warnCount: number;
  failCount: number;
  checks: DoctorCheck[];
}

function isValidHttpUrl(val: string): boolean {
  try {
    const u = new URL(val);
    return u.protocol === 'https:' || u.protocol === 'http:';
  } catch {
    return false;
  }
}

/**
 * Parses a simple .env file into a key-value record without external dependencies.
 */
export function parseEnvFile(content: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of content.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('export ') || line.startsWith('export\t')) {
      line = line.slice(6).trim();
    }
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if (val.startsWith('"') || val.startsWith("'")) {
      const quote = val[0]!;
      const closeIdx = val.indexOf(quote, 1);
      if (closeIdx > 0) {
        const trailing = val.slice(closeIdx + 1).trim();
        if (trailing === '' || trailing.startsWith('#')) {
          val = val.slice(1, closeIdx);
        }
      }
    } else {
      // Strip unquoted inline comments (preceded by whitespace)
      const commentIdx = val.search(/\s+#/);
      if (commentIdx >= 0) {
        val = val.slice(0, commentIdx).trim();
      }
    }
    out[key] = val;
  }
  return out;
}

/**
 * Response headers never suggested for MIRROR_HEADERS_JSON: per-response values (date, etag, ids), framing
 * and caching that the engine sets itself, cookies, and CSP (often nonce-bearing). Mirroring any of these
 * would either break decoy responses or replay one upstream response's values forever, which is a tell.
 */
export const MIRROR_HEADER_DENYLIST: ReadonlySet<string> = new Set([
  'set-cookie',
  'date',
  'etag',
  'cf-ray',
  'content-length',
  'content-type',
  'x-request-id',
  'content-security-policy',
  'age',
  'expires',
  'last-modified',
  'cf-cache-status',
  'cache-control',
  'connection',
  'transfer-encoding',
  // Framing / encoding / hop-by-hop: mirroring these verbatim breaks every decoy (Content-Encoding: gzip on
  // plaintext) or the connection itself
  'content-encoding',
  'keep-alive',
  'upgrade',
  'te',
  'trailer',
  'vary',
  'accept-ranges',
  // Route- and status-specific: a redirect target, auth challenge or allowed-method list belongs to one response
  'location',
  'www-authenticate',
  'allow',
  // Reporting / CSP: often nonce- or endpoint-bearing, and a decoy must never report into the origin's pipeline
  'content-security-policy-report-only',
  'report-to',
  'reporting-endpoints',
  'nel',
  // Per-request trace and request ids: replaying one forever is a tell
  'traceparent',
  'tracestate',
  'x-correlation-id',
  'x-trace-id',
  'x-amzn-requestid',
  'x-amz-request-id',
]);

export interface MirrorHeaderComparison {
  /** Headers to add to (or change in) MIRROR_HEADERS_JSON: upstream values missing or different on the decoy. */
  suggested: Record<string, string>;
  /** Upstream header names skipped by the denylist or as unsafe values. */
  ignored: string[];
  /** Headers the decoy sends that upstream does not (worth reviewing; possibly a tell). */
  decoyOnly: string[];
  /** Ready-to-paste MIRROR_HEADERS_JSON: the decoy's current safe mirror headers merged with the suggestions. */
  mirrorHeadersJson: string;
}

function canonicalHeaderName(lower: string): string {
  return lower.replace(/(^|-)([a-z])/g, (_m, dash: string, ch: string) => dash + ch.toUpperCase());
}

/**
 * Diffs an upstream response's headers against a decoy response's and returns safe MIRROR_HEADERS_JSON
 * suggestions. Denylisted names (MIRROR_HEADER_DENYLIST), invalid names and values with control characters
 * (C0, DEL and C1 0x80-0x9f) are never suggested.
 */
export function compareHeadersForMirror(upstreamHeaders: Headers, decoyHeaders: Headers): MirrorHeaderComparison {
  const safe = (name: string, value: string) =>
    !MIRROR_HEADER_DENYLIST.has(name) && isValidHttpHeaderName(name) && !/[\x00-\x1f\x7f-\x9f]/.test(value) && value.length <= 1024;
  const suggested: Record<string, string> = {};
  const ignored: string[] = [];
  const merged: Record<string, string> = {};
  for (const [name, value] of decoyHeaders) {
    if (safe(name, value) && upstreamHeaders.has(name)) merged[canonicalHeaderName(name)] = value;
  }
  for (const [name, value] of upstreamHeaders) {
    if (!safe(name, value)) {
      ignored.push(name);
      continue;
    }
    if (decoyHeaders.get(name) !== value) {
      suggested[canonicalHeaderName(name)] = value;
      merged[canonicalHeaderName(name)] = value;
    }
  }
  const decoyOnly = [...decoyHeaders.keys()].filter((name) => !upstreamHeaders.has(name) && !MIRROR_HEADER_DENYLIST.has(name));
  return { suggested, ignored, decoyOnly, mirrorHeadersJson: JSON.stringify(merged) };
}

export interface DoctorOptions {
  target?: 'node' | 'workers';
  profile?: 'default' | 'prod';
}

/**
 * Preflight configuration validator for TokenMire deployments.
 */
export function runConfigDoctor(
  env: Record<string, string | undefined>,
  nodeVersion = typeof process !== 'undefined' && process.versions?.node ? process.versions.node : '22.18.0',
  options?: DoctorOptions,
): DoctorReport {
  const checks: DoctorCheck[] = [];

  // 1. Node.js version check (>= 22.18)
  const [major, minor] = nodeVersion.split('.').map((n: string) => Number.parseInt(n, 10) || 0);
  if (major! > 22 || (major === 22 && minor! >= 18)) {
    checks.push({ id: 'node_version', status: 'pass', message: `Node.js v${nodeVersion} supports native TypeScript.` });
  } else {
    checks.push({
      id: 'node_version',
      status: 'fail',
      message: `Node.js v${nodeVersion} is too old (requires >= 22.18.0 for native TypeScript).`,
      fix: 'Upgrade Node.js to v22.18+ or v24+.',
    });
  }

  // 2. TARPIT_SEED strength (uses identical placeholder check as configFromEnv)
  const seed = env.TARPIT_SEED?.trim() ?? '';
  if (seed === '' && options?.target === 'workers') {
    checks.push({
      id: 'tarpit_seed',
      status: 'warn',
      message: 'TARPIT_SEED is not in wrangler.toml [vars]; ensure it is configured as a Cloudflare Worker secret.',
      fix: 'Run `npx wrangler secret put TARPIT_SEED` with a unique random 32+ char value.',
    });
  } else if (isPlaceholderSeed(seed)) {
    checks.push({
      id: 'tarpit_seed',
      status: 'fail',
      message: 'TARPIT_SEED is missing or using a placeholder/default value.',
      fix: 'Run `node src/cli.ts init` or set a unique random 32+ char TARPIT_SEED.',
    });
  } else if (seed.length < 16) {
    checks.push({
      id: 'tarpit_seed',
      status: 'warn',
      message: `TARPIT_SEED is short (${seed.length} chars). Recommend >= 24 random characters.`,
      fix: 'Use a 32-character cryptographic seed.',
    });
  } else {
    checks.push({ id: 'tarpit_seed', status: 'pass', message: `TARPIT_SEED is set (${seed.length} chars).` });
  }

  // 3. DASHBOARD_TOKEN
  const dashTok = env.DASHBOARD_TOKEN?.trim() ?? '';
  if (!dashTok) {
    checks.push({
      id: 'dashboard_token',
      status: 'warn',
      message: 'DASHBOARD_TOKEN is unset — stealth Live Dashboard and SIEM pull feeds are disabled (404).',
      fix: 'Set DASHBOARD_TOKEN to a strong random secret to enable /_tarpit/dashboard and /_tarpit/siem/*.',
    });
  } else if (dashTok.length < 16) {
    checks.push({
      id: 'dashboard_token',
      status: 'warn',
      message: `DASHBOARD_TOKEN is short (${dashTok.length} chars). Recommend >= 24 characters.`,
    });
  } else {
    checks.push({ id: 'dashboard_token', status: 'pass', message: 'DASHBOARD_TOKEN is configured (stealth dashboard & SIEM feeds enabled).' });
  }

  // 4. TRUSTED_PROXY
  const proxy = env.TRUSTED_PROXY?.trim() || 'none';
  if (proxy === 'none' || proxy === 'cloudflare' || proxy === 'xff') {
    checks.push({ id: 'trusted_proxy', status: 'pass', message: `TRUSTED_PROXY="${proxy}".` });
  } else {
    checks.push({
      id: 'trusted_proxy',
      status: 'fail',
      message: `Invalid TRUSTED_PROXY="${proxy}".`,
      fix: 'Set TRUSTED_PROXY to "none", "cloudflare", or "xff".',
    });
  }

  // 5. ALERT_WEBHOOK_URL, ALERT_FORMAT & PagerDuty pairing
  const webhook = env.ALERT_WEBHOOK_URL?.trim() ?? '';
  const alertFmt = env.ALERT_FORMAT?.trim() || 'auto';
  if (!['auto', 'slack', 'discord', 'pagerduty', 'generic'].includes(alertFmt)) {
    checks.push({
      id: 'alert_format',
      status: 'fail',
      message: `Invalid ALERT_FORMAT="${alertFmt}".`,
      fix: 'Set ALERT_FORMAT to "auto", "slack", "discord", "pagerduty", or "generic".',
    });
  }
  if (!webhook) {
    checks.push({
      id: 'alert_webhook',
      status: 'warn',
      message: 'ALERT_WEBHOOK_URL is unset — alerts will log to stdout only.',
      fix: 'Set ALERT_WEBHOOK_URL to a Slack, Discord, PagerDuty, or SIEM webhook URL.',
    });
  } else if (!isValidHttpUrl(webhook)) {
    checks.push({
      id: 'alert_webhook',
      status: 'fail',
      message: `ALERT_WEBHOOK_URL is not a valid http(s) URL.`,
      fix: 'Provide a full https:// webhook URL.',
    });
  } else {
    checks.push({ id: 'alert_webhook', status: 'pass', message: 'ALERT_WEBHOOK_URL is configured and valid.' });
    if ((webhook.toLowerCase().includes('events.pagerduty.com') || alertFmt === 'pagerduty') && !(env.PAGERDUTY_ROUTING_KEY?.trim())) {
      checks.push({
        id: 'pagerduty_key',
        status: 'fail',
        message: 'PagerDuty alerting is enabled, but PAGERDUTY_ROUTING_KEY is missing.',
        fix: 'Set PAGERDUTY_ROUTING_KEY to your PagerDuty Events v2 integration key.',
      });
    }
  }

  // 6. SIEM_PUSH_URL & SIEM_PUSH_FORMAT
  const siemUrl = env.SIEM_PUSH_URL?.trim() ?? '';
  const siemFmt = env.SIEM_PUSH_FORMAT?.trim() || 'ecs';
  if (!['ndjson', 'cef', 'ecs', 'ocsf'].includes(siemFmt)) {
    checks.push({
      id: 'siem_format',
      status: 'fail',
      message: `Invalid SIEM_PUSH_FORMAT="${siemFmt}".`,
      fix: 'Set SIEM_PUSH_FORMAT to "ndjson", "cef", "ecs", or "ocsf".',
    });
  }
  if (siemUrl) {
    if (!isValidHttpUrl(siemUrl)) {
      checks.push({
        id: 'siem_push',
        status: 'fail',
        message: 'SIEM_PUSH_URL is not a valid http(s) URL.',
        fix: 'Provide a valid https:// SIEM ingestion endpoint (e.g. Splunk HEC).',
      });
    } else {
      checks.push({
        id: 'siem_push',
        status: 'pass',
        message: `SIEM_PUSH_URL configured (format=${siemFmt}).`,
      });
    }
  }

  // 6b. UPSTREAM_ORIGIN validation (optional)
  const upstream = env.UPSTREAM_ORIGIN?.trim() ?? '';
  if (upstream && !isValidHttpUrl(upstream)) {
    checks.push({
      id: 'upstream_origin',
      status: 'fail',
      message: 'UPSTREAM_ORIGIN is not a valid http(s) URL.',
      fix: 'Provide a valid https:// origin URL (e.g. https://app.example.com).',
    });
  }

  // 7. AI_PROVIDER + AI_API_KEY pairing
  const aiProvider = env.AI_PROVIDER?.trim() || 'none';
  if (aiProvider === 'none') {
    checks.push({ id: 'ai_synthesizer', status: 'pass', message: 'AI synthesizer disabled (zero external API cost; deterministic polymorphic engine active).' });
  } else if (aiProvider === 'gemini' || aiProvider === 'openai') {
    if (!env.AI_API_KEY?.trim()) {
      checks.push({
        id: 'ai_synthesizer',
        status: 'fail',
        message: `AI_PROVIDER="${aiProvider}" is enabled, but AI_API_KEY is missing.`,
        fix: 'Set AI_API_KEY (or set AI_PROVIDER=none to use the local engine).',
      });
    } else {
      checks.push({
        id: 'ai_synthesizer',
        status: 'pass',
        message: `AI synthesizer enabled (${aiProvider}, cap=${env.AI_MAX_CALLS_PER_HOUR || '30'}/hr).`,
      });
    }
  } else {
    checks.push({
      id: 'ai_synthesizer',
      status: 'fail',
      message: `Unsupported AI_PROVIDER="${aiProvider}".`,
      fix: 'Use "none", "gemini", or "openai".',
    });
  }

  // 8. MIRROR_HEADERS_JSON validation (including RFC 9110 header name syntax)
  const mirrorRaw = env.MIRROR_HEADERS_JSON?.trim() ?? '';
  if (mirrorRaw) {
    try {
      const parsed = JSON.parse(mirrorRaw) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('not an object');
      }
      const badNames = Object.entries(parsed).filter(
        ([k, v]) => !isValidHttpHeaderName(k) || typeof v !== 'string' || /[\r\n]/.test(v),
      );
      if (badNames.length > 0) {
        checks.push({
          id: 'mirror_headers',
          status: 'fail',
          message: `MIRROR_HEADERS_JSON contains invalid HTTP header name/value (${badNames.map(([k]) => k).join(', ')}).`,
          fix: 'Use valid RFC 9110 header names without spaces or control characters.',
        });
      } else {
        checks.push({ id: 'mirror_headers', status: 'pass', message: 'MIRROR_HEADERS_JSON is valid JSON.' });
      }
    } catch {
      checks.push({
        id: 'mirror_headers',
        status: 'fail',
        message: 'MIRROR_HEADERS_JSON is not a valid JSON object.',
        fix: 'Example: MIRROR_HEADERS_JSON=\'{"Server":"nginx"}\'',
      });
    }
  }

  // 9. TARPIT_MODE preset (tarpit vs stealth) and its interaction with explicit timing / HEAD parity
  const modeRaw = env.TARPIT_MODE?.trim().toLowerCase() || 'tarpit';
  const headMatch = ['true', '1', 'on', 'yes'].includes(env.HEAD_MATCH_TTFB?.trim().toLowerCase() ?? '');
  if (modeRaw === 'stealth') {
    const explicitLatency = (['BASE_TTFB_MS', 'DRIP_DELAY_MS'] as const).filter((k) => Number(env[k]?.trim() || 0) > 0);
    const explicitTtfb = explicitLatency.includes('BASE_TTFB_MS');
    checks.push({
      id: 'tarpit_mode',
      status: 'pass',
      message:
        explicitLatency.length > 0
          ? `TARPIT_MODE="stealth" (Silent Canary Mode preset, overridden by explicit ${explicitLatency.join(' and ')}; canaries, labyrinth and alerts stay active).`
          : 'TARPIT_MODE="stealth" (Silent Canary Mode: decoys answer at wire speed; canaries, labyrinth and alerts stay active).',
    });
    if (explicitLatency.length > 0) {
      const headTell =
        explicitTtfb && !headMatch
          ? ' HEAD is not delayed while GET is, which is a timing tell (HEAD_MATCH_TTFB=true closes it).'
          : '';
      checks.push({
        id: 'stealth_latency',
        status: 'warn',
        message: `TARPIT_MODE="stealth" but ${explicitLatency.join(' and ')} is set above 0, so decoys are still delayed.${headTell}`,
        fix: 'Remove BASE_TTFB_MS / DRIP_DELAY_MS (or set them to 0) for zero-latency stealth decoys.',
      });
    }
    if (headMatch) {
      if (explicitTtfb) {
        checks.push({
          id: 'head_match_ttfb',
          status: 'pass',
          message: 'HEAD_MATCH_TTFB=true is active: BASE_TTFB_MS is above 0, so HEAD waits the same TTFB as GET.',
        });
      } else if (explicitLatency.length > 0) {
        checks.push({
          id: 'head_match_ttfb',
          status: 'warn',
          message:
            'HEAD_MATCH_TTFB=true adds no HEAD delay here (BASE_TTFB_MS is 0, so there is no TTFB to match); GET bodies are still dripped by DRIP_DELAY_MS, and HEAD only mirrors GET\'s 429 at the concurrency cap.',
        });
      } else {
        checks.push({
          id: 'head_match_ttfb',
          status: 'warn',
          message: 'HEAD_MATCH_TTFB=true has no effect in stealth mode (HEAD and GET already answer at wire speed).',
        });
      }
    }
  } else if (modeRaw === 'tarpit') {
    checks.push({
      id: 'tarpit_mode',
      status: 'pass',
      message: `TARPIT_MODE="tarpit" (TTFB + drip throttling active; HEAD ${headMatch ? 'matches GET TTFB' : 'answers immediately'}).`,
    });
  } else {
    checks.push({
      id: 'tarpit_mode',
      status: 'fail',
      message: `Invalid TARPIT_MODE="${modeRaw}".`,
      fix: 'Set TARPIT_MODE to "tarpit" or "stealth".',
    });
  }

  // 10. MAX_KV_WRITES_PER_IP_PER_MIN (per-IP TARPIT_KV write budget, 0..1000)
  const kvBudgetRaw = env.MAX_KV_WRITES_PER_IP_PER_MIN?.trim() ?? '';
  if (kvBudgetRaw) {
    const kvBudget = Number(kvBudgetRaw);
    if (!Number.isInteger(kvBudget) || kvBudget < 0 || kvBudget > MAX_KV_WRITES_PER_IP_PER_MIN_LIMIT) {
      checks.push({
        id: 'kv_write_budget',
        status: 'warn',
        message: `MAX_KV_WRITES_PER_IP_PER_MIN="${kvBudgetRaw}" is not a whole number in 0..${MAX_KV_WRITES_PER_IP_PER_MIN_LIMIT}; it will be clamped or reset to the default (20).`,
        fix: `Use a whole number from 0 (KV writes off) to ${MAX_KV_WRITES_PER_IP_PER_MIN_LIMIT}.`,
      });
    } else if (kvBudget === 0) {
      checks.push({
        id: 'kv_write_budget',
        status: 'warn',
        message: 'MAX_KV_WRITES_PER_IP_PER_MIN=0 — canaries are never written to TARPIT_KV (cross-isolate replay detection is off).',
      });
    } else {
      checks.push({ id: 'kv_write_budget', status: 'pass', message: `TARPIT_KV write budget: ${kvBudget} writes per IP per minute.` });
    }
  }

  // 11. AI Honeypot v2 lures (ENABLE_AI_LURES & ROOT_LURES)
  const aiLuresRaw = env.ENABLE_AI_LURES?.trim().toLowerCase() ?? '';
  const validBoolValues = new Set(['', 'true', '1', 'on', 'yes', 'false', '0', 'off', 'no']);
  const aiLuresEnabled = aiLuresRaw === '' || !['false', '0', 'off', 'no'].includes(aiLuresRaw);
  const rootLuresRaw = env.ROOT_LURES?.trim().toLowerCase() || 'auto';
  const upstreamSet = Boolean(env.UPSTREAM_ORIGIN?.trim());
  if (!validBoolValues.has(aiLuresRaw)) {
    checks.push({
      id: 'ai_lures_flag',
      status: 'warn',
      message: `Unrecognized ENABLE_AI_LURES="${env.ENABLE_AI_LURES?.trim()}" (runtime falls back to true).`,
      fix: 'Set ENABLE_AI_LURES to "true" or "false".',
    });
  }
  const rootLuresValid = rootLuresRaw === 'auto' || rootLuresRaw === 'on' || rootLuresRaw === 'off';
  if (!rootLuresValid) {
    checks.push({
      id: 'ai_lures',
      status: 'fail',
      message: `Invalid ROOT_LURES="${rootLuresRaw}" (runtime falls back to "auto").`,
      fix: 'Set ROOT_LURES to "auto", "on", or "off".',
    });
  } else if (!aiLuresEnabled) {
    checks.push({
      id: 'ai_lures',
      status: 'pass',
      message: 'ENABLE_AI_LURES=false (MCP, LLMJacking, AI config, and OIDC lures disabled).',
    });
  } else {
    checks.push({
      id: 'ai_lures',
      status: 'pass',
      message: `AI Honeypot v2 lures enabled (MCP, LLM gateway, AI canaries, OIDC/JWKS; ROOT_LURES="${rootLuresRaw}").`,
    });
    if (rootLuresRaw === 'on' && upstreamSet) {
      checks.push({
        id: 'root_lures_upstream',
        status: 'warn',
        message: 'ROOT_LURES="on" with UPSTREAM_ORIGIN set (Cloudflare Worker) — /mcp, /v1/models, and /v1/chat/completions will be claimed ahead of your upstream.',
        fix: 'Use ROOT_LURES="auto" (default) unless your Worker upstream does not serve /mcp or /v1/*.',
      });
    }
  }

  // 12. Strict auth realism: AUTH_GATE_MODE and AUTH_GATE_GRAPHQL
  const isProd = options?.profile === 'prod';
  const gateModeRaw = env.AUTH_GATE_MODE?.trim().toLowerCase() ?? '';
  const isStealth = modeRaw === 'stealth';
  let effectiveGateMode: 'permissive' | 'strict' = 'permissive';
  if (gateModeRaw === 'strict') {
    effectiveGateMode = 'strict';
    checks.push({
      id: 'auth_gate_mode',
      status: 'pass',
      message: 'AUTH_GATE_MODE="strict" (auth-gated lures accept only credentials TokenMire issued and can verify).',
    });
  } else if (gateModeRaw === '' || gateModeRaw === 'permissive') {
    const label = gateModeRaw === '' ? 'AUTH_GATE_MODE is unset ("permissive")' : 'AUTH_GATE_MODE="permissive"';
    checks.push(
      isProd
        ? {
            id: 'auth_gate_mode',
            status: 'fail',
            message: `${label} in production profile: AUTH_GATE_MODE=strict is required so only issued, verifiable credentials unlock gated lures.`,
            fix: 'Set AUTH_GATE_MODE=strict.',
          }
        : isStealth
          ? {
              id: 'auth_gate_mode',
              status: 'warn',
              message: `${label} in stealth mode: any well-formed Basic or Bearer value opens auth-gated hops, which a careful agent can use to fingerprint the decoy.`,
              fix: 'Set AUTH_GATE_MODE=strict so only issued, verifiable credentials unlock gated lures.',
            }
          : { id: 'auth_gate_mode', status: 'pass', message: `${label}: auth-gated hops accept any plausibly shaped credential.` },
    );
  } else {
    checks.push({
      id: 'auth_gate_mode',
      status: 'fail',
      message: `Invalid AUTH_GATE_MODE="${env.AUTH_GATE_MODE?.trim()}" (runtime falls back to "permissive").`,
      fix: 'Set AUTH_GATE_MODE to "permissive" or "strict".',
    });
  }

  const gateGqlRaw = env.AUTH_GATE_GRAPHQL?.trim().toLowerCase() ?? '';
  const gqlTrue = ['true', '1', 'on', 'yes'];
  const gqlFalse = ['false', '0', 'off', 'no'];
  if (gateGqlRaw !== '' && gateGqlRaw !== 'auto' && !gqlTrue.includes(gateGqlRaw) && !gqlFalse.includes(gateGqlRaw)) {
    checks.push({
      id: 'auth_gate_graphql',
      status: 'warn',
      message: `Unrecognized AUTH_GATE_GRAPHQL="${env.AUTH_GATE_GRAPHQL?.trim()}" (runtime falls back to "false": GraphQL is not gated).`,
      fix: 'Set AUTH_GATE_GRAPHQL to "auto", "true", or "false".',
    });
  } else {
    const gqlGated =
      gqlTrue.includes(gateGqlRaw) || (gateGqlRaw === 'auto' && (effectiveGateMode === 'strict' || isStealth));
    const how = effectiveGateMode === 'strict' ? 'a verified credential' : 'a plausibly shaped credential';
    checks.push({
      id: 'auth_gate_graphql',
      status: 'pass',
      message: gqlGated
        ? `AUTH_GATE_GRAPHQL="${gateGqlRaw}": GraphQL queries require ${how} (401 UNAUTHENTICATED otherwise).`
        : `AUTH_GATE_GRAPHQL="${gateGqlRaw || 'false'}": GraphQL answers without a credential.`,
    });
  }

  // 12b. Strict mode needs the ES256 login key, which is only derived while the AI lures are on (review P2.7)
  if (effectiveGateMode === 'strict' && !aiLuresEnabled) {
    checks.push({
      id: 'strict_ai_lures',
      status: 'warn',
      message:
        'AUTH_GATE_MODE="strict" with ENABLE_AI_LURES=false: logins issue unsigned placeholder tokens, so a token works on the issuing isolate (and via TARPIT_KV) but gets 401 on any other isolate.',
      fix: 'Keep ENABLE_AI_LURES=true with AUTH_GATE_MODE=strict so login tokens are ES256-signed and verify statelessly.',
    });
  }

  // 12c. BYO real honey credentials (G1)
  const honeyAkid = env.HONEY_AWS_ACCESS_KEY_ID?.trim() ?? '';
  const honeySecret = env.HONEY_AWS_SECRET_ACCESS_KEY?.trim() ?? '';
  if (Boolean(honeyAkid) !== Boolean(honeySecret)) {
    checks.push({
      id: 'honey_aws_pair',
      status: 'warn',
      message: `Only ${honeyAkid ? 'HONEY_AWS_ACCESS_KEY_ID' : 'HONEY_AWS_SECRET_ACCESS_KEY'} is set: the BYO AWS pair is not embedded in decoys (its replay is still detected).`,
      fix: 'Set both HONEY_AWS_ACCESS_KEY_ID and HONEY_AWS_SECRET_ACCESS_KEY, or neither.',
    });
  } else if (honeyAkid && !/^(?:AKIA|ASIA)[A-Z2-7]{16}$/.test(honeyAkid)) {
    checks.push({
      id: 'honey_aws_pair',
      status: 'warn',
      message: 'HONEY_AWS_ACCESS_KEY_ID does not look like an AWS access key id (AKIA + 16 chars).',
      fix: 'Use the access key id of a dedicated, permissionless IAM honey user.',
    });
  }
  const honeyNames = ['HONEY_AWS_ACCESS_KEY_ID', 'HONEY_AWS_SECRET_ACCESS_KEY', 'HONEY_GITHUB_TOKEN', 'HONEY_OPENAI_API_KEY', 'HONEY_ANTHROPIC_API_KEY'];
  const honeySet = honeyNames.filter((n) => env[n]?.trim());
  const honeyShort = honeySet.filter((n) => (env[n]?.trim().length ?? 0) < 12 || /[\s"'\\]/.test(env[n]!.trim()));
  if (honeyShort.length > 0) {
    checks.push({
      id: 'honey_values',
      status: 'warn',
      message: `${honeyShort.join(', ')} ignored: honey values must be at least 12 characters with no whitespace or quotes.`,
    });
  } else if (honeySet.length > 0) {
    checks.push({
      id: 'honey_values',
      status: 'pass',
      message: `BYO honey credentials configured (${honeySet.join(', ')}); replays are detected statelessly and only masked hints reach telemetry.`,
    });
  }

  // 12d. Workers epoch-refresh drift guard & REQUIRE_PERSISTENT_SEED & DASHBOARD_ALLOW_QUERY_TOKEN
  if (options?.target === 'workers') {
    const rawCooldown = env.EPOCH_REFRESH_COOLDOWN_MIN?.trim() ?? '';
    const parsedCooldown = rawCooldown === '' ? 0 : Number(rawCooldown);
    if (Number.isFinite(parsedCooldown) && parsedCooldown > 0) {
      checks.push({
        id: 'epoch_refresh_workers',
        status: isProd ? 'fail' : 'warn',
        message: `EPOCH_REFRESH_COOLDOWN_MIN="${rawCooldown}" on Workers can cause per-isolate epoch drift after a critical hit.`,
        fix: 'Remove EPOCH_REFRESH_COOLDOWN_MIN from wrangler.toml (or set it to "0") so every isolate stays on the same path catalog.',
      });
    }
  }

  const reqSeedRaw = env.REQUIRE_PERSISTENT_SEED?.trim().toLowerCase() ?? '';
  if (['true', '1', 'on', 'yes'].includes(reqSeedRaw)) {
    checks.push({
      id: 'require_persistent_seed',
      status: 'pass',
      message: 'REQUIRE_PERSISTENT_SEED=true: runtime refuses to generate an ephemeral seed if TARPIT_SEED is missing or placeholder.',
    });
  } else if (isProd) {
    checks.push({
      id: 'require_persistent_seed',
      status: 'fail',
      message: 'REQUIRE_PERSISTENT_SEED is not enabled in production profile: missing or placeholder TARPIT_SEED would fall back to an ephemeral per-isolate seed.',
      fix: 'Set REQUIRE_PERSISTENT_SEED=true so deployments fail closed if TARPIT_SEED is missing.',
    });
  }

  const queryTokRaw = env.DASHBOARD_ALLOW_QUERY_TOKEN?.trim().toLowerCase() ?? '';
  const queryTokTrue = ['true', '1', 'on', 'yes'].includes(queryTokRaw);
  const queryTokFalse = ['false', '0', 'off', 'no'].includes(queryTokRaw);
  if (queryTokRaw !== '' && !queryTokTrue && !queryTokFalse) {
    checks.push({
      id: 'dashboard_query_token',
      status: 'warn',
      message: `Unrecognized DASHBOARD_ALLOW_QUERY_TOKEN="${env.DASHBOARD_ALLOW_QUERY_TOKEN?.trim()}" (runtime uses mode default).`,
      fix: 'Set DASHBOARD_ALLOW_QUERY_TOKEN to "true" or "false".',
    });
  } else if (queryTokTrue && (effectiveGateMode === 'strict' || isProd)) {
    checks.push({
      id: 'dashboard_query_token',
      status: isProd ? 'fail' : 'warn',
      message: 'DASHBOARD_ALLOW_QUERY_TOKEN=true allows ?token= in URLs (leaks into access logs and browser history).',
      fix: 'Remove DASHBOARD_ALLOW_QUERY_TOKEN (defaults to false under strict) and use Authorization: Bearer or POST /_tarpit/dashboard.',
    });
  } else if (queryTokRaw !== '') {
    checks.push({
      id: 'dashboard_query_token',
      status: 'pass',
      message: queryTokFalse
        ? 'DASHBOARD_ALLOW_QUERY_TOKEN=false: ?token= query login is disabled (Bearer header, cookie, or POST required).'
        : 'DASHBOARD_ALLOW_QUERY_TOKEN=true: ?token= query login is enabled.',
    });
  }

  // 13. Numeric tuning bounds (catch typos, overflows, and TRUSTED_PROXY_HOPS=0)
  const numericBounds: Array<[string, number, number]> = [
    ['BASE_TTFB_MS', 0, 60_000],
    ['DRIP_DELAY_MS', 0, 10_000],
    ['DRIP_CHUNKS', 1, 100],
    ['DECOYS_PER_CATEGORY', 1, 50],
    ['MAX_CONCURRENT_PER_IP', 1, 1000],
    ['MAX_GLOBAL_CONCURRENT_STREAMS', 1, 10_000],
    ['THROTTLE_AFTER_HITS', 1, 100],
    ['TRUSTED_PROXY_HOPS', 1, 10],
    ['UPSTREAM_TIMEOUT_MS', UPSTREAM_TIMEOUT_MS_MIN, UPSTREAM_TIMEOUT_MS_MAX],
  ];
  for (const [name, min, max] of numericBounds) {
    const raw = env[name]?.trim() ?? '';
    if (!raw) continue;
    const val = Number(raw);
    if (!Number.isFinite(val) || !Number.isInteger(val) || val < min || val > max) {
      checks.push({
        id: `num_${name.toLowerCase()}`,
        status: 'warn',
        message: `${name}="${raw}" is outside ${min}..${max} (runtime clamps or falls back to default).`,
        fix: `Set ${name} to a whole number between ${min} and ${max}.`,
      });
    }
  }

  const passCount = checks.filter((c) => c.status === 'pass').length;
  const warnCount = checks.filter((c) => c.status === 'warn').length;
  const failCount = checks.filter((c) => c.status === 'fail').length;

  return {
    ok: failCount === 0,
    passCount,
    warnCount,
    failCount,
    checks,
  };
}
