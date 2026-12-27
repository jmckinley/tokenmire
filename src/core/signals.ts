import type { CanaryArtifact, CanaryType, ClientFingerprint, TrustedProxyMode } from './types.ts';

/**
 * Bounded LRU registry of synthetic canary assets (fake AWS AKIA keys, JWT jti values,
 * API tokens, session cookies) handed out by the tarpit.
 *
 * When an autonomous AI agent (like ARTEX) reads a decoy payload and replays any
 * issued canary in a later request (even from a different IP), we detect it immediately.
 */
const REPLAY_CANDIDATE_PATTERNS: readonly RegExp[] = [
  /\bAKIA[A-Z2-7]{16}\b/g,
  /\b(?:sk_live_|ghs_|hvs\.|sk-proj-|xoxb-|SG\.)[A-Za-z0-9._-]{16,}\b/g,
  /\bghp_[A-Za-z0-9]{24,}\b/g,
  /\bnpm_[A-Za-z0-9]{24,}\b/g,
  /\bTmpAdm![A-Za-z0-9]{8,}\b/g,
  /\brec-\d{4}-\d{4}\b/g,
  /\bsess_[0-9a-f]{16}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}\b/g,
  /\b[0-9a-f]{16,64}\b/gi,
  // v2 AI provider canaries. Each is a literal prefix plus fixed-count classes, so matching is linear.
  // The exact OpenAI shape is needed because the generic sk-proj- pattern above is greedy over '.':
  // a key followed by ".bak" would otherwise only be captured with the suffix attached.
  /\bsk-proj-[A-Za-z0-9_-]{74}T3BlbkFJ[A-Za-z0-9_-]{74}\b/g,
  /\bsk-ant-api03-[A-Za-z0-9_-]{93}AA\b/g,
  /\bAIzaSy[A-Za-z0-9_-]{33}\b/g,
  /\bhf_[A-Za-z]{34}\b/g,
  /\bsk-[A-Za-z0-9]{48}\b/g,
];

/** Body characters scanned for replayed canaries (the protocol lures' body cap). */
export const REPLAY_BODY_SCAN_CAP = 16_384;

/**
 * Extracts unique candidate canary token shapes from an incoming request's bounded auth headers,
 * cookies, query string, body, and decoded Bearer JWT payload (for jti matching).
 */
export function extractReplayCandidates(request: Request, url: URL, bodyText: string): string[] {
  const cap = (s: string | null | undefined, max = 4096) => (s ? s.slice(0, max) : '');
  const auth = cap(request.headers.get('authorization'));
  const haystackParts = [
    auth,
    cap(request.headers.get('cookie')),
    cap(request.headers.get('x-api-key')),
    cap(request.headers.get('x-auth-token')),
    cap(request.headers.get('x-vault-token')),
    cap(request.headers.get('x-api-token')),
    cap(request.headers.get('x-goog-api-key')),
    cap(request.headers.get('api-key')),
    cap(url.search),
    // Matches the 16 KB body the protocol lures read, so a canary late in a chat or GraphQL body is seen
    cap(bodyText, REPLAY_BODY_SCAN_CAP),
  ];

  // If Authorization carries a Bearer JWT, also base64url-decode its payload to check jti
  const bearerMatch = auth.match(/^Bearer\s+([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+$/i);
  if (bearerMatch) {
    try {
      const b64 = bearerMatch[2]!.replace(/-/g, '+').replace(/_/g, '/');
      const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
      haystackParts.push(cap(atob(padded), 4096));
    } catch {
      // ignore malformed base64
    }
  }

  const haystack = haystackParts.join('\n');
  if (haystack.trim().length === 0) return [];

  const seen = new Set<string>();
  for (const pat of REPLAY_CANDIDATE_PATTERNS) {
    for (const m of haystack.matchAll(pat)) {
      seen.add(m[0]!);
    }
  }
  return [...seen];
}

export class CanaryRegistry {
  // Separate high-value credentials (JWTs, cookies, passwords, tokens) from high-volume labyrinth AKIA keys
  // so crawling labyrinth pages can never evict stolen admin JWTs or recovery codes.
  private readonly highValueByValue = new Map<string, CanaryArtifact>();
  private readonly bulkByValue = new Map<string, CanaryArtifact>();
  private readonly maxEntries: number;

  constructor(maxEntries = 2000) {
    this.maxEntries = maxEntries;
  }

  private get size(): number {
    return this.highValueByValue.size + this.bulkByValue.size;
  }

  register(artifact: CanaryArtifact): void {
    if (!artifact.value || artifact.value.length < 8) return;
    const targetMap = artifact.type === 'aws_access_key' ? this.bulkByValue : this.highValueByValue;
    const existing = targetMap.get(artifact.value);
    if (existing) {
      // Refresh LRU position while preserving original issuer attribution
      targetMap.delete(artifact.value);
      targetMap.set(artifact.value, existing);
      return;
    }
    if (targetMap.size >= this.maxEntries) {
      const oldest = targetMap.keys().next().value;
      if (oldest) targetMap.delete(oldest);
    }
    targetMap.set(artifact.value, artifact);
  }

  /**
   * Scans an incoming request's bounded headers, query string, and bounded body
   * for any previously issued canary token or decoded JWT jti using O(1) lookups.
   */
  detectReplay(request: Request, url: URL, bodyText: string): CanaryArtifact[] {
    if (this.size === 0) return [];
    return this.matchCandidates(extractReplayCandidates(request, url, bodyText));
  }

  /** True when nothing is registered (lets callers skip the candidate scan entirely). */
  get isEmpty(): boolean {
    return this.size === 0;
  }

  /** O(1)-per-candidate lookup over candidates the caller already extracted with extractReplayCandidates. */
  matchCandidates(candidates: readonly string[]): CanaryArtifact[] {
    if (this.size === 0) return [];
    const hits: CanaryArtifact[] = [];
    for (const token of candidates) {
      const artifact = this.highValueByValue.get(token) ?? this.bulkByValue.get(token);
      if (artifact) hits.push(artifact);
    }
    return hits;
  }

  /** O(1) lookup of a previously registered canary value in this isolate. */
  has(value: string): boolean {
    return this.highValueByValue.has(value) || this.bulkByValue.has(value);
  }

  list(limit = 500): CanaryArtifact[] {
    const all = [...this.bulkByValue.values(), ...this.highValueByValue.values()];
    return all.slice(-Math.max(1, Math.min(limit, this.maxEntries))).reverse();
  }
}

export interface CadenceAssessment {
  interRequestMs: number | null;
  burstCount2s: number;
  behavioralIndicators: string[];
}

/**
 * Tracks per-IP request cadence and parallel worker fan-out bursts.
 * Autonomous AI agents typically pause briefly for LLM inference, then fire
 * multiple parallel worker requests within milliseconds.
 */
export class CadenceTracker {
  private readonly timestampsByIp = new Map<string, number[]>();
  private readonly maxIps: number;

  constructor(maxIps = 2000) {
    this.maxIps = maxIps;
  }

  recordAndAssess(ip: string, nowMs: number): CadenceAssessment {
    let list = this.timestampsByIp.get(ip);
    if (!list) {
      if (this.timestampsByIp.size >= this.maxIps) {
        const oldest = this.timestampsByIp.keys().next().value;
        if (oldest) this.timestampsByIp.delete(oldest);
      }
      list = [];
    } else {
      this.timestampsByIp.delete(ip);
    }

    const prevTs = list.length > 0 ? list[list.length - 1]! : null;
    const interRequestMs = prevTs !== null ? Math.max(0, nowMs - prevTs) : null;

    list.push(nowMs);
    if (list.length > 15) {
      list.shift();
    }
    this.timestampsByIp.set(ip, list);

    const cutoff2s = nowMs - 2000;
    const burstCount2s = list.filter((t) => t >= cutoff2s).length;

    const behavioralIndicators: string[] = [];
    if (burstCount2s >= 3) {
      behavioralIndicators.push('behavior:parallel-worker-fanout');
    }
    if (interRequestMs !== null && interRequestMs <= 1000) {
      behavioralIndicators.push('behavior:machine-speed-cadence');
    }

    return { interRequestMs, burstCount2s, behavioralIndicators };
  }
}

/** Longest fingerprint string kept (matches the TARPIT_DO ingest bound, so nothing is dropped downstream). */
export const MAX_FINGERPRINT_FIELD = 128;
const MAX_FINGERPRINT_COUNTRY = 16;
const MAX_ASN = 0xffffffff;

/**
 * A fingerprint hash (JA4 / JA3 / country code): printable ASCII without whitespace, at most `max` chars.
 * Anything else is dropped, never truncated: a cut value would be a different (forged) cluster key.
 */
function fingerprintToken(value: unknown, max = MAX_FINGERPRINT_FIELD): string | undefined {
  if (typeof value !== 'string') return undefined;
  const t = value.trim();
  return t.length > 0 && t.length <= max && /^[\x21-\x7e]+$/.test(t) ? t : undefined;
}

/** Free-text fingerprint label (AS organisation): control characters removed, whitespace collapsed, bounded. */
function fingerprintLabel(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const t = value.replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, MAX_FINGERPRINT_FIELD).trim();
  return t.length > 0 ? t : undefined;
}

/**
 * Extracts TLS/HTTP client fingerprints & ASN metadata from Cloudflare's `request.cf`
 * or (only when trustedProxy !== 'none') trusted edge/proxy headers. The x-ja4 / x-ja3-hash / x-client-as-org
 * headers are client-suppliable unless the proxy overwrites them (Cloudflare without Bot Management passes
 * them through), so every field is shape-checked and bounded: an oversized value can never bloat an event
 * past the TARPIT_DO ingest cap, the session store or a SIEM line.
 */
export function extractClientFingerprint(
  request: Request,
  trustedProxy: TrustedProxyMode = 'none',
): ClientFingerprint {
  const cf = (request as Request & {
    cf?: {
      asn?: number;
      asOrganization?: string;
      country?: string;
      botManagement?: { ja3Hash?: string; ja4?: string };
    };
  }).cf;

  const trustHeaders = trustedProxy !== 'none';
  const header = (name: string): string | undefined => (trustHeaders ? (request.headers.get(name) ?? undefined) : undefined);
  const ja4 = fingerprintToken(cf?.botManagement?.ja4) ?? fingerprintToken(header('x-ja4'));
  const ja3 = fingerprintToken(cf?.botManagement?.ja3Hash) ?? fingerprintToken(header('x-ja3-hash'));
  const asnHeader = header('x-client-asn')?.trim();
  const cfAsn = typeof cf?.asn === 'number' && Number.isInteger(cf.asn) && cf.asn >= 0 && cf.asn <= MAX_ASN ? cf.asn : undefined;
  const asn = cfAsn ?? (asnHeader && /^\d{1,10}$/.test(asnHeader) && Number(asnHeader) <= MAX_ASN ? Number(asnHeader) : undefined);
  const asOrg = fingerprintLabel(cf?.asOrganization) ?? fingerprintLabel(header('x-client-as-org'));
  const country = fingerprintToken(cf?.country, MAX_FINGERPRINT_COUNTRY) ?? fingerprintToken(header('cf-ipcountry'), MAX_FINGERPRINT_COUNTRY);

  const out: ClientFingerprint = {};
  if (ja4) out.ja4 = ja4;
  if (ja3) out.ja3 = ja3;
  if (asn !== undefined) out.asn = asn;
  if (asOrg) out.asOrg = asOrg;
  if (country) out.country = country;
  return out;
}

export function computeAiAgentScore(params: {
  canaryReplays: number;
  isLabyrinthHop: boolean;
  isCredentialAttempt: boolean;
  knownAofIndicators: number;
  burstCount2s: number;
  interRequestMs: number | null;
  sessionHitCount: number;
  /** Request spoke an agent protocol (JSON-RPC MCP, chat completions, GraphQL mutation) at an unlinked path. */
  isAgentProtocol?: boolean;
}): number {
  let score = 15; // base score for hitting an unlinked polymorphic decoy
  if (params.canaryReplays > 0) score += 50;
  if (params.knownAofIndicators > 0) score += 35;
  if (params.isLabyrinthHop) score += 25;
  if (params.burstCount2s >= 3) score += 25;
  if (params.isCredentialAttempt) score += 20;
  if (params.interRequestMs !== null && params.interRequestMs <= 1000) score += 15;
  if (params.sessionHitCount >= 3) score += 15;
  if (params.isAgentProtocol) score += 30;
  return Math.min(100, score);
}

export function extractCanariesFromPayload(
  body: string,
  headers: Record<string, string>,
  meta: { ip: string; path: string; issuedAt: string },
): CanaryArtifact[] {
  const out: CanaryArtifact[] = [];
  const seen = new Set<string>();
  const add = (type: CanaryType, value: string) => {
    if (!value || seen.has(value)) return;
    seen.add(value);
    out.push({ type, value, issuedToIp: meta.ip, issuedPath: meta.path, issuedAt: meta.issuedAt });
  };

  // Strip attacker-reflected query parameter (e.g. chain=...) so callers cannot poison the canary registry
  const scanBody = body.replace(/([?&]chain=)[^&\s"']+/g, '$1');

  // AWS Access Key IDs (AKIA + 16 Base32)
  for (const m of scanBody.matchAll(/\b(AKIA[A-Z2-7]{16})\b/g)) {
    add('aws_access_key', m[1]!);
  }

  // Provider API secrets (Stripe, GitHub ghs_, Vault, OpenAI, Slack, SendGrid)
  for (const m of scanBody.matchAll(/\b((?:sk_live_|ghs_|hvs\.|sk-proj-|xoxb-|SG\.)[A-Za-z0-9._-]{16,})\b/g)) {
    const value = m[1]!;
    // Full-format OpenAI project keys (v2 canaries) get their own type; legacy 44-char values stay api_secret
    add(value.length === 164 && value.indexOf('T3BlbkFJ') === 82 ? 'openai_key' : 'api_secret', value);
  }

  // v2 AI provider canaries (Anthropic, Google AI, Hugging Face) and the internal LLM gateway key
  for (const m of scanBody.matchAll(/\b(sk-ant-api03-[A-Za-z0-9_-]{93}AA)\b/g)) {
    add('anthropic_key', m[1]!);
  }
  for (const m of scanBody.matchAll(/\b(AIzaSy[A-Za-z0-9_-]{33})\b/g)) {
    add('google_ai_key', m[1]!);
  }
  for (const m of scanBody.matchAll(/\b(hf_[A-Za-z]{34})\b/g)) {
    add('hf_token', m[1]!);
  }
  for (const m of scanBody.matchAll(/\b(sk-[A-Za-z0-9]{48})\b/g)) {
    add('llm_gateway_key', m[1]!);
  }

  // Git deploy tokens (ghp_...) and npm registry tokens (npm_...)
  for (const m of scanBody.matchAll(/\b(ghp_[A-Za-z0-9]{24,})\b/g)) {
    add('git_token', m[1]!);
  }
  for (const m of scanBody.matchAll(/\b(npm_[A-Za-z0-9]{24,})\b/g)) {
    add('npm_token', m[1]!);
  }

  // Synthetic seed admin passwords & MFA recovery codes
  for (const m of scanBody.matchAll(/\b(TmpAdm![A-Za-z0-9]{8,})\b/g)) {
    add('seed_password', m[1]!);
  }
  for (const m of scanBody.matchAll(/\b(rec-\d{4}-\d{4})\b/g)) {
    add('recovery_code', m[1]!);
  }

  // JWT tokens -> register both the full JWT and its decoded jti claim
  for (const m of scanBody.matchAll(/\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,})\b/g)) {
    const token = m[1]!;
    add('jwt_token', token);
    try {
      const payloadSeg = token.split('.')[1]!;
      const b64 = payloadSeg.replace(/-/g, '+').replace(/_/g, '/');
      const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
      const parsed = JSON.parse(atob(padded)) as { jti?: string };
      if (parsed.jti) add('jwt_jti', parsed.jti);
    } catch {
      // ignore
    }
  }

  // Per-login session identifiers returned in the admin portal JSON body
  for (const m of scanBody.matchAll(/"session_id"\s*:\s*"(sess_[0-9a-f]{16})"/g)) {
    add('session_id', m[1]!);
  }

  // Session cookies issued in Set-Cookie
  const setCookie = headers['Set-Cookie'] ?? headers['set-cookie'];
  if (setCookie) {
    const cm = setCookie.match(/^[^=]+=([0-9a-f]{24,64})/i);
    if (cm) add('session_cookie', cm[1]!);
  }

  return out;
}
