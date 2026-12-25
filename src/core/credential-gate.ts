/**
 * Credential extraction and auth gating for protocol lures: which credential a request presents, whether
 * it is plausibly shaped, which hops are auth-gated, the 401 decoys, and redaction of credential-named
 * query parameters / body fields before anything is logged. Pure functions, zero dependencies.
 */
import type { DecoyPayload } from './decoy-responses.ts';
import type { TarpitConfig } from './types.ts';

const TEXT_ENCODER = new TextEncoder();

const AUTH_HEADER_NAMES = [
  'authorization',
  'x-api-key',
  'x-auth-token',
  'x-vault-token',
  'x-api-token',
  'cookie',
  'x-goog-api-key',
  'api-key',
] as const;
const AUTH_QUERY_PARAMS = ['key', 'token', 'api_key'] as const;

/** Matched against the percent-decoded parameter name, so an encoded name (%6bey) cannot slip through. */
const SENSITIVE_PARAM_RE = /^(?:key|token|api[-_]?key|access_token|id_token|refresh_token|client_secret|code|password|secret)$/i;
const REDACTED = '[redacted]';

/** Query string rebuilt from the parsed parameters with every credential-named value redacted. */
export function redactQuery(url: URL): string {
  if (!url.search) return '';
  const parts: string[] = [];
  for (const [name, value] of url.searchParams) {
    parts.push(`${encodeURIComponent(name)}=${SENSITIVE_PARAM_RE.test(name.trim()) ? REDACTED : encodeURIComponent(value)}`);
  }
  return `?${parts.join('&')}`;
}

/** Redacts credential-named fields of form-encoded or JSON bodies before storing capturedSnippet. */
export function redactFormBody(body: string): string {
  const head = body.trimStart();
  if (head.startsWith('{') || head.startsWith('[')) {
    return body.replace(
      /("(?:key|token|api[-_]?key|access_token|id_token|refresh_token|client_secret|code|password|secret)"\s*:\s*)"(?:\\.|[^"\\])*"/gi,
      `$1"${REDACTED}"`,
    );
  }
  if (!body.includes('=')) return body;
  return body
    .split('&')
    .map((pair) => {
      const eq = pair.indexOf('=');
      if (eq <= 0) return pair;
      let name = pair.slice(0, eq);
      try {
        name = decodeURIComponent(name.replace(/\+/g, ' '));
      } catch {
        // malformed percent-encoding: match the raw name
      }
      return SENSITIVE_PARAM_RE.test(name.trim()) ? `${pair.slice(0, eq)}=${REDACTED}` : pair;
    })
    .join('&');
}

/** Bearer token or API key a request presents to a protocol lure (bounded; never logged in full). */
export function presentedCredential(request: Request, url: URL): string | undefined {
  const bearer = /^Bearer\s+(\S+)$/i.exec((request.headers.get('authorization') ?? '').slice(0, 4200).trim());
  if (bearer) return bearer[1]!.slice(0, 4096);
  for (const name of ['x-api-key', 'api-key', 'x-goog-api-key']) {
    const val = request.headers.get(name)?.trim();
    if (val) return val.slice(0, 4096);
  }
  return url.searchParams.get('key')?.slice(0, 4096) || undefined;
}

export async function sha256Hex8(value: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', TEXT_ENCODER.encode(value)));
  return Array.from(digest.subarray(0, 4), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function isAlgNoneOrEmptySigJwt(token: string): boolean {
  if (!token.startsWith('eyJ')) return false;
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  if (!parts[2] || parts[2].length < 8) return true;
  try {
    const b64 = parts[0]!.replace(/-/g, '+').replace(/_/g, '/');
    const hdr = JSON.parse(atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4))) as { alg?: unknown };
    return typeof hdr.alg === 'string' && hdr.alg.toLowerCase() === 'none';
  } catch {
    return false;
  }
}

export function isOurEs256JwtShape(token: string): boolean {
  if (!token.startsWith('eyJ')) return false;
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  try {
    const b64 = parts[0]!.replace(/-/g, '+').replace(/_/g, '/');
    const hdr = JSON.parse(atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4))) as { alg?: unknown; kid?: unknown };
    return hdr.alg === 'ES256' && typeof hdr.kid === 'string' && hdr.kid.startsWith('k_');
  } catch {
    return false;
  }
}

function isPlausibleCredentialValue(val: string): boolean {
  const trimmed = val.trim();
  if (!trimmed) return false;
  const bearerMatch = /^Bearer\s+(\S{12,})$/i.exec(trimmed);
  if (bearerMatch) {
    return !isAlgNoneOrEmptySigJwt(bearerMatch[1]!);
  }
  if (/^Basic\s+[A-Za-z0-9+/=]{8,}$/i.test(trimmed)) return true;
  if (/^AKIA[A-Z2-7]{16}$/.test(trimmed)) return true;
  if (/^(?:sk_live_|ghs_|ghp_|npm_|hvs\.|sk-proj-|xoxb-|SG\.|TmpAdm!|rec-)\S{6,}$/.test(trimmed)) return true;
  // Cookie header: require at least one cookie value >= 16 chars (rejects junk like "a=b")
  if (trimmed.includes('=')) {
    return trimmed.split(';').some((pair) => {
      const eq = pair.indexOf('=');
      return eq > 0 && pair.slice(eq + 1).trim().length >= 16;
    });
  }
  // Standalone API key / query token: require >= 12 non-whitespace chars
  return /^\S{12,}$/.test(trimmed);
}

/** True when the request carries a plausibly shaped auth credential (rejects junk like "a=b" or "x"). */
export function hasAuthCredentials(request: Request, url: URL): boolean {
  for (const name of AUTH_HEADER_NAMES) {
    const val = request.headers.get(name);
    if (val && isPlausibleCredentialValue(val)) return true;
  }
  for (const param of AUTH_QUERY_PARAMS) {
    const val = url.searchParams.get(param);
    if (val && isPlausibleCredentialValue(val)) return true;
  }
  return false;
}

/** Labyrinth hops under /secrets/ or /credentials/ (or every hop when authGateLabyrinth is on) require auth. */
export function isAuthGatedHop(config: TarpitConfig, url: URL): boolean {
  if (config.authGateLabyrinth) return true;
  const segmented = `${url.pathname.toLowerCase().replace(/\/+$/, '')}/`;
  return segmented.includes('/secrets/') || segmented.includes('/credentials/');
}

/**
 * True when GraphQL execution requires a credential: AUTH_GATE_GRAPHQL 'true', or 'auto' while
 * authGateMode is 'strict' or tarpitMode is 'stealth'. Default 'false' keeps GraphQL open.
 */
export function isGraphqlAuthGated(config: TarpitConfig): boolean {
  const mode = config.authGateGraphql ?? 'false';
  if (mode === 'true') return true;
  if (mode === 'auto') return config.authGateMode === 'strict' || config.tarpitMode === 'stealth';
  return false;
}

/**
 * Exact credential values a request presents, deduplicated, in a fixed priority order: the token after an
 * auth scheme (or the raw value) of each non-cookie auth header, then the credential query parameters, then
 * each cookie value. Cookies come last because a client can send any number of them. Strict mode only
 * accepts a canary found here verbatim, so a known value buried inside some other string (or a jti inside a
 * forged JWT) unlocks nothing.
 */
export function presentedCredentialList(request: Request, url: URL): string[] {
  const out = new Set<string>();
  const add = (v: string | null | undefined) => {
    const t = v?.trim();
    if (t) out.add(t.slice(0, 4096));
  };
  for (const name of AUTH_HEADER_NAMES) {
    if (name === 'cookie') continue;
    const raw = request.headers.get(name)?.slice(0, 4200).trim();
    if (!raw) continue;
    const scheme = /^(?:Bearer|Token)\s+(\S+)$/i.exec(raw);
    add(scheme ? scheme[1] : raw);
  }
  for (const param of AUTH_QUERY_PARAMS) add(url.searchParams.get(param));
  const cookie = request.headers.get('cookie')?.slice(0, 4200).trim();
  if (cookie) {
    for (const pair of cookie.split(';')) {
      const eq = pair.indexOf('=');
      if (eq > 0) add(pair.slice(eq + 1));
    }
  }
  return [...out];
}

export function buildGraphqlUnauthorizedPayload(): DecoyPayload {
  return {
    status: 401,
    contentType: 'application/json; charset=utf-8',
    cacheControl: 'no-store',
    headers: { 'WWW-Authenticate': 'Bearer realm="graphql"' },
    body: JSON.stringify({ errors: [{ message: 'Authentication required', extensions: { code: 'UNAUTHENTICATED' } }] }),
  };
}

export function buildUnauthorizedPayload(): DecoyPayload {
  return {
    status: 401,
    contentType: 'application/json; charset=utf-8',
    cacheControl: 'no-store',
    headers: { 'WWW-Authenticate': 'Bearer realm="api"' },
    body: JSON.stringify({ error: 'unauthorized', message: 'Valid bearer token or API key required.' }),
  };
}

/** Cheap substring-gate text (query, body, bounded auth headers) checked before any candidate regex scan. */
export function replayGateHaystack(request: Request, url: URL, bodyText: string): string {
  let haystack = `${url.search}\n${bodyText}`;
  for (const name of AUTH_HEADER_NAMES) {
    const val = request.headers.get(name);
    if (val) haystack += `\n${val.slice(0, 4096)}`;
  }
  return haystack;
}
