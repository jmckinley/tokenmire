/**
 * Shared request context and small helpers for the v2 protocol lures (MCP, LLM gateway, AI config,
 * OIDC, GraphQL resolver). Lure generators are pure and synchronous: no network, no state.
 */
import type { TenantAiStack } from './ai-canaries.ts';
import type { OidcPublicJwk } from './crypto-keys.ts';
import type { DecoyPayload } from './decoy-responses.ts';
import type { LureIndex } from './lure-paths.ts';
import type { CanaryType, GeneratedDecoy, TarpitConfig } from './types.ts';

/** Per-request facts only the engine knows (headers, presented credential, precomputed keys). */
export interface LureRequestInfo {
  /** `${scheme}://${host}` with a sanitised host. Every absolute URL a lure emits starts with it. */
  origin?: string;
  accept?: string;
  mcpProtocolVersion?: string;
  /** Raw Bearer token / API key the request presented, if any. Never logged or echoed in full. */
  credential?: string;
  /** Whether the request carried an HTTP Basic Authorization header (e.g. OIDC client_secret_basic). */
  hasBasicAuth?: boolean;
  /** Types of the issued canaries that the presented credential matched (empty = foreign or none). */
  unlockTypes?: CanaryType[];
  /** Public JWKS entries (current window, then previous window). */
  oidcJwks?: OidcPublicJwk[];
  /** Key id of the signing key for the matched window: login tokens are minted for (and re-signed with) it. */
  oidcKid?: string;
}

export interface LureContext extends LureRequestInfo {
  config: TarpitConfig;
  decoy: GeneratedDecoy;
  url: URL;
  /** Upper-case HTTP method. */
  method: string;
  bodyText: string;
  bodyTruncated: boolean;
  requestContentType?: string;
  nowMs: number;
  windowId: number;
  /** Start of the matched rotation window (anchor for deterministic timestamps and row counts). */
  windowStartMs: number;
  origin: string;
  tenantDomain: string;
  index: LureIndex;
  stack: TenantAiStack;
  unlockTypes: CanaryType[];
  adminPortalPath?: string;
}

const SAFE_HOST_RE = /^[a-z0-9.-]{1,253}(?::\d{1,5})?$/;

/** Builds the emitted-URL origin from the Host header, falling back to the parsed URL when it looks unsafe. */
export function safeOrigin(url: URL, hostHeader?: string | null): string {
  const host = (hostHeader ?? '').trim().toLowerCase();
  return `${url.protocol}//${SAFE_HOST_RE.test(host) ? host : url.host}`;
}

/** Lowercase hex from `byteLen` CSPRNG bytes (request ids and other values a real server mints fresh). */
export function freshHex(byteLen: number): string {
  let out = '';
  for (const b of crypto.getRandomValues(new Uint8Array(byteLen))) out += b.toString(16).padStart(2, '0');
  return out;
}

/** Attacker-supplied identifier reduced to a short, inert form for error messages and telemetry. */
export function safeLabel(value: unknown, max = 64): string {
  return typeof value === 'string' ? value.slice(0, max).replace(/[^A-Za-z0-9_.\-/]/g, '') : '';
}

/** Lower-cased media type without parameters. */
export function mediaType(contentType: string | undefined): string {
  return (contentType ?? '').toLowerCase().split(';')[0]!.trim();
}

/** JSON lure response with an explicit (possibly empty) canary list, so the engine never scans the body. */
export function jsonLure(status: number, value: unknown, extra: Partial<DecoyPayload> = {}): DecoyPayload {
  return {
    status,
    contentType: 'application/json; charset=utf-8',
    cacheControl: 'no-store',
    headers: {},
    body: typeof value === 'string' ? value : JSON.stringify(value),
    emittedCanaries: [],
    ...extra,
  };
}

/** 405 shared by the static lure files. */
export function methodNotAllowed(allow: string): DecoyPayload {
  return jsonLure(405, { error: 'method_not_allowed' }, { headers: { Allow: allow }, cacheControl: 'private, no-cache' });
}
