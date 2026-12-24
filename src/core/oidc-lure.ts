/**
 * OIDC discovery + JWKS lure: one generic issuer persona under a polymorphic issuer path.
 *
 * The published JWKS matches the real ES256 signatures on admin-portal login tokens. No token is ever
 * issued here (tokens come only from the decoy login), and nothing from the request is reflected.
 * Never configure a real relying party against this issuer (see SECURITY.md).
 */
import { makeLabyrinthHopUrl } from './path-generator.ts';
import { jsonLure, methodNotAllowed } from './lure-context.ts';
import type { DecoyPayload } from './decoy-responses.ts';
import type { LureContext } from './lure-context.ts';

const TOKEN_CREDENTIAL_FIELDS = ['client_secret', 'password', 'refresh_token', 'code'] as const;

/** Claims of a Bearer JWT that matched one of our canaries, reduced to short inert strings. */
function safeClaims(token: string): { sub?: string; role?: string } {
  try {
    const seg = token.split('.')[1] ?? '';
    const b64 = seg.replace(/-/g, '+').replace(/_/g, '/');
    const parsed = JSON.parse(atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4))) as Record<string, unknown>;
    const clean = (v: unknown) => (typeof v === 'string' ? v.slice(0, 64).replace(/[^A-Za-z0-9_.@-]/g, '') : undefined);
    return { sub: clean(parsed.sub), role: clean(parsed.role) };
  } catch {
    return {};
  }
}

export function generateOidcPayload(ctx: LureContext): DecoyPayload {
  const { origin, index, method } = ctx;
  const isRead = method === 'GET' || method === 'HEAD';
  const issuer = `${origin}${index.oidcIssuerPath}`;
  const base: Partial<DecoyPayload> = { agentProtocol: { kind: 'oidc' } };

  switch (ctx.decoy.template) {
    case 'oidc-config':
      if (!isRead) return methodNotAllowed('GET, HEAD');
      // no-store: the document is built from the Host header, so a shared cache keyed on path alone must
      // never keep a copy (it could otherwise be poisoned with an attacker-chosen host)
      return jsonLure(
        200,
        JSON.stringify(
          {
            issuer,
            authorization_endpoint: `${origin}${index.authorizePath}`,
            token_endpoint: `${origin}${index.tokenPath}`,
            userinfo_endpoint: `${origin}${index.userinfoPath}`,
            jwks_uri: `${origin}${index.jwksPath}`,
            response_types_supported: ['code'],
            subject_types_supported: ['public'],
            id_token_signing_alg_values_supported: ['ES256'],
            scopes_supported: ['openid', 'profile', 'email'],
            token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
            claims_supported: ['sub', 'iss', 'aud', 'exp', 'iat', 'role', 'org'],
            grant_types_supported: ['authorization_code', 'refresh_token'],
            code_challenge_methods_supported: ['S256'],
          },
          null,
          2,
        ),
        base,
      );

    case 'oidc-jwks':
      if (!isRead) return methodNotAllowed('GET, HEAD');
      return jsonLure(200, JSON.stringify({ keys: ctx.oidcJwks ?? [] }, null, 2), { ...base, cacheControl: 'public, max-age=300' });

    case 'oidc-token': {
      if (method !== 'POST') return methodNotAllowed('POST');
      const form = new URLSearchParams(ctx.bodyText);
      const attempted = Boolean(ctx.hasBasicAuth) || TOKEN_CREDENTIAL_FIELDS.some((f) => (form.get(f) ?? '').length > 0);
      return jsonLure(
        401,
        { error: 'invalid_client', error_description: 'Client authentication failed.' },
        {
          ...base,
          agentProtocol: { kind: 'oidc', method: 'token' },
          headers: { 'WWW-Authenticate': `Basic realm="${ctx.stack.org}"` },
          ...(attempted ? { agentAction: 'oidc_token_request' as const } : {}),
        },
      );
    }

    case 'oidc-authorize':
      if (!isRead) return methodNotAllowed('GET, HEAD');
      // Same-host relative redirect to the decoy sign-in page. redirect_uri and state are never reflected.
      return jsonLure(302, '', { ...base, headers: { Location: ctx.adminPortalPath ?? index.oidcIssuerPath } });

    default: {
      if (!isRead && method !== 'POST') return methodNotAllowed('GET, HEAD, POST');
      const token = ctx.credential ?? '';
      // jwt_token only: the engine grants it for an exact canary match or a valid ES256 signature from our
      // key. A known jti alone (forged, alg:none or tampered token) is rejected, as a real IdP would.
      if (!ctx.unlockTypes.includes('jwt_token')) {
        return jsonLure(
          401,
          { error: 'invalid_token', error_description: 'The access token is missing, expired or invalid.' },
          { ...base, headers: { 'WWW-Authenticate': 'Bearer error="invalid_token"' } },
        );
      }
      const claims = safeClaims(token);
      return jsonLure(
        200,
        {
          sub: claims.sub ?? 'unknown',
          role: claims.role ?? 'member',
          org: ctx.stack.org,
          profile: makeLabyrinthHopUrl(ctx.config, `oidc-userinfo:w${ctx.windowId}`, 2),
        },
        base,
      );
    }
  }
}
