/** Client IP extraction / validation and the IPv6 /64 rate-limit bucket key. Zero dependencies. */
import type { TarpitConfig } from './types.ts';

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

function isValidIpv6(candidate: string): boolean {
  if (!candidate.includes(':') || candidate.length < 2 || candidate.length > 45) return false;
  if (/[^0-9a-fA-F:]/.test(candidate)) return false;
  const doubleColons = candidate.split('::');
  if (doubleColons.length > 2) return false;
  if (doubleColons.length === 2) {
    const left = doubleColons[0] ? doubleColons[0].split(':') : [];
    const right = doubleColons[1] ? doubleColons[1].split(':') : [];
    const groups = [...left, ...right];
    if (groups.length > 7) return false;
    return groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
  }
  const groups = candidate.split(':');
  return groups.length === 8 && groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
}

/** Expands an IPv6 address ('::' compression included) to 8 lowercase, zero-padded hextets; null if malformed. */
function expandIpv6Hextets(ip: string): string[] | null {
  const halves = ip.split('::');
  if (halves.length > 2) return null;
  const compressed = halves.length === 2;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = compressed && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (compressed ? missing < 1 : missing !== 0) return null;
  const groups = [...head, ...Array<string>(compressed ? missing : 0).fill('0'), ...tail];
  if (!groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  return groups.map((g) => g.toLowerCase().padStart(4, '0'));
}

/**
 * Bucket key shared by the concurrency limiter and the KV write budget. IPv6 addresses are bucketed by their
 * canonical /64 prefix (fully expanded first, so every textual spelling of one /64 lands in the same bucket)
 * so a single /64 cannot exhaust global concurrency, churn LRU or multiply its KV write budget.
 */
export function getRateLimitKey(ip: string): string {
  if (!ip.includes(':')) return ip;
  const hextets = expandIpv6Hextets(ip);
  // Malformed input never reaches here via extractClientIp; keep a stable textual bucket just in case
  if (!hextets) return `v6:${ip.toLowerCase().split(':').slice(0, 4).join(':')}::/64`;
  return `v6:${hextets.slice(0, 4).join(':')}::/64`;
}
export function isValidIp(candidate: string): boolean {
  if (!candidate || candidate.length > 45) return false;
  if (IPV4_RE.test(candidate)) return true;
  return isValidIpv6(candidate);
}

export function extractClientIp(
  request: Request,
  config: TarpitConfig,
  socketRemoteAddress?: string,
): string {
  const pickValid = (val: string | undefined): string | null => {
    const trimmed = val?.trim().replace(/^::ffff:/i, '');
    return trimmed && isValidIp(trimmed) ? trimmed : null;
  };

  if (config.trustedProxy === 'cloudflare') {
    const cfIp = pickValid(request.headers.get('cf-connecting-ip') ?? undefined);
    if (cfIp) return cfIp;
  }
  if (config.trustedProxy === 'xff') {
    const rawXff = request.headers.get('x-forwarded-for');
    if (rawXff) {
      // Standard reverse proxies append client IP to the right; pick Nth-from-right based on trustedProxyHops
      const parts = rawXff
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean);
      const hops = Math.max(1, config.trustedProxyHops ?? 1);
      const idx = Math.max(0, parts.length - hops);
      const xff = pickValid(parts[idx]);
      if (xff) return xff;
    }
    const xri = pickValid(request.headers.get('x-real-ip') ?? undefined);
    if (xri) return xri;
  }
  return pickValid(socketRemoteAddress) ?? 'unknown';
}
