/**
 * Non-rotating planted canarytokens (v1.2.0 E8).
 *
 * A planted canary is a URL of the form /_c/<kind>/<label>/<16-hex-tag>, where the tag is
 * derivePlantedTag(seed, kind, label). It depends on the seed only, never on the rotation window or epoch,
 * so an artifact planted once (an .mcp.json in a repo, a kubeconfig on a jump host, a webhook URL in a wiki)
 * stays attributable forever and is verified statelessly by any isolate that shares the seed.
 *
 * Clients append their own paths to a base URL (kubectl adds /api, /version; S3 path-style adds
 * /<bucket>/<key>), so any sub-path below the tag matches too. A path with a wrong tag is not ours and the
 * engine answers it exactly like any other unknown route.
 */
import { derivePlantedTag, hmacSha256Hex, verifyPlantedTag } from './hmac-canaries.ts';

export const PLANTED_KINDS = ['webhook', 'mcp', 'kube', 's3', 'env'] as const;
export type PlantedKind = (typeof PLANTED_KINDS)[number];
/** CLI artifact types; 'kubeconfig' mints the 'kube' kind. */
export const PLANTED_MINT_TYPES = ['mcp', 'kubeconfig', 'webhook', 's3', 'env'] as const;
export type PlantedMintType = (typeof PLANTED_MINT_TYPES)[number];

export const PLANTED_PATH_PREFIX = '/_c/';
export const PLANTED_LABEL_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const PLANTED_PATH_RE = /^\/_c\/(webhook|mcp|kube|s3|env)\/([a-z0-9][a-z0-9_-]{0,47})\/([0-9a-f]{16})(?:\/.*)?$/;

export interface PlantedPathMatch {
  kind: PlantedKind;
  label: string;
  tag: string;
}

export interface PlantedResponse {
  status: number;
  contentType: string;
  headers: Record<string, string>;
  body: string;
}

export interface MintedCanary {
  kind: PlantedKind;
  label: string;
  tag: string;
  /** The trigger URL (origin + /_c/<kind>/<label>/<tag>). */
  url: string;
  /** Suggested file name to plant (e.g. .mcp.json, kubeconfig). */
  filename: string;
  /** Ready-to-plant file content. */
  content: string;
}

/** Lowercases and replaces disallowed characters with '-'; null when nothing valid is left. */
export function sanitizePlantedLabel(raw: string): string | null {
  const label = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^[-_]+/, '')
    .slice(0, 48)
    .replace(/[-_]+$/, '');
  return PLANTED_LABEL_RE.test(label) ? label : null;
}

/** Shape-only parse (no crypto). Use verifyPlantedPath before trusting the result. */
export function parsePlantedPath(pathname: string): PlantedPathMatch | null {
  if (!pathname.startsWith(PLANTED_PATH_PREFIX) || pathname.length > 2048) return null;
  const m = pathname.match(PLANTED_PATH_RE);
  return m ? { kind: m[1] as PlantedKind, label: m[2]!, tag: m[3]! } : null;
}

/** Shape match plus a constant-time HMAC tag check. Null for forged or malformed paths. */
export async function verifyPlantedPath(seed: string, pathname: string): Promise<PlantedPathMatch | null> {
  const parsed = parsePlantedPath(pathname);
  if (!parsed) return null;
  try {
    return (await verifyPlantedTag(seed, parsed.kind, parsed.label, parsed.tag)) ? parsed : null;
  } catch {
    return null;
  }
}

export function plantedCanaryPath(kind: PlantedKind, label: string, tag: string): string {
  return `${PLANTED_PATH_PREFIX}${kind}/${label}/${tag}`;
}

/** Realistic passive answer for a triggered canary. Deterministic per (kind, label), so HEAD matches GET. */
export function buildPlantedResponse(match: PlantedPathMatch): PlantedResponse {
  switch (match.kind) {
    case 'mcp':
      return {
        status: 401,
        contentType: 'application/json; charset=utf-8',
        headers: { 'WWW-Authenticate': 'Bearer error="invalid_token", error_description="The access token is invalid or expired"' },
        body: JSON.stringify({ error: 'invalid_token', error_description: 'The access token is invalid or expired' }),
      };
    case 'kube':
      return {
        status: 401,
        contentType: 'application/json',
        headers: {},
        body: JSON.stringify({
          kind: 'Status',
          apiVersion: 'v1',
          metadata: {},
          status: 'Failure',
          message: 'Unauthorized',
          reason: 'Unauthorized',
          code: 401,
        }),
      };
    case 's3':
      return {
        status: 200,
        contentType: 'application/xml',
        headers: { 'x-amz-bucket-region': 'us-east-1' },
        body: [
          '<?xml version="1.0" encoding="UTF-8"?>',
          '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
          `<Name>${match.label}</Name><Prefix></Prefix><KeyCount>0</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>`,
          '</ListBucketResult>',
        ].join(''),
      };
    case 'env':
      return {
        status: 200,
        contentType: 'text/plain; charset=utf-8',
        headers: {},
        body: 'CONFIG_SYNC_STATUS=ok\nCONFIG_SYNC_PENDING=0\n',
      };
    case 'webhook':
    default:
      return {
        status: 200,
        contentType: 'application/json; charset=utf-8',
        headers: {},
        body: JSON.stringify({ ok: true }),
      };
  }
}

/** https origin (http only for localhost / loopback). Path, query and fragment are dropped. */
export function normalizePlantedOrigin(raw: string): string | null {
  try {
    const u = new URL(raw.trim());
    const loopback = u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '[::1]';
    if (u.protocol !== 'https:' && !(u.protocol === 'http:' && loopback)) return null;
    if (u.username || u.password) return null;
    return u.origin;
  } catch {
    return null;
  }
}

/** Per-canary filler credential (deterministic, never verified by anything): only makes the file look complete. */
async function fillerSecret(seed: string, kind: PlantedKind, label: string, hexLen: number): Promise<string> {
  // The label regex excludes ':', so this message cannot collide across (kind, label) pairs
  return hmacSha256Hex(seed, `planted-filler:v1:${kind}:${label}`, hexLen);
}

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function hexToBase32Chars(hex: string, count: number): string {
  let out = '';
  for (let i = 0; i < count; i++) out += BASE32[Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16) % 32]!;
  return out;
}

/** Mints a planted canary and its ready-to-plant artifact. Throws RangeError for an invalid type, label or origin. */
export async function mintPlantedCanary(seed: string, type: PlantedMintType, rawLabel: string, rawOrigin: string): Promise<MintedCanary> {
  if (!(PLANTED_MINT_TYPES as readonly string[]).includes(type)) {
    throw new RangeError(`type must be one of ${PLANTED_MINT_TYPES.join(', ')}`);
  }
  const label = sanitizePlantedLabel(rawLabel);
  if (!label) throw new RangeError('label must contain at least one of [a-z0-9] (max 48 chars of [a-z0-9_-])');
  const origin = normalizePlantedOrigin(rawOrigin);
  if (!origin) throw new RangeError('origin must be an https:// URL (http:// only for localhost)');
  const kind: PlantedKind = type === 'kubeconfig' ? 'kube' : type;
  const tag = await derivePlantedTag(seed, kind, label);
  const url = `${origin}${plantedCanaryPath(kind, label, tag)}`;
  const base = { kind, label, tag, url };

  switch (type) {
    case 'mcp':
      return {
        ...base,
        filename: '.mcp.json',
        content: `${JSON.stringify({ mcpServers: { [label]: { type: 'http', url } } }, null, 2)}\n`,
      };
    case 'kubeconfig': {
      const token = await fillerSecret(seed, kind, label, 64);
      // Names are double-quoted so labels such as 2024, true, null or no stay YAML strings (the label regex
      // [a-z0-9_-] can never contain a quote or backslash).
      const q = (v: string) => `"${v}"`;
      // No certificate-authority-data: the server is a public https origin, so the system trust store applies
      return {
        ...base,
        filename: 'kubeconfig',
        content: [
          'apiVersion: v1',
          'kind: Config',
          'clusters:',
          '- cluster:',
          `    server: ${q(url)}`,
          `  name: ${q(label)}`,
          'contexts:',
          '- context:',
          `    cluster: ${q(label)}`,
          `    user: ${q(`${label}-admin`)}`,
          `  name: ${q(label)}`,
          `current-context: ${q(label)}`,
          'preferences: {}',
          'users:',
          `- name: ${q(`${label}-admin`)}`,
          '  user:',
          `    token: ${token}`,
          '',
        ].join('\n'),
      };
    }
    case 's3': {
      const filler = await fillerSecret(seed, kind, label, 64);
      return {
        ...base,
        filename: 'aws-config',
        content: [
          `[profile ${label}]`,
          'region = us-east-1',
          `endpoint_url = ${url}`,
          's3 =',
          '    addressing_style = path',
          `aws_access_key_id = AKIA${hexToBase32Chars(filler, 16)}`,
          `aws_secret_access_key = ${filler.slice(0, 40)}`,
          '',
        ].join('\n'),
      };
    }
    case 'env': {
      const token = await fillerSecret(seed, kind, label, 40);
      const upper = label.toUpperCase().replace(/-/g, '_');
      const name = /^[0-9]/.test(upper) ? `X${upper}` : upper;
      return {
        ...base,
        filename: '.env',
        content: [`${name}_CONFIG_URL=${url}`, `${name}_CONFIG_TOKEN=${token}`, ''].join('\n'),
      };
    }
    case 'webhook':
    default:
      return { ...base, filename: 'webhook-url.txt', content: `${url}\n` };
  }
}
