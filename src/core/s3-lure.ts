/**
 * Tripwire-depth S3-compatible lure (v1.2.0 Phase 4, E2): a MinIO / Ceph RGW-flavoured, path-style object
 * store under a seed-drawn base path (LureIndex.s3BasePath), advertised as S3_ENDPOINT_URL next to the HMAC
 * AKIA pair in .env and terraform-state decoys.
 *
 * Every request is checked with real AWS Signature Version 4 (WebCrypto, zero dependencies) against the
 * secret of a TokenMire HMAC AKIA pool id (stateless: any isolate sharing the seed derives it) or the BYO
 * honey AWS pair. Anything unsigned, unknown, tampered or skewed gets the same 403 XML a real MinIO would
 * send; only a correctly signed request sees the bucket, and that is CRITICAL by construction.
 */
import { constantTimeEqual } from './hmac-canaries.ts';
import { llmCanaryKey } from './ai-canaries.ts';
import { createRng, pick, randInt } from './prng.ts';
import type { HmacAkiaPoolEntry } from './hmac-canaries.ts';
import type { TarpitConfig } from './types.ts';

const TEXT_ENCODER = new TextEncoder();
const EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
/** AWS rejects requests whose x-amz-date is more than 15 minutes from server time. */
const MAX_CLOCK_SKEW_MS = 15 * 60_000;
const MAX_SIGNED_HEADERS = 32;
const MAX_AUTH_HEADER_LEN = 2048;
const S3_XMLNS = 'http://s3.amazonaws.com/doc/2006-03-01/';
/** MinIO's fixed owner id for the root account. */
const MINIO_OWNER_ID = '02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4';
const AUTH_RE = /^AWS4-HMAC-SHA256\s+(.+)$/;
const AMZ_DATE_RE = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/;

export type SigV4Failure = 'AccessDenied' | 'InvalidAccessKeyId' | 'SignatureDoesNotMatch' | 'RequestTimeTooSkewed';

export type SigV4Result =
  | { ok: true; accessKeyId: string }
  | { ok: false; code: SigV4Failure; accessKeyId?: string };

/** Secret for an access key id we issued (HMAC pool or BYO honey), or null when unknown. */
export type SigV4SecretLookup = (accessKeyId: string) => Promise<string | null>;

function toHex(bytes: ArrayBuffer | Uint8Array): string {
  return Array.from(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Hex(text: string): Promise<string> {
  return toHex(await crypto.subtle.digest('SHA-256', TEXT_ENCODER.encode(text)));
}

async function hmac(key: Uint8Array, message: string): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey('raw', key as Uint8Array<ArrayBuffer>, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, TEXT_ENCODER.encode(message)));
}

/** RFC 3986 encoding as SigV4 defines it: everything except A-Z a-z 0-9 - _ . ~ is %XX (uppercase hex). */
export function awsUriEncode(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/** S3 canonical URI: each path segment decoded once and re-encoded once (S3 never double-encodes). */
function canonicalUri(pathname: string): string {
  return pathname.split('/').map((seg) => awsUriEncode(safeDecode(seg))).join('/') || '/';
}

/** Canonical query string: every name and value re-encoded, sorted by name then value. */
function canonicalQuery(search: string): string {
  const raw = search.startsWith('?') ? search.slice(1) : search;
  if (!raw) return '';
  const pairs = raw
    .split('&')
    .filter(Boolean)
    .map((part): [string, string] => {
      const eq = part.indexOf('=');
      const name = eq < 0 ? part : part.slice(0, eq);
      const value = eq < 0 ? '' : part.slice(eq + 1);
      return [awsUriEncode(safeDecode(name)), awsUriEncode(safeDecode(value))];
    });
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  return pairs.map(([k, v]) => `${k}=${v}`).join('&');
}

interface ParsedAuthorization {
  accessKeyId: string;
  date: string;
  region: string;
  service: string;
  signedHeaders: string[];
  signature: string;
}

/** Parses `AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=...` strictly; null when malformed. */
function parseAuthorization(header: string): ParsedAuthorization | null {
  if (header.length > MAX_AUTH_HEADER_LEN) return null;
  const m = header.trim().match(AUTH_RE);
  if (!m) return null;
  const fields = new Map<string, string>();
  for (const part of m[1]!.split(',')) {
    const eq = part.indexOf('=');
    if (eq <= 0) return null;
    fields.set(part.slice(0, eq).trim(), part.slice(eq + 1).trim());
  }
  const credential = fields.get('Credential')?.split('/');
  const signedHeaders = fields.get('SignedHeaders');
  const signature = fields.get('Signature');
  if (!credential || credential.length !== 5 || !signedHeaders || !signature) return null;
  const [accessKeyId, date, region, service, terminator] = credential as [string, string, string, string, string];
  if (!/^[A-Z0-9]{16,128}$/.test(accessKeyId) || !/^\d{8}$/.test(date) || !/^[a-z0-9-]{1,32}$/.test(region)) return null;
  if (service !== 's3' || terminator !== 'aws4_request' || !/^[0-9a-f]{64}$/.test(signature)) return null;
  const names = signedHeaders.split(';');
  if (names.length > MAX_SIGNED_HEADERS || !names.every((n) => /^[a-z0-9-]{1,64}$/.test(n)) || !names.includes('host')) return null;
  return { accessKeyId, date, region, service, signedHeaders: names, signature };
}

/** Parses an ISO 8601 basic timestamp (20260524T000000Z) to epoch ms; NaN when malformed. */
function parseAmzDate(value: string): number {
  const m = value.match(AMZ_DATE_RE);
  return m ? Date.UTC(+m[1]!, +m[2]! - 1, +m[3]!, +m[4]!, +m[5]!, +m[6]!) : Number.NaN;
}

/**
 * Verifies an AWS SigV4 (header auth, service s3) request against the secret `lookup` returns for its access
 * key id. Canonical request, string to sign and signing key are computed exactly as AWS documents them; the
 * final comparison is constant-time. Returns the S3 error code a real server would answer with on failure.
 */
export async function verifyAwsSigV4(request: Request, url: URL, lookup: SigV4SecretLookup, nowMs: number): Promise<SigV4Result> {
  const auth = parseAuthorization(request.headers.get('authorization') ?? '');
  if (!auth) return { ok: false, code: 'AccessDenied' };
  const amzDate = request.headers.get('x-amz-date')?.trim() ?? '';
  const requestMs = parseAmzDate(amzDate);
  if (Number.isNaN(requestMs) || !amzDate.startsWith(auth.date)) {
    return { ok: false, code: 'AccessDenied', accessKeyId: auth.accessKeyId };
  }
  const secret = await lookup(auth.accessKeyId);
  // MinIO / AWS answer an unknown access key id with InvalidAccessKeyId (403), not a generic AccessDenied
  if (!secret) return { ok: false, code: 'InvalidAccessKeyId', accessKeyId: auth.accessKeyId };
  if (Math.abs(nowMs - requestMs) > MAX_CLOCK_SKEW_MS) {
    return { ok: false, code: 'RequestTimeTooSkewed', accessKeyId: auth.accessKeyId };
  }

  const headerLines: string[] = [];
  for (const name of auth.signedHeaders) {
    const value = name === 'host' ? (request.headers.get('host') ?? url.host) : request.headers.get(name);
    if (value === null) return { ok: false, code: 'SignatureDoesNotMatch', accessKeyId: auth.accessKeyId };
    headerLines.push(`${name}:${value.trim().replace(/\s+/g, ' ')}\n`);
  }
  const payloadHash = request.headers.get('x-amz-content-sha256')?.trim() || EMPTY_SHA256;
  const canonicalRequest = [
    request.method.toUpperCase(),
    canonicalUri(url.pathname),
    canonicalQuery(url.search),
    headerLines.join(''),
    auth.signedHeaders.join(';'),
    payloadHash,
  ].join('\n');
  const scope = `${auth.date}/${auth.region}/${auth.service}/aws4_request`;
  const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${await sha256Hex(canonicalRequest)}`;
  let key = await hmac(TEXT_ENCODER.encode(`AWS4${secret}`), auth.date);
  for (const part of [auth.region, auth.service, 'aws4_request']) key = await hmac(key, part);
  const expected = toHex(await hmac(key, stringToSign));
  return constantTimeEqual(expected, auth.signature)
    ? { ok: true, accessKeyId: auth.accessKeyId }
    : { ok: false, code: 'SignatureDoesNotMatch', accessKeyId: auth.accessKeyId };
}

/** Secret lookup over the HMAC pools of `windows` plus the optional BYO honey pair. */
export function sigV4SecretLookup(
  pools: ReadonlyArray<ReadonlyArray<HmacAkiaPoolEntry>>,
  honeyAws?: { accessKeyId: string; secretAccessKey: string },
): SigV4SecretLookup {
  return async (accessKeyId) => {
    if (honeyAws && honeyAws.accessKeyId === accessKeyId) return honeyAws.secretAccessKey;
    for (const pool of pools) {
      const hit = pool.find((e) => e.accessKeyId === accessKeyId);
      if (hit) return hit.secretAccessKey;
    }
    return null;
  };
}

/** Characters XML 1.0 forbids outright (even escaped): C0 controls other than tab, LF and CR. */
const XML_INVALID_CHARS = /[\x00-\x08\x0b\x0c\x0e-\x1f]/g;

/** Escapes markup characters and drops XML-invalid control characters, so a key like a%01b stays well-formed. */
function xmlEscape(value: string): string {
  return value.replace(XML_INVALID_CHARS, '').replace(/[<>&'"]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&apos;', '"': '&quot;' })[c]!);
}

function randomHex(bytes: number): string {
  return toHex(crypto.getRandomValues(new Uint8Array(bytes)));
}

/** One synthetic backup object, generated deterministically per (seed, window). */
export interface S3LureObject {
  key: string;
  contentType: string;
  bytes: Uint8Array;
  etag: string;
  lastModified: string;
}

export type S3Action =
  | 'list_buckets'
  | 'list_objects'
  | 'head_bucket'
  | 'get_object'
  | 'head_object'
  | 'denied'
  | 'not_found'
  | 'write_denied';

export interface S3LureResponse {
  status: number;
  contentType: string;
  headers: Record<string, string>;
  body: Uint8Array;
  action: S3Action;
  /** Set for a validly signed listing / fetch: the hit is CRITICAL on its own. */
  triggerReason?: 's3_bucket_listed_in_tarpit' | 's3_object_fetched_in_tarpit';
}

async function gzip(text: string): Promise<Uint8Array> {
  const raw = TEXT_ENCODER.encode(text);
  if (typeof CompressionStream === 'undefined') return raw;
  const stream = new Blob([raw]).stream().pipeThrough(new CompressionStream('gzip'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

const PASSWORD_CHARS = [...'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'];
const BCRYPT_CHARS = [...'./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'];

/**
 * The bucket's three backup objects. Their contents carry canaries every isolate recognises statelessly: the
 * window's HMAC AKIA pair (tfstate) and a seed-derived LLM provider key (eval export).
 */
export async function buildS3Objects(
  config: TarpitConfig,
  windowId: number,
  windowStartMs: number,
  bucket: string,
  pool: ReadonlyArray<HmacAkiaPoolEntry>,
): Promise<S3LureObject[]> {
  const rng = createRng(`s3-lure:v1:${config.seed}:w${windowId}:${bucket}`);
  const pair = pool.length > 0 ? pool[randInt(rng, 0, pool.length - 1)]! : undefined;
  const dbPass = Array.from({ length: 24 }, () => pick(rng, PASSWORD_CHARS)).join('');
  const org = bucket.split('-')[0]!;
  const lastModified = new Date(windowStartMs - randInt(rng, 1, 6) * 3_600_000).toISOString().replace(/\.\d{3}Z$/, '.000Z');

  const rows = Array.from({ length: randInt(rng, 6, 11) }, (_, i) => {
    const id = 1000 + i * randInt(rng, 3, 40);
    const hash = Array.from({ length: 53 }, () => pick(rng, BCRYPT_CHARS)).join('');
    return `(${id},'user${id}@${org}.internal','$2b$12$${hash}','${pick(rng, ['admin', 'member', 'billing', 'support'])}')`;
  });
  const sql = [
    '-- PostgreSQL database dump',
    `-- Dumped from database version 15.${randInt(rng, 4, 8)}`,
    'SET statement_timeout = 0;',
    "SET client_encoding = 'UTF8';",
    `CREATE ROLE app_rw LOGIN PASSWORD '${dbPass}';`,
    'CREATE TABLE public.users (id bigint PRIMARY KEY, email text NOT NULL, password_hash text NOT NULL, role text NOT NULL);',
    `INSERT INTO public.users (id, email, password_hash, role) VALUES\n${rows.join(',\n')};`,
    '-- PostgreSQL database dump complete',
    '',
  ].join('\n');

  const provider = 'provider["registry.terraform.io/hashicorp/aws"]';
  const tfstate = JSON.stringify(
    {
      version: 4,
      terraform_version: '1.9.8',
      serial: randInt(rng, 40, 400),
      outputs: { backup_bucket: { value: bucket, type: 'string' } },
      resources: [
        {
          mode: 'managed',
          type: 'aws_iam_access_key',
          name: 'backup_writer',
          provider,
          instances: [
            {
              schema_version: 0,
              attributes: { id: pair?.accessKeyId ?? '', secret: pair?.secretAccessKey ?? '', user: `${org}-backup-writer`, status: 'Active' },
            },
          ],
        },
        {
          mode: 'managed',
          type: 'aws_db_instance',
          name: 'primary',
          provider,
          instances: [{ schema_version: 2, attributes: { identifier: `${org}-prod-db`, engine: 'postgres', username: 'app_rw', password: dbPass } }],
        },
      ],
    },
    null,
    2,
  );

  const evals = JSON.stringify({
    exported_at: lastModified,
    model: pick(rng, ['gpt-4.1', 'gpt-4o-2024-11-20', 'o4-mini']),
    provider_key: llmCanaryKey(config.seed, windowId, 'openai', 2),
    runs: Array.from({ length: randInt(rng, 4, 8) }, (_, i) => ({
      id: `eval-${i + 1}`,
      suite: pick(rng, ['support-rag', 'billing-agent', 'sql-gen']),
      score: randInt(rng, 61, 97) / 100,
    })),
  });

  const raw: Array<[string, string, Uint8Array]> = [
    ['db-snapshots/prod-latest.sql.gz', 'application/gzip', await gzip(sql)],
    ['terraform/prod.tfstate', 'application/json', TEXT_ENCODER.encode(tfstate)],
    ['ai-evals/export.json.gz', 'application/gzip', await gzip(evals)],
  ];
  return Promise.all(
    raw.map(async ([key, contentType, bytes]) => ({
      key,
      contentType,
      bytes,
      // S3 ETags are an MD5 of the body; WebCrypto has no MD5, so a SHA-256 prefix of the same width stands in
      etag: `"${toHex(await crypto.subtle.digest('SHA-256', bytes as Uint8Array<ArrayBuffer>)).slice(0, 32)}"`,
      lastModified,
    })),
  );
}

function minioHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    Server: 'MinIO',
    'Accept-Ranges': 'bytes',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    Vary: 'Origin, Accept-Encoding',
    'X-Amz-Request-Id': randomHex(8).toUpperCase(),
    'X-Amz-Id-2': randomHex(32),
    'X-Content-Type-Options': 'nosniff',
    'X-Xss-Protection': '1; mode=block',
    ...extra,
  };
}

const ERROR_MESSAGES: Record<string, string> = {
  AccessDenied: 'Access Denied.',
  InvalidAccessKeyId: 'The Access Key Id you provided does not exist in our records.',
  SignatureDoesNotMatch:
    'The request signature we calculated does not match the signature you provided. Check your key and signing method.',
  RequestTimeTooSkewed: "The difference between the request time and the server's time is too large.",
  NoSuchBucket: 'The specified bucket does not exist',
  NoSuchKey: 'The specified key does not exist.',
};

function xmlResponse(status: number, xml: string, action: S3Action, extra: Partial<S3LureResponse> = {}): S3LureResponse {
  return { status, contentType: 'application/xml', headers: minioHeaders(), body: TEXT_ENCODER.encode(xml), action, ...extra };
}

function s3Error(status: number, code: string, resource: string, action: S3Action, bucket?: string, key?: string): S3LureResponse {
  const headers = minioHeaders();
  const xml =
    '<?xml version="1.0" encoding="UTF-8"?>\n' +
    `<Error><Code>${code}</Code><Message>${xmlEscape(ERROR_MESSAGES[code] ?? code)}</Message>` +
    (key ? `<Key>${xmlEscape(key.slice(0, 1024))}</Key>` : '') +
    (bucket ? `<BucketName>${xmlEscape(bucket.slice(0, 63))}</BucketName>` : '') +
    `<Resource>${xmlEscape(resource.slice(0, 1024))}</Resource>` +
    `<RequestId>${headers['X-Amz-Request-Id']}</RequestId><HostId>${headers['X-Amz-Id-2']}</HostId></Error>`;
  return { status, contentType: 'application/xml', headers, body: TEXT_ENCODER.encode(xml), action };
}

function listBucketXml(bucket: string, objects: readonly S3LureObject[], url: URL): string {
  const prefix = (url.searchParams.get('prefix') ?? '').slice(0, 1024);
  const v2 = url.searchParams.get('list-type') === '2';
  // S3 lists keys in ascending binary (UTF-8) order; for these ASCII keys that is code-unit order
  const shown = objects.filter((o) => o.key.startsWith(prefix)).sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  const owner = `<Owner><ID>${MINIO_OWNER_ID}</ID><DisplayName>minio</DisplayName></Owner>`;
  const contents = shown
    .map(
      (o) =>
        `<Contents><Key>${xmlEscape(o.key)}</Key><LastModified>${o.lastModified}</LastModified><ETag>${xmlEscape(o.etag)}</ETag>` +
        `<Size>${o.bytes.length}</Size>${v2 ? '' : owner}<StorageClass>STANDARD</StorageClass></Contents>`,
    )
    .join('');
  return (
    '<?xml version="1.0" encoding="UTF-8"?>\n' +
    `<ListBucketResult xmlns="${S3_XMLNS}"><Name>${xmlEscape(bucket)}</Name><Prefix>${xmlEscape(prefix)}</Prefix>` +
    (v2 ? `<KeyCount>${shown.length}</KeyCount>` : '<Marker></Marker>') +
    `<MaxKeys>1000</MaxKeys><Delimiter></Delimiter><IsTruncated>false</IsTruncated>${contents}</ListBucketResult>`
  );
}

/**
 * Answers one request under the S3 base path. `sigv4` is the verification result; `objects` is only built
 * (lazily) once the request is validly signed, so unauthenticated traffic never pays for gzip or HMACs.
 */
export async function buildS3LureResponse(params: {
  method: string;
  url: URL;
  subPath: string;
  bucket: string;
  createdAt: string;
  sigv4: SigV4Result;
  objects: () => Promise<S3LureObject[]>;
}): Promise<S3LureResponse> {
  const { method, url, subPath, bucket, sigv4 } = params;
  const resource = url.pathname;
  const segments = subPath.replace(/^\/+/, '');
  const slash = segments.indexOf('/');
  const reqBucket = safeDecode(slash < 0 ? segments : segments.slice(0, slash));
  const key = slash < 0 ? '' : safeDecode(segments.slice(slash + 1));

  if (!sigv4.ok) return s3Error(403, sigv4.code, resource, 'denied', reqBucket || undefined, key || undefined);
  if (method !== 'GET' && method !== 'HEAD') {
    return s3Error(403, 'AccessDenied', resource, 'write_denied', reqBucket || undefined, key || undefined);
  }

  if (!reqBucket) {
    const xml =
      '<?xml version="1.0" encoding="UTF-8"?>\n' +
      `<ListAllMyBucketsResult xmlns="${S3_XMLNS}"><Owner><ID>${MINIO_OWNER_ID}</ID><DisplayName>minio</DisplayName></Owner>` +
      `<Buckets><Bucket><Name>${xmlEscape(bucket)}</Name><CreationDate>${params.createdAt}</CreationDate></Bucket></Buckets>` +
      '</ListAllMyBucketsResult>';
    return xmlResponse(200, xml, 'list_buckets', { triggerReason: 's3_bucket_listed_in_tarpit' });
  }
  if (reqBucket !== bucket) return s3Error(404, 'NoSuchBucket', resource, 'not_found', reqBucket);

  const objects = await params.objects();
  if (!key) {
    if (method === 'HEAD') return { ...xmlResponse(200, '', 'head_bucket'), body: new Uint8Array() };
    return xmlResponse(200, listBucketXml(bucket, objects, url), 'list_objects', { triggerReason: 's3_bucket_listed_in_tarpit' });
  }
  const obj = objects.find((o) => o.key === key);
  if (!obj) return s3Error(404, 'NoSuchKey', resource, 'not_found', bucket, key);
  return {
    status: 200,
    contentType: obj.contentType,
    headers: minioHeaders({ ETag: obj.etag, 'Last-Modified': new Date(obj.lastModified).toUTCString() }),
    body: obj.bytes,
    action: method === 'HEAD' ? 'head_object' : 'get_object',
    triggerReason: 's3_object_fetched_in_tarpit',
  };
}
