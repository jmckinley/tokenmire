/**
 * S3 listing and byte-range helpers for the S3 lure (v1.3 Phase 3): ListObjects v1 / v2 with prefix, delimiter
 * (CommonPrefixes), max-keys and pagination, plus RFC 9110 single byte-range parsing for 206 / 416 answers.
 * Zero dependencies, Workers-safe.
 */
import type { S3LureObject } from './s3-lure.ts';

const TEXT_ENCODER = new TextEncoder();
export const S3_XMLNS = 'http://s3.amazonaws.com/doc/2006-03-01/';
/** MinIO's fixed owner id for the root account. */
export const MINIO_OWNER_ID = '02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4';
const MAX_KEYS_LIMIT = 1000;
const MAX_DELIMITER_LEN = 32;

/** Characters XML 1.0 forbids outright (even escaped): C0 controls other than tab, LF and CR. */
const XML_INVALID_CHARS = /[\x00-\x08\x0b\x0c\x0e-\x1f]/g;

/** Escapes markup characters and drops XML-invalid control characters, so a key like a%01b stays well-formed. */
export function xmlEscape(value: string): string {
  return value.replace(XML_INVALID_CHARS, '').replace(/[<>&'"]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&apos;', '"': '&quot;' })[c]!);
}

function base64Encode(text: string): string {
  return btoa(String.fromCharCode(...TEXT_ENCODER.encode(text)));
}

function base64Decode(text: string): string {
  try {
    return new TextDecoder().decode(Uint8Array.from(atob(text), (c) => c.charCodeAt(0)));
  } catch {
    return '';
  }
}

/**
 * `max-keys` clamped to 0..1000 (absent or unparsable: 1000, like S3's default page size). An explicit 0 is
 * honoured as S3 does (an empty, non-truncated page); negative values are clamped up to 1.
 */
function maxKeysOf(url: URL): number {
  const raw = Number.parseInt(url.searchParams.get('max-keys') ?? '', 10);
  if (!Number.isFinite(raw)) return MAX_KEYS_LIMIT;
  return raw === 0 ? 0 : Math.min(MAX_KEYS_LIMIT, Math.max(1, raw));
}

/**
 * ListObjects (v1) / ListObjectsV2 body. Supports prefix, delimiter (rolled up into CommonPrefixes), max-keys
 * (0..1000) and pagination via marker (v1) or continuation-token / start-after (v2), so paginating clients
 * (aws s3 ls, boto3 paginators, rclone) walk the bucket exactly as they would a real one.
 */
export function listBucketXml(bucket: string, objects: readonly S3LureObject[], url: URL): string {
  const q = url.searchParams;
  const prefix = (q.get('prefix') ?? '').slice(0, 1024);
  const delimiter = (q.get('delimiter') ?? '').slice(0, MAX_DELIMITER_LEN);
  const v2 = q.get('list-type') === '2';
  const maxKeys = maxKeysOf(url);
  const token = q.get('continuation-token');
  const after = (v2 ? (token !== null ? base64Decode(token) : q.get('start-after')) : q.get('marker')) ?? '';

  // S3 lists keys in ascending binary (UTF-8) order; for these ASCII keys that is code-unit order
  const sorted = objects.filter((o) => o.key.startsWith(prefix)).sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  type Entry = { kind: 'object'; key: string; obj: S3LureObject } | { kind: 'prefix'; key: string };
  const entries: Entry[] = [];
  const seenPrefixes = new Set<string>();
  for (const o of sorted) {
    const cut = delimiter ? o.key.indexOf(delimiter, prefix.length) : -1;
    if (cut >= 0) {
      const common = o.key.slice(0, cut + delimiter.length);
      if (!seenPrefixes.has(common)) {
        seenPrefixes.add(common);
        entries.push({ kind: 'prefix', key: common });
      }
    } else {
      entries.push({ kind: 'object', key: o.key, obj: o });
    }
  }
  const remaining = after ? entries.filter((e) => e.key > after) : entries;
  const page = remaining.slice(0, maxKeys);
  // max-keys=0 is S3's "probe" form: no entries, IsTruncated false and no continuation marker / token
  const truncated = maxKeys > 0 && remaining.length > page.length;
  const last = page.at(-1)?.key ?? '';

  const owner = `<Owner><ID>${MINIO_OWNER_ID}</ID><DisplayName>minio</DisplayName></Owner>`;
  const contents = page
    .map((e) =>
      e.kind === 'prefix'
        ? ''
        : `<Contents><Key>${xmlEscape(e.obj.key)}</Key><LastModified>${e.obj.lastModified}</LastModified><ETag>${xmlEscape(e.obj.etag)}</ETag>` +
          `<Size>${e.obj.bytes.length}</Size>${v2 ? '' : owner}<StorageClass>STANDARD</StorageClass></Contents>`,
    )
    .join('');
  const commonPrefixes = page
    .filter((e) => e.kind === 'prefix')
    .map((e) => `<CommonPrefixes><Prefix>${xmlEscape(e.key)}</Prefix></CommonPrefixes>`)
    .join('');
  const paging = v2
    ? `<KeyCount>${page.length}</KeyCount>` +
      (token !== null ? `<ContinuationToken>${xmlEscape(token.slice(0, 1024))}</ContinuationToken>` : '') +
      (q.has('start-after') ? `<StartAfter>${xmlEscape((q.get('start-after') ?? '').slice(0, 1024))}</StartAfter>` : '')
    : `<Marker>${xmlEscape(after.slice(0, 1024))}</Marker>`;
  const next = truncated
    ? v2
      ? `<NextContinuationToken>${base64Encode(last)}</NextContinuationToken>`
      : `<NextMarker>${xmlEscape(last)}</NextMarker>`
    : '';
  return (
    '<?xml version="1.0" encoding="UTF-8"?>\n' +
    `<ListBucketResult xmlns="${S3_XMLNS}"><Name>${xmlEscape(bucket)}</Name><Prefix>${xmlEscape(prefix)}</Prefix>${paging}` +
    `<MaxKeys>${maxKeys}</MaxKeys><Delimiter>${xmlEscape(delimiter)}</Delimiter><IsTruncated>${truncated}</IsTruncated>${next}` +
    `${contents}${commonPrefixes}</ListBucketResult>`
  );
}

export type ByteRange = { start: number; end: number };

/**
 * Parses a single `Range: bytes=...` against an object of `total` bytes (RFC 9110 section 14.1.2):
 * `start-end`, `start-` and `-suffix`; `end` is clamped to the last byte. Returns null when there is no Range
 * header or it uses another unit (serve the whole object), 'unsatisfiable' when it is malformed, a multi-range
 * request, or starts past the end (416).
 */
export function parseByteRange(header: string | null | undefined, total: number): ByteRange | 'unsatisfiable' | null {
  if (!header) return null;
  const m = header.trim().match(/^bytes\s*=\s*(.*)$/i);
  if (!m) return null;
  const spec = m[1]!.trim();
  const parts = spec.match(/^(\d{0,15})-(\d{0,15})$/);
  if (!parts || (parts[1] === '' && parts[2] === '')) return 'unsatisfiable';
  if (parts[1] === '') {
    const suffix = Number(parts[2]);
    if (suffix === 0 || total === 0) return 'unsatisfiable';
    return { start: Math.max(0, total - suffix), end: total - 1 };
  }
  const start = Number(parts[1]);
  const end = parts[2] === '' ? total - 1 : Math.min(Number(parts[2]), total - 1);
  if (start >= total || (parts[2] !== '' && Number(parts[2]) < start)) return 'unsatisfiable';
  return { start, end };
}
