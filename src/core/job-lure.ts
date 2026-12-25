/**
 * Passive, stateless async export job lure (v1.2.0 Phase 5, E10).
 *
 * POST <jobBasePath> queues an "export" and answers 202 with a job id; GET <jobBasePath>/<job_id> polls it.
 * The job id is an HMAC-signed timed token (signTimedToken) carrying its issue time and the export it
 * targets, so ANY isolate sharing the seed answers a poll identically with zero KV and zero memory: the
 * status is a pure function of (token, now). The job walks queued -> processing -> completed and finally
 * expires, which is exactly how long-running export APIs behave, and it costs an agent real wall-clock time
 * to follow (MITRE Engage: Affect). The completed job's download_url is a labyrinth hop.
 *
 * Unsigned, malformed, tampered or future-dated ids are a plain 404 job_not_found: nothing distinguishes a
 * forged id from a job that never existed.
 */
import { signTimedToken, verifyTimedToken } from './hmac-canaries.ts';
import { makeLabyrinthHopUrl } from './path-generator.ts';
import { createRng, pick, randInt } from './prng.ts';
import type { TarpitConfig } from './types.ts';

/** HMAC purpose label: job ids can never be confused with any other timed token. */
export const JOB_TOKEN_PURPOSE = 'tokenmire:export-job:v1';
/** Seconds after which a job id is gone (410). */
export const JOB_MAX_AGE_SEC = 3600;
/** Seconds a job stays queued, and the elapsed second at which it completes. */
export const JOB_QUEUED_UNTIL_SEC = 15;
export const JOB_COMPLETED_AT_SEC = 45;
export const JOB_POLL_AFTER_SEC = 5;
/** Accepted clock skew for a job id dated in the future (another isolate's clock). */
const JOB_FUTURE_SKEW_SEC = 60;
/** Upper bound on a job id path segment (signTimedToken output for our payloads is far below this). */
const MAX_JOB_ID_LEN = 256;

const DATASETS = ['customers', 'invoices', 'audit_log', 'users', 'payments', 'api_keys'] as const;
const FORMATS = ['csv.gz', 'jsonl.gz', 'parquet'] as const;

export type JobAction = 'job_created' | 'job_queued' | 'job_processing' | 'job_completed' | 'job_expired' | 'job_not_found' | 'method_not_allowed';

export interface JobLureResponse {
  status: number;
  contentType: string;
  headers: Record<string, string>;
  body: string;
  action: JobAction;
  /** True for GET polls of a valid job: passive traffic that must not feed burst / cadence scoring. */
  isPoll: boolean;
}

interface JobTarget {
  windowId: number;
  dataset: string;
  format: string;
  /** Fresh 8-hex nonce: two jobs queued in the same second (any IP) never share an id. */
  nonce: string;
}

function json(status: number, value: unknown, action: JobAction, extra: Partial<JobLureResponse> = {}): JobLureResponse {
  return {
    status,
    contentType: 'application/json; charset=utf-8',
    headers: { 'Cache-Control': 'no-store' },
    body: JSON.stringify(value),
    action,
    isPoll: false,
    ...extra,
  };
}

const notFound = (): JobLureResponse => json(404, { error: 'job_not_found' }, 'job_not_found');

/** Fresh random 8-hex nonce (Web Crypto: Node and Workers alike). */
function freshNonce(): string {
  let out = '';
  for (const b of crypto.getRandomValues(new Uint8Array(4))) out += b.toString(16).padStart(2, '0');
  return out;
}

/** Export target for a job queued at issuedAtSec in windowId, deterministic per (seed, window, second, nonce). */
function targetFor(config: TarpitConfig, windowId: number, issuedAtSec: number, nonce: string): JobTarget {
  const rng = createRng(`export-job:v1:${config.seed}:w${windowId}:${issuedAtSec}:${nonce}`);
  return { windowId, dataset: pick(rng, DATASETS), format: pick(rng, FORMATS), nonce };
}

function encodeTarget(t: JobTarget): string {
  return `w${t.windowId}:${t.dataset}:${t.format}:${t.nonce}`;
}

function decodeTarget(payload: string): JobTarget | null {
  const m = payload.match(/^w(\d{1,12}):([a-z_]{1,32}):([a-z.]{1,16}):([0-9a-f]{8})$/);
  return m ? { windowId: Number(m[1]), dataset: m[2]!, format: m[3]!, nonce: m[4]! } : null;
}

/** Download link of a completed job: a labyrinth hop (path only), stable for the job's whole life. */
function downloadUrl(config: TarpitConfig, jobId: string, target: JobTarget): string {
  return makeLabyrinthHopUrl(config, `export-job:${target.windowId}:${target.dataset}:${jobId.slice(-12)}`, 2, { pathOnly: true });
}

/** Queues an export: a fresh signed job id (stateless) and the 202 a real async export API returns. */
export async function createExportJob(config: TarpitConfig, windowId: number, jobBasePath: string, nowMs: number): Promise<JobLureResponse> {
  const issuedAtSec = Math.floor(nowMs / 1000);
  const target = targetFor(config, windowId, issuedAtSec, freshNonce());
  const jobId = await signTimedToken(config.seed, JOB_TOKEN_PURPOSE, encodeTarget(target), issuedAtSec);
  const statusUrl = `${jobBasePath}/${jobId}`;
  return json(
    202,
    { job_id: jobId, status: 'queued', status_url: statusUrl, poll_after_sec: JOB_POLL_AFTER_SEC },
    'job_created',
    { headers: { 'Cache-Control': 'no-store', Location: statusUrl, 'Retry-After': String(JOB_POLL_AFTER_SEC) } },
  );
}

/**
 * Status of a job id at nowMs. Pure function of (seed, id, now): every isolate answers the same.
 * 0..14 s queued, 15..44 s processing (45..85 %), 45..3600 s completed, then 410 job_expired.
 */
export async function pollExportJob(config: TarpitConfig, jobId: string, nowMs: number): Promise<JobLureResponse> {
  if (jobId.length === 0 || jobId.length > MAX_JOB_ID_LEN) return notFound();
  let verified: { payload: string; issuedAtSec: number } | null = null;
  try {
    verified = await verifyTimedToken(config.seed, JOB_TOKEN_PURPOSE, jobId);
  } catch {
    verified = null;
  }
  const target = verified ? decodeTarget(verified.payload) : null;
  if (!verified || !target) return notFound();
  const nowSec = Math.floor(nowMs / 1000);
  const elapsed = nowSec - verified.issuedAtSec;
  if (elapsed < -JOB_FUTURE_SKEW_SEC) return notFound();
  // An expired id is not a poll the client was told to repeat: hammering it feeds cadence and hit count
  if (elapsed > JOB_MAX_AGE_SEC) return json(410, { error: 'job_expired' }, 'job_expired');
  const poll = { isPoll: true };
  if (elapsed < JOB_QUEUED_UNTIL_SEC) {
    return json(200, { job_id: jobId, status: 'queued', progress: 15, poll_after_sec: JOB_POLL_AFTER_SEC }, 'job_queued', poll);
  }
  if (elapsed < JOB_COMPLETED_AT_SEC) {
    const span = JOB_COMPLETED_AT_SEC - 1 - JOB_QUEUED_UNTIL_SEC;
    const progress = 45 + Math.floor(((elapsed - JOB_QUEUED_UNTIL_SEC) * 40) / span);
    return json(200, { job_id: jobId, status: 'processing', progress, poll_after_sec: JOB_POLL_AFTER_SEC }, 'job_processing', poll);
  }
  const rng = createRng(`export-job:size:v1:${config.seed}:${jobId}`);
  const completedAt = new Date((verified.issuedAtSec + JOB_COMPLETED_AT_SEC - 1) * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  const expiresAt = new Date((verified.issuedAtSec + JOB_MAX_AGE_SEC) * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  return json(
    200,
    {
      job_id: jobId,
      status: 'completed',
      progress: 100,
      dataset: target.dataset,
      format: target.format,
      row_count: randInt(rng, 12_000, 480_000),
      size_bytes: randInt(rng, 2_000_000, 180_000_000),
      completed_at: completedAt,
      expires_at: expiresAt,
      download_url: downloadUrl(config, jobId, target),
    },
    'job_completed',
    poll,
  );
}

/** Answers one request under jobBasePath: POST queues, GET <id> polls, anything else 405 / 404. */
export async function buildJobLureResponse(params: {
  config: TarpitConfig;
  windowId: number;
  method: string;
  subPath: string;
  jobBasePath: string;
  nowMs: number;
}): Promise<JobLureResponse> {
  const { config, method } = params;
  const path = params.subPath.length > 1 ? params.subPath.replace(/\/+$/, '') : params.subPath;
  if (path === '/' || path === '') {
    if (method === 'POST') return createExportJob(config, params.windowId, params.jobBasePath, params.nowMs);
    return json(405, { error: 'method_not_allowed', allowed: ['POST'] }, 'method_not_allowed', { headers: { 'Cache-Control': 'no-store', Allow: 'POST' } });
  }
  const segs = path.split('/').filter(Boolean);
  if (segs.length !== 1) return notFound();
  if (method !== 'GET' && method !== 'HEAD') {
    return json(405, { error: 'method_not_allowed', allowed: ['GET'] }, 'method_not_allowed', { headers: { 'Cache-Control': 'no-store', Allow: 'GET, HEAD' } });
  }
  let jobId: string;
  try {
    jobId = decodeURIComponent(segs[0]!);
  } catch {
    return notFound();
  }
  return pollExportJob(config, jobId, params.nowMs);
}
