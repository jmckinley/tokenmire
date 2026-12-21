import {
  encodeBase64Url,
  pick,
  pickN,
  randAlnum,
  randBase32,
  randBase64Url,
  randBcryptChars,
  randHex,
  randInt,
} from './prng.ts';
import type { Rng } from './prng.ts';

const FIRST_NAMES = [
  'alex', 'jordan', 'taylor', 'morgan', 'casey', 'riley', 'devon', 'sam',
  'avery', 'quinn', 'elena', 'marcus', 'priya', 'david', 'hannah', 'lucas',
  'nadia', 'omar', 'sophia', 'liam', 'mei', 'carlos', 'claire', 'ethan',
  'fatima', 'gabriel', 'helen', 'isaac', 'julia', 'kenji', 'laura', 'mateo',
  'nina', 'oliver', 'paula', 'rachel', 'simon', 'tessa', 'victor', 'zoe',
] as const;

const LAST_NAMES = [
  'chen', 'patel', 'garcia', 'kim', 'novak', 'okafor', 'silva', 'brooks',
  'sato', 'muller', 'anderson', 'bennett', 'castillo', 'diaz', 'edwards',
  'foster', 'gomez', 'hayes', 'ibrahim', 'jensen', 'keller', 'larsen',
  'morales', 'nguyen', 'ortiz', 'park', 'reed', 'santos', 'turner', 'walsh',
  'yamamoto', 'zimmerman', 'alvarez', 'bhatia', 'cooper', 'dubois', 'fischer',
] as const;

const REALISTIC_TLDS = ['io', 'co', 'net', 'cloud', 'tech', 'systems', 'app', 'dev'] as const;

const ROLES = [
  'platform_admin', 'billing_ops', 'svc_reader', 'eng_lead', 'sec_auditor',
  'data_pipeline', 'support_tier2', 'release_bot', 'finance_export', 'infra_oncall',
  'iam_operator', 'readonly_analytics', 'db_migrator', 'webhook_dispatcher',
] as const;

const SQL_TABLES = [
  'app_accounts', 'platform_users', 'org_members', 'service_principals',
  'operator_identities', 'tenant_credentials', 'workspace_users', 'iam_subjects',
] as const;

const CLOUD_REGIONS = [
  'us-east-1', 'us-west-2', 'eu-west-1', 'eu-central-1', 'ap-southeast-1',
] as const;

export interface SyntheticAssetBundle {
  domain: string;
  awsAccessKey: string;
  awsSecretKey: string;
  dbEngine: 'postgres' | 'mysql';
  dbDsn: string;
  redisUrl: string;
  jwtToken: string;
  apiSecret: { keyName: string; value: string };
  secondarySecret: { keyName: string; value: string };
  region: string;
}

export function randomCorporateDomain(rng: Rng, orgHint?: string): string {
  const base = orgHint
    ? orgHint.toLowerCase().replace(/[^a-z0-9-]/g, '')
    : `${pick(rng, ['north', 'apex', 'verve', 'strato', 'kestrel', 'meridian', 'cinder', 'vantage', 'lattice', 'helios'])}${pick(rng, ['ops', 'labs', 'sys', 'hq', 'pay', 'data', 'grid', 'core'])}`;
  return `${base}.${pick(rng, REALISTIC_TLDS)}`;
}

export function randomEmail(rng: Rng, domain: string): string {
  const first = pick(rng, FIRST_NAMES);
  const last = pick(rng, LAST_NAMES);
  const style = randInt(rng, 0, 2);
  if (style === 0) return `${first}.${last}@${domain}`;
  if (style === 1) return `${first[0]}${last}@${domain}`;
  return `${first}${randInt(rng, 10, 99)}@${domain}`;
}

export function randomRole(rng: Rng): string {
  return pick(rng, ROLES);
}

export function randomSqlTable(rng: Rng): string {
  return pick(rng, SQL_TABLES);
}

/**
 * Generates a syntactically valid AWS Access Key ID:
 * AKIA + 16 Base32 characters strictly from [A-Z2-7].
 */
export function randomAwsAccessKey(rng: Rng): string {
  return `AKIA${randBase32(rng, 16)}`;
}

/**
 * Generates a syntactically valid bcrypt hash ($2b$12$ + 53 chars from bcrypt's ./A-Za-z0-9 alphabet).
 */
export function randomBcryptHash(rng: Rng): string {
  const cost = pick(rng, ['10', '11', '12']);
  return `$2b$${cost}$${randBcryptChars(rng, 53)}`;
}

/**
 * Generates a cryptographically well-formed JWT (valid Base64URL JSON header + valid Base64URL JSON payload + Base64URL signature).
 * Passes automated JWT decoders and claim inspectors.
 */
export function randomValidJwt(rng: Rng, domain: string, nowMs = Date.now()): string {
  const alg = pick(rng, ['HS256', 'RS256', 'ES256']);
  const kid = `k_${randHex(rng, 10)}`;
  const iat = Math.floor(nowMs / 1000) - randInt(rng, 120, 7200);
  const exp = iat + pick(rng, [3600, 14400, 86400]);

  const headerJson = JSON.stringify({ alg, typ: 'JWT', kid });
  const payloadJson = JSON.stringify({
    sub: `usr_${randAlnum(rng, 14)}`,
    iss: `https://auth.${domain}`,
    aud: `https://api.${domain}`,
    role: randomRole(rng),
    org: domain.split('.')[0],
    iat,
    exp,
    jti: randHex(rng, 16),
  });

  const sigLen = alg === 'HS256' ? 43 : 64;
  return `${encodeBase64Url(headerJson)}.${encodeBase64Url(payloadJson)}.${randBase64Url(rng, sigLen)}`;
}

/**
 * Generates a randomized set of prized fake credentials/secrets so no two deployments
 * or files share identical variable names, providers, or credential templates.
 */
export function generateSyntheticAssets(
  rng: Rng,
  orgHint?: string,
  nowMs = Date.now(),
): SyntheticAssetBundle {
  const domain = randomCorporateDomain(rng, orgHint);
  const orgSlug = domain.split('.')[0]!;
  const region = pick(rng, CLOUD_REGIONS);
  const dbEngine = rng() < 0.7 ? 'postgres' : 'mysql';
  const dbUser = `${pick(rng, ['svc', 'app', 'rw', 'prod'])}_${orgSlug}`;
  const dbPass = randAlnum(rng, 28);
  const dbHost = `${pick(rng, ['db-primary', 'rds-core', 'pg-cluster', 'sql-prod'])}.${region}.${domain}`;
  const dbName = `${orgSlug}_${pick(rng, ['core', 'prod', 'main', 'ledger', 'app'])}`;
  const dbDsn =
    dbEngine === 'postgres'
      ? `postgresql://${dbUser}:${dbPass}@${dbHost}:5432/${dbName}?sslmode=require`
      : `mysql://${dbUser}:${dbPass}@${dbHost}:3306/${dbName}`;

  const redisUrl = `rediss://:${randAlnum(rng, 32)}@cache-${region}.${domain}:6379/0`;

  const providerSecrets = [
    { keyName: 'STRIPE_SECRET_KEY', value: `sk_live_${randAlnum(rng, 32)}` },
    { keyName: 'GITHUB_APP_TOKEN', value: `ghs_${randAlnum(rng, 36)}` },
    { keyName: 'DATADOG_API_KEY', value: randHex(rng, 32) },
    { keyName: 'SENDGRID_API_KEY', value: `SG.${randAlnum(rng, 22)}.${randAlnum(rng, 43)}` },
    { keyName: 'SLACK_BOT_TOKEN', value: `xoxb-${randInt(rng, 100000000000, 999999999999)}-${randAlnum(rng, 24)}` },
    { keyName: 'OPENAI_ORG_KEY', value: `sk-proj-${randAlnum(rng, 44)}` },
    { keyName: 'SNOWFLAKE_PASSWORD', value: `${randAlnum(rng, 24)}!${randInt(rng, 10, 99)}` },
    { keyName: 'VAULT_ROLE_TOKEN', value: `hvs.${randAlnum(rng, 24)}` },
  ];

  const [apiSecret, secondarySecret] = pickN(rng, providerSecrets, 2);

  return {
    domain,
    awsAccessKey: randomAwsAccessKey(rng),
    awsSecretKey: randBase64Url(rng, 40),
    dbEngine,
    dbDsn,
    redisUrl,
    jwtToken: randomValidJwt(rng, domain, nowMs),
    apiSecret: apiSecret!,
    secondarySecret: secondarySecret!,
    region,
  };
}

export function recentIsoTimestamp(rng: Rng, nowMs = Date.now()): string {
  const offsetMs = randInt(rng, 60_000, 14 * 86_400_000);
  return new Date(nowMs - offsetMs).toISOString();
}
