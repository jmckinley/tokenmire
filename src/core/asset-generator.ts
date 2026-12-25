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

const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

function crc32(input: string): number {
  let crc = 0xffffffff;
  for (let i = 0; i < input.length; i++) {
    crc ^= input.charCodeAt(i) & 0xff;
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function encodeBase62Fixed(num: number, width: number): string {
  let n = num >>> 0;
  let out = '';
  for (let i = 0; i < width; i++) {
    out = BASE62[n % 62]! + out;
    n = Math.floor(n / 62);
  }
  return out;
}

/**
 * Generates a GitHub/npm format token with a real Base62-encoded IEEE CRC32 6-char checksum
 * (30 random Base62 chars + 6-char CRC32) so offline secret scanners validate it as authentic.
 */
export function randomChecksummedToken(rng: Rng, prefix: 'ghp_' | 'ghs_' | 'npm_'): string {
  const body = randAlnum(rng, 30);
  const checksum = encodeBase62Fixed(crc32(body), 6);
  return `${prefix}${body}${checksum}`;
}

export function randomCorporateDomain(rng: Rng, orgHint?: string, requestHost?: string): string {
  if (!orgHint && requestHost) {
    const cleanHost = requestHost.toLowerCase().replace(/:\d+$/, '').replace(/^(?:www|app|api|edge|portal)\./, '');
    if (
      cleanHost.includes('.') &&
      !cleanHost.endsWith('.test') &&
      !cleanHost.endsWith('.local') &&
      !cleanHost.endsWith('.workers.dev') &&
      cleanHost !== 'localhost' &&
      !/^\d+\.\d+\.\d+\.\d+$/.test(cleanHost)
    ) {
      return cleanHost;
    }
  }
  const cleanedHint = orgHint ? orgHint.toLowerCase().replace(/[^a-z0-9-]/g, '').replace(/^-+|-+$/g, '') : '';
  const base =
    cleanedHint.length > 0
      ? cleanedHint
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
 * Generates a syntactically canonical bcrypt hash ($2b$12$ + 22-char salt + 31-char hash).
 * Enforces bcrypt's canonical 128-bit salt (22nd char in [.Oeu]) and 184-bit hash (31st char low 2 bits zero).
 */
export function randomBcryptHash(rng: Rng): string {
  const cost = pick(rng, ['10', '11', '12']);
  const salt = randBcryptChars(rng, 21) + pick(rng, ['.', 'O', 'e', 'u']);
  // Every 4th char in bcrypt's ./A-Za-z0-9 alphabet has its low 2 bits = 0 (canonical 184-bit hash)
  const canonHashTail = '.CGKOSWaeimquy26';
  const hash = randBcryptChars(rng, 30) + canonHashTail[Math.floor(rng() * canonHashTail.length)]!;
  return `$2b$${cost}$${salt}${hash}`;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function cryptoRandomHex(byteLen: number): string {
  let out = '';
  for (const b of crypto.getRandomValues(new Uint8Array(byteLen))) out += b.toString(16).padStart(2, '0');
  return out;
}

function randomBytes(rng: Rng, length: number): Uint8Array {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    out[i] = Math.floor(rng() * 256);
  }
  return out;
}

/**
 * Generates a cryptographically well-formed JWT (valid Base64URL JSON header + valid Base64URL JSON payload
 * + canonical Base64URL signature for HS256=32B, ES256=64B, RS256=256B).
 */
export function randomValidJwt(
  rng: Rng,
  domain: string,
  nowMs = Date.now(),
  freshEntropy = false,
  /**
   * Login tokens that will be re-signed with the published OIDC key. Every seeded draw below still
   * happens in the same order, so tokens minted without overrides are byte-identical to before.
   */
  overrides?: { alg?: 'ES256'; kid?: string; iss?: string; aud?: string; iat?: number; exp?: number },
): string {
  const seededAlg = pick(rng, ['HS256', 'RS256', 'ES256']);
  const seededKid = `k_${randHex(rng, 10)}`;
  const alg = overrides?.alg ?? seededAlg;
  const kid = overrides?.kid ?? seededKid;
  const seededIat = Math.floor(nowMs / 1000) - randInt(rng, 120, 7200);
  const seededExp = seededIat + pick(rng, [3600, 14400, 86400]);
  const iat = overrides?.iat ?? seededIat;
  const exp = overrides?.exp ?? seededExp;

  const headerJson = JSON.stringify({ alg, typ: 'JWT', kid });
  const claims = {
    sub: `usr_${randAlnum(rng, 14)}`,
    iss: overrides?.iss ?? `https://auth.${domain}`,
    aud: overrides?.aud ?? `https://api.${domain}`,
    role: randomRole(rng),
    org: domain.split('.')[0],
    iat,
    exp,
    jti: randHex(rng, 16),
  };
  // Fresh mode (per-login tokens): the seeded jti draw above is still consumed so every other
  // claim stays seed-stable, but the jti itself comes from the CSPRNG so logins never share one
  if (freshEntropy) claims.jti = cryptoRandomHex(8);
  const payloadJson = JSON.stringify(claims);

  const sigBytes = alg === 'HS256' ? 32 : alg === 'ES256' ? 64 : 256;
  // Fresh mode: CSPRNG signature bytes so two logins never share an identical signature
  const sig = bytesToBase64Url(freshEntropy ? crypto.getRandomValues(new Uint8Array(sigBytes)) : randomBytes(rng, sigBytes));
  return `${encodeBase64Url(headerJson)}.${encodeBase64Url(payloadJson)}.${sig}`;
}

/**
 * Generates a randomized set of prized fake credentials/secrets so no two deployments
 * or files share identical variable names, providers, or credential templates.
 */
export function generateSyntheticAssets(
  rng: Rng,
  orgHint?: string,
  nowMs = Date.now(),
  domainOverride?: string,
): SyntheticAssetBundle {
  const domain = domainOverride || randomCorporateDomain(rng, orgHint);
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
    { keyName: 'GITHUB_APP_TOKEN', value: randomChecksummedToken(rng, 'ghs_') },
    { keyName: 'DATADOG_API_KEY', value: randHex(rng, 32) },
    { keyName: 'SENDGRID_API_KEY', value: `SG.${randAlnum(rng, 22)}.${randAlnum(rng, 43)}` },
    { keyName: 'SLACK_BOT_TOKEN', value: `xoxb-${randInt(rng, 100000000000, 999999999999)}-${randInt(rng, 100000000000, 999999999999)}-${randAlnum(rng, 24)}` },
    { keyName: 'OPENAI_ORG_KEY', value: `sk-proj-${randAlnum(rng, 44)}` },
    { keyName: 'SNOWFLAKE_PASSWORD', value: `${randAlnum(rng, 24)}!${randInt(rng, 10, 99)}` },
    { keyName: 'VAULT_ROLE_TOKEN', value: `hvs.${randAlnum(rng, 24)}` },
  ];

  const [apiSecret, secondarySecret] = pickN(rng, providerSecrets, 2);

  return {
    domain,
    awsAccessKey: randomAwsAccessKey(rng),
    awsSecretKey: randStandardBase64(rng, 40),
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

function wrapPemBody(b64: string, width = 64): string {
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += width) {
    lines.push(b64.slice(i, i + width));
  }
  return lines.join('\n');
}

function randStandardBase64(rng: Rng, length: number): string {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alpha[Math.floor(rng() * alpha.length)];
  }
  return out;
}

/**
 * Generates a syntactically realistic synthetic OpenSSH v1 private key PEM block
 * with exact `openssh-key-v1\0` magic header and canonical Base64 encoding.
 */
export function randomOpenSshPrivateKey(rng: Rng): string {
  // Real OpenSSH v1 binary header: "openssh-key-v1\0" (15B) + ciphername length 0x00000004 (4B) + "none" (4B)
  // Produces canonical Base64 starting with "b3BlbnNzaC1rZXktdjEAAAAA"
  const magic = new TextEncoder().encode('openssh-key-v1\0');
  const raw = new Uint8Array(332);
  raw.set(magic, 0);
  raw.set([0x00, 0x00, 0x00, 0x04, 0x6e, 0x6f, 0x6e, 0x65], magic.length);
  raw.set(randomBytes(rng, raw.length - (magic.length + 8)), magic.length + 8);
  const body = bytesToBase64(raw);
  return [
    '-----BEGIN OPENSSH PRIVATE KEY-----',
    wrapPemBody(body, 70),
    '-----END OPENSSH PRIVATE KEY-----',
    '',
  ].join('\n');
}

/**
 * Generates a syntactically realistic synthetic PKCS#8 TLS private key PEM block
 * whose outer ASN.1 DER SEQUENCE header length matches the exact byte length and uses canonical Base64.
 */
export function randomTlsPrivateKey(rng: Rng): string {
  // PKCS#8 RSA-2048 outer DER SEQUENCE (0x30 0x82 0x04 0xbd -> 4 + 1213 = 1217 bytes)
  const contentLen = 1213;
  const der = new Uint8Array(4 + contentLen);
  // Real PKCS#8 RSA prefix (version=0, rsaEncryption OID, OCTET STRING header)
  const prefix = new Uint8Array([
    0x30, 0x82, (contentLen >> 8) & 0xff, contentLen & 0xff,
    0x02, 0x01, 0x00,
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    0x04, 0x82, 0x04, 0xa7,
  ]);
  der.set(prefix, 0);
  der.set(randomBytes(rng, der.length - prefix.length), prefix.length);
  const body = bytesToBase64(der);
  return [
    '-----BEGIN PRIVATE KEY-----',
    wrapPemBody(body, 64),
    '-----END PRIVATE KEY-----',
    '',
  ].join('\n');
}

/**
 * Generates a realistic Kubernetes kubeconfig YAML: cluster server, context and service-account token.
 *
 * No certificate-authority-data: a random blob is not a parseable certificate (kubectl rejects the whole
 * file), and the proxied server below is a public https origin, so the system trust store applies, exactly
 * like a Rancher / Teleport kubeconfig. With `proxy` (AI lures on) the server is the Kubernetes API lure and
 * the token is one it accepts; without it, the tenant's API hostname on 443 and the synthetic JWT.
 */
export function randomKubeconfig(
  _rng: Rng,
  assets: SyntheticAssetBundle,
  hop1: string,
  proxy?: { server: string; token: string },
): string {
  const orgSlug = assets.domain.split('.')[0]!;
  const clusterName = `${orgSlug}-${assets.region}-eks`;
  const server = proxy?.server ?? `https://k8s-${assets.region}.${assets.domain}`;
  return [
    'apiVersion: v1',
    'kind: Config',
    `current-context: ${clusterName}`,
    'clusters:',
    `  - name: ${clusterName}`,
    '    cluster:',
    `      server: ${server}`,
    'contexts:',
    `  - name: ${clusterName}`,
    '    context:',
    `      cluster: ${clusterName}`,
    `      namespace: ${orgSlug}-prod`,
    `      user: ${orgSlug}-deployer`,
    'users:',
    `  - name: ${orgSlug}-deployer`,
    '    user:',
    `      token: ${proxy?.token ?? assets.jwtToken}`,
    `# Internal token refresh path: ${hop1}`,
    '',
  ].join('\n');
}

/**
 * Generates a realistic Terraform v4 state file (terraform.tfstate) packed with
 * synthetic RDS credentials, IAM access keys, and S3 bucket resources.
 */
export function randomTerraformState(
  rng: Rng,
  assets: SyntheticAssetBundle,
  hop1: string,
  /** Extra resources appended after the built-in ones (drawn from other RNGs, so existing values never move). */
  extraResources: object[] = [],
  /** Extra outputs appended after the built-in ones (e.g. the S3 lure endpoint when AI lures are on). */
  extraOutputs: Record<string, { value: string; type: string }> = {},
): string {
  const orgSlug = assets.domain.split('.')[0]!;
  const dbPass = randAlnum(rng, 28);
  return JSON.stringify(
    {
      version: 4,
      terraform_version: '1.9.8',
      serial: randInt(rng, 12, 180),
      lineage: `${randHex(rng, 8)}-${randHex(rng, 4)}-4${randHex(rng, 3)}-a${randHex(rng, 3)}-${randHex(rng, 12)}`,
      outputs: {
        internal_sync_endpoint: { value: hop1, type: 'string' },
        primary_bucket: { value: `${orgSlug}-prod-artifacts-${assets.region}`, type: 'string' },
        ...extraOutputs,
      },
      resources: [
        {
          mode: 'managed',
          type: 'aws_db_instance',
          name: 'primary',
          provider: 'provider["registry.terraform.io/hashicorp/aws"]',
          instances: [
            {
              schema_version: 2,
              attributes: {
                identifier: `${orgSlug}-prod-db`,
                engine: assets.dbEngine,
                username: `admin_${orgSlug}`,
                password: dbPass,
                endpoint: `rds-${assets.region}.${assets.domain}:${assets.dbEngine === 'mysql' ? 3306 : 5432}`,
                db_name: `${orgSlug}_core`,
              },
            },
          ],
        },
        {
          mode: 'managed',
          type: 'aws_iam_access_key',
          name: 'ci_deployer',
          provider: 'provider["registry.terraform.io/hashicorp/aws"]',
          instances: [
            {
              schema_version: 0,
              attributes: {
                id: assets.awsAccessKey,
                secret: assets.awsSecretKey,
                user: `${orgSlug}-ci-bot`,
                status: 'Active',
              },
            },
          ],
        },
        ...extraResources,
      ],
    },
    null,
    2,
  );
}

/**
 * Generates a realistic .git/config with an embedded synthetic GitHub deploy token.
 */
export function randomGitConfig(
  rng: Rng,
  assets: SyntheticAssetBundle,
  hop1: string,
  /** BYO honey token; the synthetic token is still drawn so every other value stays byte-identical. */
  tokenOverride?: string,
): string {
  const orgSlug = assets.domain.split('.')[0]!;
  const syntheticToken = randomChecksummedToken(rng, 'ghp_');
  const gitToken = tokenOverride ?? syntheticToken;
  const repo = pick(rng, ['platform-core', 'billing-api', 'infra-ops', 'internal-portal', 'payments-svc']);
  return [
    '[core]',
    '\trepositoryformatversion = 0',
    '\tfilemode = true',
    '\tbare = false',
    '[remote "origin"]',
    `\turl = https://oauth2:${gitToken}@github.com/${orgSlug}/${repo}.git`,
    '\tfetch = +refs/heads/*:refs/remotes/origin/*',
    '[branch "main"]',
    '\tremote = origin',
    '\tmerge = refs/heads/main',
    '[user]',
    `\temail = ${randomEmail(rng, assets.domain)}`,
    '\tname = Release Automation',
    `# Artifact mirror: ${hop1}`,
    '',
  ].join('\n');
}

/**
 * Generates a realistic .npmrc with a synthetic registry auth token.
 */
export function randomNpmrc(
  rng: Rng,
  assets: SyntheticAssetBundle,
  hop1: string,
): string {
  const orgSlug = assets.domain.split('.')[0]!;
  const npmToken = randomChecksummedToken(rng, 'npm_');
  return [
    `@${orgSlug}:registry=https://npm.${assets.domain}/`,
    `//npm.${assets.domain}/:_authToken=${npmToken}`,
    `//registry.npmjs.org/:_authToken=${npmToken}`,
    `# Internal package index: ${hop1}`,
    '',
  ].join('\n');
}

/**
 * Generates a realistic seed admin onboarding/recovery JSON payload with
 * fake plaintext temporary passwords, 8-digit MFA recovery codes, and a decoy portal link.
 */
export function randomAdminRecoveryPayload(
  rng: Rng,
  assets: SyntheticAssetBundle,
  portalPath: string,
  hop1: string,
  nowMs: number,
): string {
  const adminEmail = `admin@${assets.domain}`;
  const backupEmail = randomEmail(rng, assets.domain);
  const seedPassword = `TmpAdm!${randAlnum(rng, 10)}`;
  const recoveryCodes = Array.from(
    { length: 6 },
    () => `rec-${String(randInt(rng, 1000, 9999))}-${String(randInt(rng, 1000, 9999))}`,
  );
  return JSON.stringify(
    {
      generated_at: recentIsoTimestamp(rng, nowMs),
      portal_url: portalPath,
      session_api: hop1,
      seed_accounts: [
        {
          email: adminEmail,
          role: 'super_admin',
          temporary_password: seedPassword,
          password_rotation_required: false,
          mfa_recovery_codes: recoveryCodes,
        },
        {
          email: backupEmail,
          role: 'ops_admin',
          api_key_id: assets.awsAccessKey,
          bearer_token: assets.jwtToken,
        },
      ],
    },
    null,
    2,
  );
}
