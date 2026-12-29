#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { configFromEnv } from './core/config.ts';
import { buildDecoyCatalog } from './core/path-generator.ts';
import { formatAlertPayload, resolveAlertFormat } from './core/alerting.ts';
import { generateEphemeralSeed } from './core/prng.ts';
import { compareHeadersForMirror, parseEnvFile, runConfigDoctor } from './core/doctor.ts';
import { mintPlantedCanary, normalizePlantedOrigin, PLANTED_MINT_TYPES } from './core/planted-canaries.ts';
import type { PlantedMintType } from './core/planted-canaries.ts';
import { TarpitEngine } from './core/tarpit-engine.ts';
import { isPlaceholderSeed } from './core/config.ts';
import type { TarpitEvent } from './core/types.ts';

function loadDotEnvIfPresent(envPath = path.resolve(process.cwd(), '.env')): Record<string, string> {
  if (!fs.existsSync(envPath)) return {};
  try {
    return parseEnvFile(fs.readFileSync(envPath, 'utf8'));
  } catch {
    return {};
  }
}

const BOOLEAN_FLAGS = new Set(['non-interactive', 'send', 'force', 'prod']);

function parseArgs(argv: string[]): { cmd: string; flags: Record<string, string> } {
  const cmd = argv[0] ?? 'help';
  const flags: Record<string, string> = {};
  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = 'true';
        continue;
      }
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      }
      // Value flags without a following value are ignored rather than coerced to "true"
    }
  }
  return { cmd, flags };
}

/**
 * Serialises one value for the generated .env so parseEnvFile (and systemd EnvironmentFile / docker env_file)
 * read back exactly what was entered. Line breaks are flattened, so a value can never add a second KEY=value
 * line, and anything the parser would otherwise cut or unwrap (" #" comments, quotes, spaces) is quoted.
 */
function envValue(raw: string): string {
  const flat = raw.replace(/[\r\n]+/g, ' ').trim();
  if (!/[\s#"']/.test(flat)) return flat;
  if (!flat.includes("'")) return `'${flat}'`;
  if (!flat.includes('"')) return `"${flat}"`;
  return `"${flat.replace(/"/g, "'")}"`;
}

/**
 * A webhook URL is a bearer secret (Slack / Discord / PagerDuty put the credential in the path or query), and
 * `test-alert --send` output lands in terminals, CI logs and tickets: only the origin is ever printed.
 */
function redactWebhookUrl(raw: string): string {
  try {
    const u = new URL(raw);
    return `${u.origin}/***`;
  } catch {
    return '<invalid webhook URL>';
  }
}

async function runInit(flags: Record<string, string>): Promise<void> {
  const outPath = path.resolve(process.cwd(), flags.out ?? '.env');
  const nonInteractive = flags['non-interactive'] === 'true' || !input.isTTY;

  // A live seed is not disposable: planted canaries and every decoy path are derived from it. Only a file
  // with no usable seed (a copied .env.example, a stub) is replaced without --force.
  if (flags.force !== 'true' && fs.existsSync(outPath) && !isPlaceholderSeed(loadDotEnvIfPresent(outPath).TARPIT_SEED ?? '')) {
    console.error(`Refusing to overwrite ${outPath}: it already holds a TARPIT_SEED.`);
    console.error('Replacing the seed orphans every planted canary and rotates all decoy paths. Edit the file instead,');
    console.error('write elsewhere with --out <file>, or pass --force to replace it.');
    process.exitCode = 1;
    return;
  }

  let orgHint = flags.org ?? '';
  let trustedProxy = flags.proxy ?? 'none';
  let alertWebhook = flags.webhook ?? '';
  let aiProvider = flags['ai-provider'] ?? 'none';
  let aiApiKey = flags['ai-key'] ?? '';
  let aiContext = flags['ai-context'] ?? '';

  if (!nonInteractive) {
    const rl = readline.createInterface({ input, output });
    try {
      console.log('\nTokenMire Interactive Setup Wizard');
      console.log('----------------------------------');
      orgHint = (await rl.question('1. Company/app short name for realistic decoys (optional, e.g. acme): ')).trim() || orgHint;
      const proxyAns = (await rl.question('2. Reverse proxy mode [none | cloudflare | xff] (default: none): ')).trim();
      if (proxyAns === 'cloudflare' || proxyAns === 'xff' || proxyAns === 'none') trustedProxy = proxyAns;
      alertWebhook = (await rl.question('3. Alert webhook URL (Slack/Discord/PagerDuty, optional): ')).trim() || alertWebhook;
      const aiAns = (await rl.question('4. Enable optional AI decoy synthesizer? [none | gemini | openai] (default: none): ')).trim();
      if (aiAns === 'gemini' || aiAns === 'openai') {
        aiProvider = aiAns;
        aiApiKey = (await rl.question(`   ${aiProvider.toUpperCase()} API key (saved to .env only, never committed): `)).trim();
        aiContext = (await rl.question('   Short business context (e.g. "B2B SaaS payments API"): ')).trim();
      }
    } finally {
      rl.close();
    }
  }

  const seed = flags.seed || generateEphemeralSeed();
  const dashboardToken = flags['dashboard-token'] || generateEphemeralSeed();

  const lines = [
    '# Generated by `node src/cli.ts init` — keep this file secret!',
    `TARPIT_SEED=${envValue(seed)}`,
    `TARPIT_ORG_HINT=${envValue(orgHint)}`,
    `ROTATION_WINDOW_HOURS=24`,
    `EPOCH_REFRESH_COOLDOWN_MIN=120`,
    `DECOYS_PER_CATEGORY=6`,
    `BASE_TTFB_MS=350`,
    `DRIP_DELAY_MS=180`,
    `DRIP_CHUNKS=5`,
    `MAX_CONCURRENT_PER_IP=4`,
    `MAX_GLOBAL_CONCURRENT_STREAMS=500`,
    `ENABLE_ROBOTS_LURE=true`,
    `TRUSTED_PROXY=${envValue(trustedProxy)}`,
    `TRUSTED_PROXY_HOPS=1`,
    `PORT=8787`,
    `MIRROR_HEADERS_JSON=`,
    `DASHBOARD_TOKEN=${envValue(dashboardToken)}`,
    `ADMIN_PATH_PREFIX=/_tarpit`,
    `ALERT_WEBHOOK_URL=${envValue(alertWebhook)}`,
    `ALERT_FORMAT=auto`,
    `PAGERDUTY_ROUTING_KEY=`,
    `ALERT_COOLDOWN_SEC=60`,
    `SIEM_PUSH_URL=`,
    `SIEM_PUSH_TOKEN=`,
    `SIEM_PUSH_FORMAT=ecs`,
    `AI_PROVIDER=${envValue(aiProvider)}`,
    `AI_API_KEY=${envValue(aiApiKey)}`,
    `AI_MODEL=`,
    `AI_BASE_URL=`,
    `AI_BUSINESS_CONTEXT=${envValue(aiContext)}`,
    `AI_MAX_CALLS_PER_HOUR=30`,
    `AI_TIMEOUT_MS=2500`,
    '',
  ];

  fs.writeFileSync(outPath, lines.join('\n'), { mode: 0o600 });
  fs.chmodSync(outPath, 0o600);
  console.log(`\nWrote secure config (mode 0600) to ${outPath}`);
  console.log(`  TARPIT_SEED:     ${seed.slice(0, 8)}... (${seed.length} chars)`);
  console.log(`  DASHBOARD_TOKEN: ${dashboardToken.slice(0, 8)}... (${dashboardToken.length} chars)`);
  console.log('\nNext steps:');
  console.log('  1. Verify config:  npm run doctor');
  console.log('  2. Start server:   npm run dev');
  console.log('  3. Open dashboard: http://localhost:8787/_tarpit/dashboard (use DASHBOARD_TOKEN from .env)');
}

/**
 * Headers TokenMire sends on a representative decoy (the first env_config path), for --compare. Side-effect
 * free: no alert webhook, no SIEM push, no billed AI call, no KV (the sampling engine gets no store).
 */
async function sampleDecoyHeaders(env: Record<string, string | undefined>): Promise<Headers> {
  const config = {
    ...configFromEnv(env),
    baseTtfbMs: 0,
    dripDelayMs: 0,
    dripChunks: 1,
    alertWebhookUrl: undefined,
    siemPushUrl: undefined,
    aiProvider: 'none' as const,
    aiApiKey: undefined,
  };
  const catalog = buildDecoyCatalog(config);
  const decoy = catalog.decoys.find((d) => d.category === 'env_config') ?? catalog.decoys[0]!;
  const result = await new TarpitEngine(config).handle(new Request(new URL(decoy.path, 'https://decoy.invalid')), {
    remoteAddress: '127.0.0.1',
  });
  await result.response?.body?.cancel();
  return result.response?.headers ?? new Headers(config.mirrorHeaders);
}

async function runCompare(url: string, env: Record<string, string | undefined>): Promise<boolean> {
  let target: URL;
  try {
    target = new URL(url);
    if (target.protocol !== 'https:' && target.protocol !== 'http:') throw new Error('scheme');
  } catch {
    console.log(`[FAIL] --compare needs an http(s) URL, got "${url}"`);
    return false;
  }
  let upstream: Response;
  try {
    upstream = await fetch(target, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(8000) });
    await upstream.body?.cancel();
  } catch (err) {
    console.log(`[FAIL] Could not fetch ${target.origin}: ${(err as Error).message}`);
    return false;
  }
  const diff = compareHeadersForMirror(upstream.headers, await sampleDecoyHeaders(env));
  console.log(`\nHeader comparison against ${target.origin} (HTTP ${upstream.status})`);
  console.log('-----------------------------------------------------------');
  if (upstream.status >= 300 && upstream.status < 400) {
    console.log(`[WARN] ${target.origin} answered with a redirect (HTTP ${upstream.status}): compare against the final URL instead.`);
  }
  const names = Object.keys(diff.suggested);
  if (names.length === 0) {
    console.log('[PASS] Decoy responses already mirror every safe upstream header.');
  } else {
    for (const name of names) console.log(`[WARN] Upstream sends ${name}: ${diff.suggested[name]}`);
    console.log(`\nSuggested: MIRROR_HEADERS_JSON='${diff.mirrorHeadersJson.replace(/'/g, "'\\''")}'`);
  }
  if (diff.decoyOnly.length > 0) console.log(`[INFO] Decoy-only headers (upstream lacks them): ${diff.decoyOnly.join(', ')}`);
  if (diff.ignored.length > 0) console.log(`[INFO] Not mirrored (per-response or unsafe): ${diff.ignored.join(', ')}`);
  return true;
}

async function runMintCanary(flags: Record<string, string>, env: Record<string, string | undefined>): Promise<void> {
  const type = flags.type as PlantedMintType | undefined;
  const seed = (flags.seed ?? env.TARPIT_SEED ?? '').trim();
  const usage = `Usage: node src/cli.ts mint-canary --type <${PLANTED_MINT_TYPES.join('|')}> --label <name> --origin <https://...> [--seed <seed>]`;
  if (!type || !(PLANTED_MINT_TYPES as readonly string[]).includes(type) || !flags.label || !flags.origin) {
    console.error(usage);
    process.exitCode = 1;
    return;
  }
  if (isPlaceholderSeed(seed)) {
    console.error('TARPIT_SEED is missing or a placeholder: set it in .env or pass --seed (the deployed seed, or tags will not verify).');
    process.exitCode = 1;
    return;
  }
  if (!normalizePlantedOrigin(flags.origin)) {
    console.error('--origin must be an https:// URL (http:// only for localhost).');
    process.exitCode = 1;
    return;
  }
  try {
    const minted = await mintPlantedCanary(seed, type, flags.label, flags.origin);
    // Notes go to stderr so `mint-canary ... > .mcp.json` writes a clean, valid file
    console.error(`# TokenMire planted canary: ${minted.kind}/${minted.label} (never expires; any request to it is CRITICAL)`);
    console.error(`# Trigger URL: ${minted.url}`);
    console.error(`# Save as: ${minted.filename}`);
    process.stdout.write(minted.content);
  } catch (err) {
    console.error((err as Error).message);
    console.error(usage);
    process.exitCode = 1;
  }
}

function parseWranglerVars(content: string): Record<string, string> {
  const out: Record<string, string> = {};
  let inVars = false;
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('[')) {
      inVars = line === '[vars]';
      continue;
    }
    if (!inVars) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if (val.startsWith('"') || val.startsWith("'")) {
      const q = val[0]!;
      const close = val.indexOf(q, 1);
      if (close > 0) val = val.slice(1, close);
    } else {
      const hash = val.indexOf('#');
      if (hash >= 0) val = val.slice(0, hash).trim();
    }
    out[key] = val;
  }
  return out;
}

async function runDoctor(flags: Record<string, string>): Promise<void> {
  const wranglerFlag = flags.wrangler;
  const target: 'node' | 'workers' | undefined =
    flags.target === 'workers' || flags.target === 'node'
      ? flags.target
      : wranglerFlag
        ? 'workers'
        : undefined;

  let loadedLabel = 'env vars only';
  let fileEnv: Record<string, string> = {};
  if (wranglerFlag) {
    const wranglerPath = wranglerFlag === 'true' ? path.resolve(process.cwd(), 'wrangler.toml') : path.resolve(process.cwd(), wranglerFlag);
    if (!fs.existsSync(wranglerPath)) {
      console.error(`Wrangler config not found: ${wranglerPath}`);
      process.exitCode = 1;
      return;
    }
    fileEnv = parseWranglerVars(fs.readFileSync(wranglerPath, 'utf8'));
    loadedLabel = `loaded ${path.basename(wranglerPath)} [vars]`;
  } else {
    const envFile = flags.env ? path.resolve(process.cwd(), flags.env) : path.resolve(process.cwd(), '.env');
    fileEnv = loadDotEnvIfPresent(envFile);
    if (fs.existsSync(envFile)) loadedLabel = `loaded ${path.basename(envFile)}`;
  }
  const mergedEnv: Record<string, string | undefined> = { ...fileEnv, ...process.env };
  const badProdEquals = process.argv.slice(2).some((a) => a.startsWith('--prod='));
  if (badProdEquals) {
    console.error('Invalid flag syntax: use --prod (boolean) or --profile prod.');
    process.exitCode = 1;
    return;
  }
  const rawProfile = flags.profile?.trim().toLowerCase();
  if (rawProfile !== undefined && rawProfile !== 'default' && rawProfile !== 'prod' && rawProfile !== 'production') {
    console.error(`Invalid --profile="${flags.profile}": expected "default" or "prod".`);
    process.exitCode = 1;
    return;
  }
  const isProd = flags.prod === 'true' || rawProfile === 'prod' || rawProfile === 'production';
  const doctorOpts = target || isProd
    ? { ...(target ? { target } : {}), ...(isProd ? { profile: 'prod' as const } : {}) }
    : undefined;

  const report = runConfigDoctor(mergedEnv, undefined, doctorOpts);
  console.log(`\nTokenMire Config Doctor (${loadedLabel}${target ? `, target=${target}` : ''}${isProd ? ', profile=prod' : ''})`);
  console.log('-----------------------------------------------------------');
  for (const c of report.checks) {
    const icon = c.status === 'pass' ? '[PASS]' : c.status === 'warn' ? '[WARN]' : '[FAIL]';
    console.log(`${icon} ${c.message}`);
    if (c.fix) {
      console.log(`       -> Fix: ${c.fix}`);
    }
  }
  console.log('-----------------------------------------------------------');
  console.log(`Summary: ${report.passCount} passed, ${report.warnCount} warnings, ${report.failCount} failed`);
  if (!report.ok) {
    process.exitCode = 1;
  }
  if (flags.compare && !(await runCompare(flags.compare, mergedEnv))) {
    process.exitCode = 1;
  }
}

const { cmd, flags } = parseArgs(process.argv.slice(2));
const fileEnv = loadDotEnvIfPresent();
const envWithDotEnv: Record<string, string | undefined> = { ...fileEnv, ...process.env };

if (cmd === 'init') {
  await runInit(flags);
} else if (cmd === 'doctor') {
  await runDoctor(flags);
} else if (cmd === 'mint-canary') {
  await runMintCanary(flags, envWithDotEnv);
} else if (cmd === 'paths') {
  const config = configFromEnv({
    ...envWithDotEnv,
    TARPIT_SEED: flags.seed ?? envWithDotEnv.TARPIT_SEED,
    TARPIT_ORG_HINT: flags.org ?? envWithDotEnv.TARPIT_ORG_HINT,
    DECOYS_PER_CATEGORY: flags.per ?? envWithDotEnv.DECOYS_PER_CATEGORY,
    ROTATION_WINDOW_HOURS: flags.rotate ?? envWithDotEnv.ROTATION_WINDOW_HOURS,
  });

  const catalog = buildDecoyCatalog(config);
  console.log(`Seed: ${config.seed.slice(0, 8)}... (${config.seed.length} chars) | Window: ${catalog.windowId} | Total Decoys: ${catalog.decoys.length}`);
  console.log('');
  for (const d of catalog.decoys) {
    const tag = d.advertisedInRobots ? '[robots]' : '        ';
    console.log(`${tag} ${d.category.padEnd(17)} ${d.path}`);
  }
} else if (cmd === 'test-alert') {
  const config = configFromEnv({
    ...envWithDotEnv,
    TARPIT_SEED: flags.seed ?? envWithDotEnv.TARPIT_SEED ?? 'cli-alert-test-seed',
    ALERT_WEBHOOK_URL: flags.webhook ?? envWithDotEnv.ALERT_WEBHOOK_URL,
    ALERT_FORMAT: flags.format ?? envWithDotEnv.ALERT_FORMAT,
  });

  const sampleEvent: TarpitEvent = {
    timestamp: new Date().toISOString(),
    ip: '198.51.100.42',
    method: 'POST',
    path: '/internal/ops-console',
    query: '',
    category: 'admin_portal',
    statusCode: 200,
    userAgent: 'artex-enrich/1.0',
    artexIndicators: ['ua:artex-enrich', 'canary:replayed:jwt_jti'],
    aiAgentScore: 95,
    interRequestMs: 420,
    burstCount2s: 4,
    canaryReplays: [{ type: 'jwt_jti', value: 'a1b2c3d4e5f60718', originallyIssuedToIp: '198.51.100.42' }],
    estimatedBytesServed: 1420,
    estimatedTokensBurned: 355,
    estimatedDripMs: 1240,
    windowId: 1,
    epoch: 0,
    severity: 'critical',
    triggerReason: 'canary_asset_replayed_by_agent',
    session: {
      ip: '198.51.100.42',
      clusterKey: 'ip:198.51.100.42',
      firstSeen: new Date().toISOString(),
      lastSeen: new Date().toISOString(),
      hitCount: 3,
      labyrinthHits: 2,
      credentialAttempts: 1,
      canaryReplays: 1,
      maxAiAgentScore: 95,
      categoriesVisited: ['admin_portal', 'labyrinth_hop'],
      totalBytesServed: 4120,
      totalTokensBurned: 1030,
      totalTimeTrappedMs: 3900,
      indicators: ['ua:artex-enrich', 'canary:replayed:jwt_jti'],
    },
  };

  const payload = formatAlertPayload(config, sampleEvent);
  const format = resolveAlertFormat(config);

  if (flags.send === 'true' && config.alertWebhookUrl) {
    try {
      const res = await fetch(config.alertWebhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: AbortSignal.timeout(5000),
        body: JSON.stringify(payload),
      });
      await res.body?.cancel();
      console.log(`Sent ${format} test alert to ${redactWebhookUrl(config.alertWebhookUrl)} -> HTTP ${res.status}`);
      if (!res.ok) {
        console.error(`Webhook rejected the test alert (HTTP ${res.status}).`);
        process.exitCode = 1;
      }
    } catch (err) {
      const cause = (err as { cause?: { code?: string; message?: string } }).cause;
      console.error(`Could not deliver test alert to ${redactWebhookUrl(config.alertWebhookUrl)}: ${cause?.code ?? cause?.message ?? (err as Error).message}`);
      process.exitCode = 1;
    }
  } else {
    console.log(`Previewing ${format} alert payload (pass --webhook <url> --send to deliver):`);
    console.log(JSON.stringify(payload, null, 2));
  }
} else {
  console.log('TokenMire CLI — Usage:');
  console.log('  node src/cli.ts init [--non-interactive] [--org acme] [--out .env] [--force]');
  console.log('  node src/cli.ts doctor [--env .env] [--wrangler [wrangler.toml]] [--target node|workers] [--prod] [--compare https://your-origin.example/]');
  console.log('  node src/cli.ts mint-canary --type <mcp|kubeconfig|webhook|s3|env> --label <name> --origin <https://...> [--seed <seed>]');
  console.log('  node src/cli.ts paths --seed <unique-seed> [--org acme] [--per 6] [--rotate 24]');
  console.log('  node src/cli.ts test-alert [--format slack|discord|pagerduty|generic] [--webhook <url> --send]');
  console.log('  node src/server.ts');
}
