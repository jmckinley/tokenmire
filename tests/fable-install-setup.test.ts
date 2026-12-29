/**
 * Install, setup, CLI and deployment verification for TokenMire v1.3.0.
 *
 * Everything here runs the real entrypoints as an operator would: `node src/cli.ts <cmd>` and
 * `node src/server.ts` as subprocesses in throwaway directories, against live loopback HTTP servers.
 * No external dependencies, no network beyond 127.0.0.1. Every temp directory, child process and
 * listener is tracked and torn down (see the hygiene suite at the bottom and the root `after` hook).
 *
 * Synthetic credentials are assembled with join() so no secret-shaped literal exists in this file.
 */
import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { configFromEnv, isPlaceholderSeed } from '../src/core/config.ts';
import { parseEnvFile, runConfigDoctor } from '../src/core/doctor.ts';
import { buildDecoyCatalog } from '../src/core/path-generator.ts';
import { mintPlantedCanary, PLANTED_MINT_TYPES } from '../src/core/planted-canaries.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { TarpitConfig, TarpitEvent } from '../src/core/types.ts';
import { createTarpitMiddleware } from '../src/adapters/node.ts';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const CLI = path.join(ROOT, 'src/cli.ts');
const SERVER = path.join(ROOT, 'src/server.ts');
const POSIX = process.platform !== 'win32';
const TMP_PREFIX = 'tm-fable-install-';
const HEX32 = /^[0-9a-f]{32}$/;
const j = (...parts: string[]): string => parts.join('');

/* ------------------------------------------------------------------ resource tracking */

const tempDirs: string[] = [];
const children = new Set<ChildProcess>();
const listeners = new Set<http.Server>();

function tmp(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), TMP_PREFIX));
  tempDirs.push(dir);
  return dir;
}

function track(child: ChildProcess): ChildProcess {
  children.add(child);
  child.once('close', () => children.delete(child));
  return child;
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function removeTempDirs(): void {
  for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
}

after(async () => {
  for (const child of children) child.kill('SIGKILL');
  for (const server of listeners) {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
  removeTempDirs();
});

/* ------------------------------------------------------------------ helpers */

/** A minimal environment: nothing from the developer's shell (TARPIT_*, PORT, DASHBOARD_TOKEN) leaks in. */
function cleanEnv(cwd: string, extra: Record<string, string> = {}): Record<string, string> {
  return { PATH: process.env.PATH ?? '', HOME: cwd, NO_COLOR: '1', ...extra };
}

interface RunResult {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
}

/**
 * Runs `node <argv...>` with an argument array (never through a shell). Async on purpose: several tests
 * serve the CLI from an HTTP server living in this same process.
 */
function runNode(argv: string[], opts: { cwd: string; env?: Record<string, string>; stdin?: string; timeoutMs?: number }): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    const child = track(spawn(process.execPath, argv, { cwd: opts.cwd, env: cleanEnv(opts.cwd, opts.env), stdio: ['pipe', 'pipe', 'pipe'] }));
    let stdout = '';
    let stderr = '';
    child.stdout!.on('data', (c: Buffer) => (stdout += c.toString()));
    child.stderr!.on('data', (c: Buffer) => (stderr += c.toString()));
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`timed out: node ${argv.join(' ')}\nstdout: ${stdout}\nstderr: ${stderr}`));
    }, opts.timeoutMs ?? 30_000);
    child.once('error', reject);
    child.once('close', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr });
    });
    child.stdin!.on('error', () => undefined);
    child.stdin!.end(opts.stdin ?? '');
  });
}

const cli = (args: string[], opts: { cwd: string; env?: Record<string, string>; stdin?: string }): Promise<RunResult> => runNode([CLI, ...args], opts);

function assertNoStackTrace(r: RunResult, what: string): void {
  assert.doesNotMatch(r.stderr + r.stdout, /\n\s+at .+:\d+:\d+\)?/, `${what} printed a stack trace:\n${r.stderr}`);
}

function readEnv(file: string): Record<string, string> {
  return parseEnvFile(fs.readFileSync(file, 'utf8'));
}

function fileMode(file: string): string {
  return (fs.statSync(file).mode & 0o777).toString(8);
}

/** Rewrites KEY=value lines (null deletes the line); keys not present yet are appended. */
function patchEnv(text: string, patch: Record<string, string | null>): string {
  const seen = new Set<string>();
  const lines = text.split('\n').flatMap((line) => {
    const key = line.match(/^([A-Z0-9_]+)=/)?.[1];
    if (key === undefined || !(key in patch)) return [line];
    seen.add(key);
    return patch[key] === null ? [] : [`${key}=${patch[key]}`];
  });
  for (const [key, value] of Object.entries(patch)) if (!seen.has(key) && value !== null) lines.push(`${key}=${value}`);
  return `${lines.join('\n').replace(/\n+$/, '')}\n`;
}

interface Origin {
  port: number;
  url: string;
  close: () => Promise<void>;
}

async function listen(handler: http.RequestListener): Promise<Origin> {
  const server = http.createServer(handler);
  listeners.add(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as net.AddressInfo;
  return {
    port,
    url: `http://127.0.0.1:${port}`,
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      listeners.delete(server);
    },
  };
}

async function freePort(): Promise<number> {
  const probe = net.createServer();
  await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const { port } = probe.address() as net.AddressInfo;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  return port;
}

async function portIsFree(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const probe = net.createServer();
    probe.once('error', () => resolve(false));
    probe.listen(port, () => probe.close(() => resolve(true)));
  });
}

function readBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

const get = (url: string, init: RequestInit = {}): Promise<Response> => fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(15_000), ...init });

interface FreshInstall {
  dir: string;
  file: string;
  text: string;
  env: Record<string, string>;
  run: RunResult;
}

/** Runs `init --non-interactive` in a fresh temp dir and returns the directory plus the parsed file. */
async function freshInit(extra: string[] = []): Promise<FreshInstall> {
  const dir = tmp();
  const run = await cli(['init', '--non-interactive', ...extra], { cwd: dir });
  assert.equal(run.code, 0, run.stderr);
  const file = path.join(dir, '.env');
  const text = fs.readFileSync(file, 'utf8');
  return { dir, file, text, env: parseEnvFile(text), run };
}

/* ------------------------------------------------------------------ pty driver for the interactive wizard */

const shq = (s: string): string => `'${s.replace(/'/g, `'\\''`)}'`;

/**
 * Runs a command under script(1) so it sees a real TTY, and answers each prompt as it appears (readline
 * drops lines typed ahead of a question, as a human never would).
 *
 * BSD script(1) rejects the socketpair Node uses for 'pipe' stdio, so keystrokes go through `cat |`, which
 * gives it a true pipe. The shell text is a fixed string: the command travels as positional parameters
 * (BSD) or as one quoted word built from constant test paths (util-linux, which only takes a string).
 * Stdin is closed once `doneWhen` shows up in the output, which lets cat, script and the shell exit.
 */
function runInPty(argv: string[], cwd: string, answers: Array<[prompt: string, answer: string]>, doneWhen: RegExp): Promise<{ out: string; answered: number; timedOut: boolean }> {
  return new Promise((resolve) => {
    const shArgs = process.platform === 'linux' ? ['-c', 'cat | script -qec "$1" /dev/null', 'sh', argv.map(shq).join(' ')] : ['-c', 'cat | script -q /dev/null "$@"', 'sh', ...argv];
    const child = track(spawn('/bin/sh', shArgs, { cwd, env: cleanEnv(cwd, { TERM: 'xterm' }), stdio: ['pipe', 'pipe', 'pipe'], detached: true }));
    let out = '';
    let cursor = 0;
    let answered = 0;
    let timedOut = false;
    let closing = false;
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        process.kill(-child.pid!, 'SIGKILL');
      } catch {
        child.kill('SIGKILL');
      }
    }, 20_000);
    child.stdin!.on('error', () => undefined);
    child.stdout!.on('data', (c: Buffer) => {
      out += c.toString();
      while (answered < answers.length) {
        const [prompt, answer] = answers[answered]!;
        const at = out.indexOf(prompt, cursor);
        if (at < 0) break;
        cursor = at + prompt.length;
        answered++;
        child.stdin!.write(`${answer}\r`);
      }
      if (!closing && doneWhen.test(out)) {
        closing = true;
        setTimeout(() => child.stdin!.end(), 150);
      }
    });
    let settled = false;
    const done = (): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ out, answered, timedOut });
    };
    child.once('error', done);
    child.once('close', done);
  });
}

/** Printed last by a successful init, or by the overwrite guard. */
const WIZARD_DONE = /Open dashboard:|--force/;

let ptyProbe: Promise<boolean> | undefined;
function ptyAvailable(): Promise<boolean> {
  if (!POSIX) return Promise.resolve(false);
  ptyProbe ??= runInPty([process.execPath, '-e', "console.log(process.stdin.isTTY ? 'PTY_OK' : 'PTY_NO')"], os.tmpdir(), [], /PTY_(OK|NO)/).then((r) => r.out.includes('PTY_OK'));
  return ptyProbe;
}

const WIZARD_PROMPTS = {
  org: 'short name for realistic decoys',
  proxy: 'Reverse proxy mode',
  webhook: 'Alert webhook URL',
  ai: 'AI decoy synthesizer',
  aiKey: 'API key',
  aiContext: 'Short business context',
} as const;

/* ------------------------------------------------------------------ secret-shaped pattern catalogue */

const SECRET_PATTERNS: Array<[name: string, re: RegExp]> = [
  ['AWS access key id', new RegExp(`${j('AK', 'IA')}[A-Z2-7]{16}`)],
  ['AWS temporary key id', new RegExp(`${j('AS', 'IA')}[A-Z2-7]{16}`)],
  ['OpenAI / Anthropic style key', new RegExp(`\\b${j('s', 'k', '-')}[A-Za-z0-9_-]{20,}`)],
  ['Stripe live key', new RegExp(`${j('s', 'k', '_', 'live', '_')}[A-Za-z0-9]{8,}`)],
  ['GitHub token', new RegExp(`${j('gh', '[pousr]', '_')}[A-Za-z0-9]{20,}`)],
  ['npm token', new RegExp(`\\b${j('np', 'm', '_')}[A-Za-z0-9]{20,}`)],
  ['Slack token', new RegExp(`${j('xo', 'x[abprs]', '-')}[A-Za-z0-9-]{10,}`)],
  ['Slack webhook', new RegExp(`${j('hooks.slack', '.com/services/')}T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+`)],
  ['private key block', new RegExp(`${j('-----BEGIN', ' ')}[A-Z ]*PRIVATE KEY`)],
  ['JWT', /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\./],
  ['long hex secret', /\b[0-9a-f]{32,}\b/i],
];

function secretFindings(text: string): string[] {
  return SECRET_PATTERNS.filter(([, re]) => re.test(text)).map(([name]) => name);
}

const SECRET_ENV_NAMES = [
  'TARPIT_SEED',
  'DASHBOARD_TOKEN',
  'AI_API_KEY',
  'SIEM_PUSH_TOKEN',
  'PAGERDUTY_ROUTING_KEY',
  'HONEY_AWS_ACCESS_KEY_ID',
  'HONEY_AWS_SECRET_ACCESS_KEY',
  'HONEY_GITHUB_TOKEN',
  'HONEY_OPENAI_API_KEY',
  'HONEY_ANTHROPIC_API_KEY',
];

/* ====================================================================== 1. init */

describe('1. Setup wizard: node src/cli.ts init', () => {
  it('piped (scripted, non-TTY) stdin never hangs and never leaks typed-ahead lines into the config', async () => {
    const dir = tmp();
    const r = await cli(['init'], { cwd: dir, stdin: 'typed-ahead-org\nxff\nhttps://ignored.example/hook\ngemini\n' });
    assert.equal(r.code, 0, r.stderr);
    const env = readEnv(path.join(dir, '.env'));
    assert.equal(env.TARPIT_ORG_HINT, '', 'stdin is not a TTY, so the wizard must not consume it');
    assert.equal(env.TRUSTED_PROXY, 'none');
    assert.equal(env.ALERT_WEBHOOK_URL, '');
    assert.equal(env.AI_PROVIDER, 'none');
    assert.doesNotMatch(r.stdout, /Interactive Setup Wizard/);
  });

  it('writes .env with mode 0600 and freshly generated 128-bit TARPIT_SEED and DASHBOARD_TOKEN', async () => {
    const { file, env, text } = await freshInit();
    if (POSIX) assert.equal(fileMode(file), '600');
    assert.match(env.TARPIT_SEED!, HEX32);
    assert.match(env.DASHBOARD_TOKEN!, HEX32);
    assert.notEqual(env.TARPIT_SEED, env.DASHBOARD_TOKEN, 'seed and dashboard token must be independent secrets');
    assert.equal(isPlaceholderSeed(env.TARPIT_SEED!), false);
    assert.equal(isPlaceholderSeed(env.DASHBOARD_TOKEN!), false);
    assert.doesNotMatch(text, /replace-with|change-me|your-secret|<[a-z-]+>/i, 'no placeholder text in a generated config');
    assert.ok(text.endsWith('\n'));
  });

  it('is created 0600 even under a fully permissive umask', { skip: !POSIX }, async () => {
    const dir = tmp();
    const r = await runNode(['--import', 'data:text/javascript,process.umask(0)', CLI, 'init', '--non-interactive'], { cwd: dir });
    assert.equal(r.code, 0, r.stderr);
    assert.equal(fileMode(path.join(dir, '.env')), '600');
  });

  it('masks both secrets on stdout (safe to run in CI logs) and prints the next steps', async () => {
    const { env, run } = await freshInit();
    assert.ok(!run.stdout.includes(env.TARPIT_SEED!), 'full seed printed');
    assert.ok(!run.stdout.includes(env.DASHBOARD_TOKEN!), 'full dashboard token printed');
    assert.ok(run.stdout.includes(`${env.TARPIT_SEED!.slice(0, 8)}... (32 chars)`));
    assert.match(run.stdout, /mode 0600/);
    assert.match(run.stdout, /npm run doctor/);
    assert.match(run.stdout, /npm run dev/);
    assert.equal(run.stderr, '');
  });

  it('generates unique secrets on every run', async () => {
    const runs = await Promise.all([freshInit(), freshInit(), freshInit()]);
    assert.equal(new Set(runs.map((r) => r.env.TARPIT_SEED)).size, 3);
    assert.equal(new Set(runs.map((r) => r.env.DASHBOARD_TOKEN)).size, 3);
  });

  it('persists --org / --proxy / --webhook, and its defaults match the engine DEFAULT_CONFIG', async () => {
    const { env } = await freshInit(['--org', 'acme', '--proxy', 'cloudflare', '--webhook', 'https://alerts.example.com/hook']);
    assert.equal(env.TARPIT_ORG_HINT, 'acme');
    assert.equal(env.TRUSTED_PROXY, 'cloudflare');
    assert.equal(env.ALERT_WEBHOOK_URL, 'https://alerts.example.com/hook');
    const cfg = configFromEnv(env);
    const expected: Partial<TarpitConfig> = {
      seed: env.TARPIT_SEED,
      dashboardToken: env.DASHBOARD_TOKEN,
      organizationHint: 'acme',
      trustedProxy: 'cloudflare',
      alertWebhookUrl: 'https://alerts.example.com/hook',
    };
    for (const key of Object.keys(DEFAULT_CONFIG) as Array<keyof TarpitConfig>) {
      assert.deepEqual(cfg[key], key in expected ? expected[key] : DEFAULT_CONFIG[key], `init default for ${key} drifted from DEFAULT_CONFIG`);
    }
  });

  it('honours --seed / --dashboard-token and resolves a relative --out against the working directory', async () => {
    const dir = tmp();
    fs.mkdirSync(path.join(dir, 'conf'));
    const seed = 'fable-explicit-seed-value-for-init';
    const token = 'fable-explicit-dashboard-token-val';
    const r = await cli(['init', '--non-interactive', '--seed', seed, '--dashboard-token', token, '--out', 'conf/prod.env'], { cwd: dir });
    assert.equal(r.code, 0, r.stderr);
    const out = path.join(dir, 'conf/prod.env');
    assert.deepEqual([readEnv(out).TARPIT_SEED, readEnv(out).DASHBOARD_TOKEN], [seed, token]);
    if (POSIX) assert.equal(fileMode(out), '600');
    assert.equal(fs.existsSync(path.join(dir, '.env')), false, '--out must not also write ./.env');
  });

  it('round-trips free-text values containing " #", quotes and spaces through the .env parser', async () => {
    const context = 'B2B SaaS #1 payments & invoicing';
    const apiKey = j('test', '-gemini-', 'key', '-0123456789');
    const { env, dir } = await freshInit(['--org', 'acme', '--ai-provider', 'gemini', '--ai-key', apiKey, '--ai-context', context]);
    assert.equal(env.AI_BUSINESS_CONTEXT, context, 'value was truncated at " #" when read back');
    assert.equal(env.AI_API_KEY, apiKey);
    assert.equal(configFromEnv(env).aiBusinessContext, context);
    const quoted = await freshInit(['--ai-context', `"Acme" payments API`]);
    assert.equal(quoted.env.AI_BUSINESS_CONTEXT, `"Acme" payments API`);
    const doctor = await cli(['doctor'], { cwd: dir });
    assert.equal(doctor.code, 0, doctor.stdout);
    assert.match(doctor.stdout, /AI synthesizer enabled \(gemini/);
  });

  it('a newline inside a flag value cannot inject extra KEY=value lines (seed / token override)', async () => {
    const injectedSeed = 'injected-attacker-seed-000000000000';
    const { env, text } = await freshInit(['--org', `acme\nTARPIT_SEED=${injectedSeed}\nDASHBOARD_TOKEN=pwned-token-0000000000`]);
    assert.match(env.TARPIT_SEED!, HEX32, 'injected line replaced the generated seed');
    assert.match(env.DASHBOARD_TOKEN!, HEX32, 'injected line replaced the generated dashboard token');
    assert.equal(text.split('\n').filter((l) => l.startsWith('TARPIT_SEED=')).length, 1);
    assert.ok(env.TARPIT_ORG_HINT!.startsWith('acme'));
  });

  it('refuses to clobber an existing .env that holds a real TARPIT_SEED, unless --force is given', async () => {
    const first = await freshInit();
    const again = await cli(['init', '--non-interactive'], { cwd: first.dir });
    assert.equal(again.code, 1, 'init silently replaced a live seed: every planted canary and decoy path would be orphaned');
    assert.match(again.stderr, /--force/);
    assertNoStackTrace(again, 'init on an existing .env');
    assert.equal(fs.readFileSync(first.file, 'utf8'), first.text, 'existing .env must be byte-identical after a refused init');
    if (POSIX) assert.equal(fileMode(first.file), '600');

    const forced = await cli(['init', '--non-interactive', '--force'], { cwd: first.dir });
    assert.equal(forced.code, 0, forced.stderr);
    const replaced = readEnv(first.file);
    assert.match(replaced.TARPIT_SEED!, HEX32);
    assert.notEqual(replaced.TARPIT_SEED, first.env.TARPIT_SEED);
    if (POSIX) assert.equal(fileMode(first.file), '600');
  });

  it('still replaces (and re-secures to 0600) an existing .env with no usable seed, e.g. a copied .env.example', async () => {
    const dir = tmp();
    const file = path.join(dir, '.env');
    fs.writeFileSync(file, 'TARPIT_SEED=replace-with-a-long-random-seed\nDASHBOARD_TOKEN=\n', { mode: 0o644 });
    if (POSIX) fs.chmodSync(file, 0o644);
    const r = await cli(['init', '--non-interactive'], { cwd: dir });
    assert.equal(r.code, 0, r.stderr);
    assert.match(readEnv(file).TARPIT_SEED!, HEX32);
    if (POSIX) assert.equal(fileMode(file), '600');
  });

  describe('interactive wizard on a real TTY (driven through a pty)', () => {
    let pty = false;
    before(async () => {
      pty = await ptyAvailable();
    });

    it('default answers (standard tarpit profile): Enter x4 yields a doctor-clean config', async (t) => {
      if (!pty) return t.skip('script(1) pty not available');
      const dir = tmp();
      const r = await runInPty([process.execPath, CLI, 'init'], dir, [
        [WIZARD_PROMPTS.org, ''],
        [WIZARD_PROMPTS.proxy, ''],
        [WIZARD_PROMPTS.webhook, ''],
        [WIZARD_PROMPTS.ai, ''],
      ], WIZARD_DONE);
      assert.equal(r.timedOut, false, r.out);
      assert.equal(r.answered, 4, r.out);
      assert.match(r.out, /TokenMire Interactive Setup Wizard/);
      const env = readEnv(path.join(dir, '.env'));
      assert.match(env.TARPIT_SEED!, HEX32);
      assert.match(env.DASHBOARD_TOKEN!, HEX32);
      assert.deepEqual([env.TARPIT_ORG_HINT, env.TRUSTED_PROXY, env.ALERT_WEBHOOK_URL, env.AI_PROVIDER, env.AI_API_KEY], ['', 'none', '', 'none', '']);
      assert.equal(env.TARPIT_MODE, undefined, 'the wizard leaves the default (tarpit) mode');
      assert.equal(configFromEnv(env).tarpitMode, 'tarpit');
      if (POSIX) assert.equal(fileMode(path.join(dir, '.env')), '600');
      assert.ok(!r.out.includes(env.TARPIT_SEED!), 'wizard echoed the full seed to the terminal');
      const doctor = await cli(['doctor'], { cwd: dir });
      assert.equal(doctor.code, 0, doctor.stdout);
    });

    it('custom org hint, Cloudflare proxy, webhook and the AI branch are all written and validated', async (t) => {
      if (!pty) return t.skip('script(1) pty not available');
      const dir = tmp();
      const apiKey = j('wizard', '-gemini-', 'key', '-9876543210');
      const r = await runInPty([process.execPath, CLI, 'init'], dir, [
        [WIZARD_PROMPTS.org, 'acme'],
        [WIZARD_PROMPTS.proxy, 'cloudflare'],
        [WIZARD_PROMPTS.webhook, 'https://alerts.example.com/tokenmire'],
        [WIZARD_PROMPTS.ai, 'gemini'],
        [WIZARD_PROMPTS.aiKey, apiKey],
        [WIZARD_PROMPTS.aiContext, 'B2B SaaS #1 payments API'],
      ], WIZARD_DONE);
      assert.equal(r.timedOut, false, r.out);
      assert.equal(r.answered, 6, r.out);
      const env = readEnv(path.join(dir, '.env'));
      assert.equal(env.TARPIT_ORG_HINT, 'acme');
      assert.equal(env.TRUSTED_PROXY, 'cloudflare');
      assert.equal(env.ALERT_WEBHOOK_URL, 'https://alerts.example.com/tokenmire');
      assert.equal(env.AI_PROVIDER, 'gemini');
      assert.equal(env.AI_API_KEY, apiKey);
      assert.equal(env.AI_BUSINESS_CONTEXT, 'B2B SaaS #1 payments API');
      const doctor = await cli(['doctor'], { cwd: dir });
      assert.equal(doctor.code, 0, doctor.stdout);
      assert.match(doctor.stdout, /Summary: \d+ passed, 0 warnings, 0 failed/);
    });

    it('unrecognised answers fall back to safe defaults instead of writing an invalid config', async (t) => {
      if (!pty) return t.skip('script(1) pty not available');
      const dir = tmp();
      const r = await runInPty([process.execPath, CLI, 'init', '--org', 'flagorg'], dir, [
        [WIZARD_PROMPTS.org, ''],
        [WIZARD_PROMPTS.proxy, 'nginx-maybe'],
        [WIZARD_PROMPTS.webhook, ''],
        [WIZARD_PROMPTS.ai, 'claude'],
      ], WIZARD_DONE);
      assert.equal(r.timedOut, false, r.out);
      const env = readEnv(path.join(dir, '.env'));
      assert.equal(env.TRUSTED_PROXY, 'none');
      assert.equal(env.AI_PROVIDER, 'none');
      assert.equal(env.TARPIT_ORG_HINT, 'flagorg', 'an empty answer keeps the --org flag value');
    });

    it('refuses to overwrite a live .env before asking a single question', async (t) => {
      if (!pty) return t.skip('script(1) pty not available');
      const first = await freshInit();
      const r = await runInPty([process.execPath, CLI, 'init'], first.dir, [[WIZARD_PROMPTS.org, 'should-not-be-asked']], WIZARD_DONE);
      assert.equal(r.timedOut, false, r.out);
      assert.equal(r.answered, 0, 'wizard prompted even though it was going to refuse');
      assert.match(r.out, /--force/);
      assert.equal(fs.readFileSync(first.file, 'utf8'), first.text);
    });
  });
});

/* ====================================================================== 2. doctor */

describe('2. Preflight validator: node src/cli.ts doctor', () => {
  let base: FreshInstall;
  let caseNo = 0;
  before(async () => {
    base = await freshInit();
  });

  /** Writes a variant of the generated config next to it and runs `doctor --env <file>` on it. */
  async function doctorWith(patch: Record<string, string | null>, extraArgs: string[] = [], env: Record<string, string> = {}): Promise<RunResult> {
    const file = path.join(base.dir, `case-${++caseNo}.env`);
    fs.writeFileSync(file, patchEnv(base.text, patch), { mode: 0o600 });
    return cli(['doctor', '--env', file, ...extraArgs], { cwd: base.dir, env });
  }

  it('a freshly generated .env passes cleanly (exit 0, 0 failed) via the default ./.env lookup', async () => {
    const r = await cli(['doctor'], { cwd: base.dir });
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /TokenMire Config Doctor \(loaded \.env\)/);
    assert.match(r.stdout, /\[PASS\] TARPIT_SEED is set \(32 chars\)\./);
    assert.match(r.stdout, /\[PASS\] DASHBOARD_TOKEN is configured/);
    assert.match(r.stdout, /\[PASS\] TARPIT_MODE="tarpit"/);
    assert.match(r.stdout, /Summary: \d+ passed, 1 warnings, 0 failed/);
    assert.match(r.stdout, /\[WARN\] ALERT_WEBHOOK_URL is unset/, 'the only warning on a default config is the missing webhook');
    assert.doesNotMatch(r.stdout, /\[FAIL\]/);
    assert.equal(r.stderr, '');
  });

  it('never prints the seed or dashboard token it validated', async () => {
    const r = await cli(['doctor'], { cwd: base.dir });
    assert.ok(!r.stdout.includes(base.env.TARPIT_SEED!) && !r.stderr.includes(base.env.TARPIT_SEED!));
    assert.ok(!r.stdout.includes(base.env.DASHBOARD_TOKEN!) && !r.stderr.includes(base.env.DASHBOARD_TOKEN!));
  });

  it('missing or placeholder TARPIT_SEED fails with exit 1 and names the fix', async () => {
    const seeds = [null, '', 'replace-with-a-long-random-seed', 'change-me', 'default-dev-seed-change-in-production', 'your-secret-seed'];
    const results = await Promise.all(seeds.map((seed) => doctorWith({ TARPIT_SEED: seed })));
    results.forEach((r, i) => {
      assert.equal(r.code, 1, `seed=${String(seeds[i])} should fail\n${r.stdout}`);
      assert.match(r.stdout, /\[FAIL\] TARPIT_SEED is missing or using a placeholder\/default value\./);
      assert.match(r.stdout, /-> Fix: Run `node src\/cli\.ts init`/);
      assert.match(r.stdout, /Summary: \d+ passed, \d+ warnings, 1 failed/);
    });
  });

  it('a short TARPIT_SEED warns but does not fail', async () => {
    const r = await doctorWith({ TARPIT_SEED: 'tooshort1' });
    assert.equal(r.code, 0, r.stdout);
    assert.match(r.stdout, /\[WARN\] TARPIT_SEED is short \(9 chars\)/);
  });

  it('missing DASHBOARD_TOKEN warns that the dashboard and SIEM feeds are disabled; a weak one warns with its length', async () => {
    const missing = await doctorWith({ DASHBOARD_TOKEN: null });
    assert.equal(missing.code, 0, missing.stdout);
    assert.match(missing.stdout, /\[WARN\] DASHBOARD_TOKEN is unset/);
    assert.match(missing.stdout, /Summary: \d+ passed, 2 warnings, 0 failed/);
    const weak = await doctorWith({ DASHBOARD_TOKEN: 'hunter2' });
    assert.equal(weak.code, 0, weak.stdout);
    assert.match(weak.stdout, /\[WARN\] DASHBOARD_TOKEN is short \(7 chars\)/);
    assert.ok(!weak.stdout.includes('hunter2'), 'weak token value must not be echoed');
  });

  it('TARPIT_MODE=stealth on top of the generated timing values warns that decoys are still delayed', async () => {
    const r = await doctorWith({ TARPIT_MODE: 'stealth' });
    assert.equal(r.code, 0, r.stdout);
    assert.match(r.stdout, /\[PASS\] TARPIT_MODE="stealth" \(Silent Canary Mode preset, overridden by explicit BASE_TTFB_MS and DRIP_DELAY_MS/);
    assert.match(r.stdout, /\[WARN\] TARPIT_MODE="stealth" but BASE_TTFB_MS and DRIP_DELAY_MS is set above 0, so decoys are still delayed\. HEAD is not delayed while GET is/);
    assert.match(r.stdout, /-> Fix: Remove BASE_TTFB_MS \/ DRIP_DELAY_MS/);
    const onlyDrip = await doctorWith({ TARPIT_MODE: 'stealth', BASE_TTFB_MS: null });
    assert.match(onlyDrip.stdout, /\[WARN\] TARPIT_MODE="stealth" but DRIP_DELAY_MS is set above 0/);
    assert.doesNotMatch(onlyDrip.stdout, /HEAD is not delayed/);
  });

  it('a true stealth profile (timing lines removed) has no latency warning; strict auth clears the fingerprint warning', async () => {
    const stealth = { TARPIT_MODE: 'stealth', BASE_TTFB_MS: null, DRIP_DELAY_MS: null, DRIP_CHUNKS: null };
    const permissive = await doctorWith(stealth);
    assert.equal(permissive.code, 0, permissive.stdout);
    assert.match(permissive.stdout, /\[PASS\] TARPIT_MODE="stealth" \(Silent Canary Mode: decoys answer at wire speed/);
    assert.doesNotMatch(permissive.stdout, /still delayed/);
    assert.match(permissive.stdout, /\[WARN\] AUTH_GATE_MODE is unset \("permissive"\) in stealth mode/);
    const strict = await doctorWith({ ...stealth, AUTH_GATE_MODE: 'strict', AUTH_GATE_GRAPHQL: 'auto' });
    assert.equal(strict.code, 0, strict.stdout);
    assert.match(strict.stdout, /\[PASS\] AUTH_GATE_MODE="strict"/);
    assert.match(strict.stdout, /\[PASS\] AUTH_GATE_GRAPHQL="auto": GraphQL queries require a verified credential/);
    assert.match(strict.stdout, /Summary: \d+ passed, 1 warnings, 0 failed/);
  });

  it('a half-configured BYO AWS honey pair warns, naming the half that is set (never its value)', async () => {
    const akid = j('AK', 'IA', 'HONEYTESTKEY2345');
    const secret = j('hOnEy/SeCrEt+KeY', '0123456789abcdefghijKLMN');
    const onlyId = await doctorWith({ HONEY_AWS_ACCESS_KEY_ID: akid });
    assert.equal(onlyId.code, 0, onlyId.stdout);
    assert.match(onlyId.stdout, /\[WARN\] Only HONEY_AWS_ACCESS_KEY_ID is set: the BYO AWS pair is not embedded/);
    assert.match(onlyId.stdout, /-> Fix: Set both HONEY_AWS_ACCESS_KEY_ID and HONEY_AWS_SECRET_ACCESS_KEY, or neither\./);
    assert.ok(!onlyId.stdout.includes(akid));
    const onlySecret = await doctorWith({ HONEY_AWS_SECRET_ACCESS_KEY: secret });
    assert.match(onlySecret.stdout, /\[WARN\] Only HONEY_AWS_SECRET_ACCESS_KEY is set/);
    assert.ok(!onlySecret.stdout.includes(secret));
    const both = await doctorWith({ HONEY_AWS_ACCESS_KEY_ID: akid, HONEY_AWS_SECRET_ACCESS_KEY: secret });
    assert.match(both.stdout, /\[PASS\] BYO honey credentials configured \(HONEY_AWS_ACCESS_KEY_ID, HONEY_AWS_SECRET_ACCESS_KEY\)/);
    assert.doesNotMatch(both.stdout, /Only HONEY_/);
    assert.ok(!both.stdout.includes(akid) && !both.stdout.includes(secret));
  });

  it('invalid enum values fail with exit 1 and say what the runtime would have done', async () => {
    const cases: Array<[Record<string, string>, RegExp]> = [
      [{ AUTH_GATE_MODE: 'paranoid' }, /\[FAIL\] Invalid AUTH_GATE_MODE="paranoid" \(runtime falls back to "permissive"\)/],
      [{ ROOT_LURES: 'sometimes' }, /\[FAIL\] Invalid ROOT_LURES="sometimes" \(runtime falls back to "auto"\)/],
      [{ TARPIT_MODE: 'ninja' }, /\[FAIL\] Invalid TARPIT_MODE="ninja"/],
      [{ TRUSTED_PROXY: 'nginx' }, /\[FAIL\] Invalid TRUSTED_PROXY="nginx"/],
      [{ ALERT_FORMAT: 'teams' }, /\[FAIL\] Invalid ALERT_FORMAT="teams"/],
      [{ ALERT_WEBHOOK_URL: 'not-a-url' }, /\[FAIL\] ALERT_WEBHOOK_URL is not a valid http\(s\) URL/],
      [{ AI_PROVIDER: 'gemini' }, /\[FAIL\] AI_PROVIDER="gemini" is enabled, but AI_API_KEY is missing/],
      [{ MIRROR_HEADERS_JSON: '{not json' }, /\[FAIL\] MIRROR_HEADERS_JSON is not a valid JSON object/],
    ];
    const results = await Promise.all(cases.map(([patch]) => doctorWith(patch)));
    results.forEach((r, i) => {
      assert.equal(r.code, 1, `${JSON.stringify(cases[i]![0])} should exit 1\n${r.stdout}`);
      assert.match(r.stdout, cases[i]![1]);
      assert.match(r.stdout, /Summary: \d+ passed, \d+ warnings, 1 failed/);
      assertNoStackTrace(r, 'doctor');
    });
  });

  it('out-of-range numeric tuning warns (typos are caught before deploy)', async () => {
    const r = await doctorWith({ TRUSTED_PROXY_HOPS: '0', DRIP_CHUNKS: 'five', BASE_TTFB_MS: '999999' });
    assert.equal(r.code, 0, r.stdout);
    for (const name of ['TRUSTED_PROXY_HOPS', 'DRIP_CHUNKS', 'BASE_TTFB_MS']) assert.match(r.stdout, new RegExp(`\\[WARN\\] ${name}="[^"]+" is outside`));
  });

  it('explicit process environment overrides the file, and a missing file falls back to env vars only', async () => {
    const overridden = await doctorWith({ TARPIT_SEED: 'change-me' }, [], { TARPIT_SEED: 'fable-env-override-seed-0123456789' });
    assert.equal(overridden.code, 0, overridden.stdout);
    assert.match(overridden.stdout, /\[PASS\] TARPIT_SEED is set \(34 chars\)/);
    const dir = tmp();
    const none = await cli(['doctor'], { cwd: dir });
    assert.equal(none.code, 1);
    assert.match(none.stdout, /TokenMire Config Doctor \(env vars only\)/);
    const envOnly = await cli(['doctor'], { cwd: dir, env: { TARPIT_SEED: 'fable-env-only-seed-0123456789abcd', DASHBOARD_TOKEN: 'fable-env-only-dashboard-token-01' } });
    assert.equal(envOnly.code, 0, envOnly.stdout);
  });

  describe('doctor --compare against a live local origin', () => {
    let origin: Origin;
    let alertHits = 0;
    const seenPaths: string[] = [];
    before(async () => {
      origin = await listen((req, res) => {
        seenPaths.push(`${req.method} ${req.url}`);
        if (req.url === '/alert') alertHits++;
        if (req.url === '/moved') {
          res.writeHead(302, { Location: '/', Server: 'nginx/1.25.3' });
          return res.end();
        }
        res.setHeader('Server', 'nginx/1.25.3');
        res.setHeader('X-Powered-By', 'Express');
        res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
        res.setHeader('Set-Cookie', 'sid=abc123; HttpOnly');
        res.setHeader('ETag', 'W/"5-abc"');
        res.setHeader('X-Request-Id', 'req-0001');
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.end('<html>real site</html>');
      });
    });
    after(() => origin.close());

    it('runs cleanly and flags Server / X-Powered-By parity gaps with a paste-ready MIRROR_HEADERS_JSON', async () => {
      const r = await doctorWith({ ALERT_WEBHOOK_URL: `${origin.url}/alert` }, ['--compare', `${origin.url}/`]);
      assert.equal(r.code, 0, r.stdout + r.stderr);
      assertNoStackTrace(r, 'doctor --compare');
      assert.match(r.stdout, new RegExp(`Header comparison against http://127\\.0\\.0\\.1:${origin.port} \\(HTTP 200\\)`));
      assert.match(r.stdout, /\[WARN\] Upstream sends Server: nginx\/1\.25\.3/);
      assert.match(r.stdout, /\[WARN\] Upstream sends X-Powered-By: Express/);
      assert.match(r.stdout, /\[WARN\] Upstream sends Strict-Transport-Security: max-age=63072000; includeSubDomains/);
      const suggested = r.stdout.match(/^Suggested: MIRROR_HEADERS_JSON='(.+)'$/m);
      assert.ok(suggested, r.stdout);
      const json = JSON.parse(suggested[1]!) as Record<string, string>;
      assert.equal(json.Server, 'nginx/1.25.3');
      assert.equal(json['X-Powered-By'], 'Express');
      for (const perResponse of ['set-cookie', 'etag', 'x-request-id', 'date', 'content-type', 'content-length']) {
        assert.ok(!Object.keys(json).some((k) => k.toLowerCase() === perResponse), `${perResponse} is per-response and must never be mirrored`);
      }
      const ignored = r.stdout.match(/\[INFO\] Not mirrored \(per-response or unsafe\): (.+)$/m);
      assert.ok(ignored && ['set-cookie', 'etag', 'x-request-id'].every((h) => ignored[1]!.includes(h)), r.stdout);
      assert.ok(seenPaths.includes('GET /'), 'the origin was fetched exactly as given');
      assert.equal(alertHits, 0, '--compare must be side-effect free: no alert webhook POST for the sampled decoy');
    });

    it('applying the suggestion closes the gap: the second run reports full parity', async () => {
      const first = await doctorWith({}, ['--compare', `${origin.url}/`]);
      const value = first.stdout.match(/^Suggested: MIRROR_HEADERS_JSON=('.+')$/m)?.[1];
      assert.ok(value, first.stdout);
      const second = await doctorWith({ MIRROR_HEADERS_JSON: value }, ['--compare', `${origin.url}/`]);
      assert.equal(second.code, 0, second.stdout);
      assert.match(second.stdout, /\[PASS\] MIRROR_HEADERS_JSON is valid JSON\./);
      assert.match(second.stdout, /\[PASS\] Decoy responses already mirror every safe upstream header\./);
      assert.doesNotMatch(second.stdout, /Upstream sends/);
    });

    it('warns on a redirecting origin and exits 1 on an unreachable or non-http target', async () => {
      const redirect = await doctorWith({}, ['--compare', `${origin.url}/moved`]);
      assert.equal(redirect.code, 0, redirect.stdout);
      assert.match(redirect.stdout, /\[WARN\] .* answered with a redirect \(HTTP 302\)/);
      const dead = await freePort();
      const unreachable = await doctorWith({}, ['--compare', `http://127.0.0.1:${dead}/`]);
      assert.equal(unreachable.code, 1, unreachable.stdout);
      assert.match(unreachable.stdout, /\[FAIL\] Could not fetch http:\/\/127\.0\.0\.1:/);
      assertNoStackTrace(unreachable, 'doctor --compare (unreachable)');
      const scheme = await doctorWith({}, ['--compare', 'ftp://127.0.0.1/']);
      assert.equal(scheme.code, 1);
      assert.match(scheme.stdout, /\[FAIL\] --compare needs an http\(s\) URL/);
    });

    it('a failing config still fails when the comparison itself succeeds', async () => {
      const r = await doctorWith({ ROOT_LURES: 'bogus' }, ['--compare', `${origin.url}/`]);
      assert.equal(r.code, 1);
      assert.match(r.stdout, /Header comparison against/);
    });
  });
});

/* ====================================================================== 3. operational commands */

describe('3. CLI operational commands', () => {
  const SEED = 'fable-install-operational-seed-01';
  let work: string;
  before(() => {
    work = tmp();
  });

  function engineFor(seed: string): TarpitEngine {
    return new TarpitEngine({ ...DEFAULT_CONFIG, seed, baseTtfbMs: 0, dripDelayMs: 0, dripChunks: 1 });
  }

  async function trigger(engine: TarpitEngine, url: string, init: RequestInit = {}): Promise<TarpitEvent | undefined> {
    const res = await engine.handle(new Request(url, init), { remoteAddress: '203.0.113.50' });
    await res.response?.arrayBuffer();
    return res.event;
  }

  /** The URL a real client would call after picking up the planted artifact. */
  function clientCall(type: string, stdout: string): { base: string; url: string; init?: RequestInit } {
    switch (type) {
      case 'mcp': {
        const servers = (JSON.parse(stdout) as { mcpServers: Record<string, { type: string; url: string }> }).mcpServers;
        assert.deepEqual(Object.keys(servers), ['prod-db']);
        const entry = servers['prod-db']!;
        assert.equal(entry.type, 'http');
        return { base: entry.url, url: entry.url, init: { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }) } };
      }
      case 'kubeconfig': {
        const server = stdout.match(/^ {4}server: "(.+)"$/m)![1]!;
        assert.match(stdout, /^apiVersion: v1\nkind: Config\n/);
        assert.match(stdout, /^ {4}token: [0-9a-f]{64}$/m);
        assert.match(stdout, /^current-context: "prod-db"$/m);
        return { base: server, url: `${server}/api/v1/namespaces/default/secrets` };
      }
      case 's3': {
        const endpoint = stdout.match(/^endpoint_url = (\S+)$/m)![1]!;
        assert.match(stdout, /^\[profile prod-db\]$/m);
        assert.match(stdout, /^aws_access_key_id = [A-Z2-7]{20}$/m);
        assert.match(stdout, /^aws_secret_access_key = [0-9a-f]{40}$/m);
        return { base: endpoint, url: `${endpoint}/backups/db-dump.sql.gz` };
      }
      case 'env': {
        const parsed = parseEnvFile(stdout);
        assert.deepEqual(Object.keys(parsed), ['PROD_DB_CONFIG_URL', 'PROD_DB_CONFIG_TOKEN']);
        assert.match(parsed.PROD_DB_CONFIG_TOKEN!, /^[0-9a-f]{40}$/);
        return { base: parsed.PROD_DB_CONFIG_URL!, url: parsed.PROD_DB_CONFIG_URL! };
      }
      default:
        assert.match(stdout, /^https:\/\/\S+\n$/);
        return { base: stdout.trim(), url: stdout.trim(), init: { method: 'POST', body: '{"text":"deploy finished"}' } };
    }
  }

  describe('mint-canary', () => {
    for (const type of PLANTED_MINT_TYPES) {
      it(`--type ${type}: clean artifact on stdout, and its trigger URL fires CRITICAL on an engine with the same seed`, async () => {
        const args = ['mint-canary', '--type', type, '--label', 'Prod DB', '--origin', 'https://canary.example.com/ignored/path?x=1', '--seed', SEED];
        const r = await cli(args, { cwd: work });
        assert.equal(r.code, 0, r.stderr);
        const kind = type === 'kubeconfig' ? 'kube' : type;
        const triggerUrl = r.stderr.match(/^# Trigger URL: (\S+)$/m)?.[1];
        assert.ok(triggerUrl, r.stderr);
        assert.match(triggerUrl, new RegExp(`^https://canary\\.example\\.com/_c/${kind}/prod-db/[0-9a-f]{16}$`), 'label is sanitised, origin path/query dropped');
        assert.match(r.stderr, /^# Save as: \S+$/m);
        assert.ok(!r.stdout.includes('# TokenMire'), 'notes belong on stderr so `> file` stays valid');
        assert.ok(!r.stdout.includes(SEED) && !r.stderr.includes(SEED), 'the seed must never be printed');

        const call = clientCall(type, r.stdout);
        assert.equal(call.base, triggerUrl, 'the artifact embeds exactly the trigger URL');

        const event = await trigger(engineFor(SEED), call.url, call.init);
        assert.ok(event, 'no event recorded for a planted canary hit');
        assert.equal(event.severity, 'critical');
        assert.equal(event.category, 'planted_canary');
        assert.equal(event.triggerReason, 'planted_canary_triggered');

        const foreign = await trigger(engineFor(`${SEED}-rotated`), call.url, call.init);
        assert.notEqual(foreign?.category, 'planted_canary', 'a deployment with a different seed must not recognise the tag');

        const again = await cli(args, { cwd: work });
        assert.equal(again.stdout, r.stdout, 'minting is deterministic: a planted canary never rotates');
      });
    }

    it('falls back to TARPIT_SEED from ./.env, so canaries minted after `init` match the server that loads that file', async () => {
      const { dir, env } = await freshInit();
      const r = await cli(['mint-canary', '--type', 'webhook', '--label', 'wiki', '--origin', 'http://localhost:8787'], { cwd: dir });
      assert.equal(r.code, 0, r.stderr);
      assert.match(r.stdout, /^http:\/\/localhost:8787\/_c\/webhook\/wiki\/[0-9a-f]{16}\n$/);
      const event = await trigger(engineFor(env.TARPIT_SEED!), r.stdout.trim());
      assert.equal(event?.severity, 'critical');
      const expected = await mintPlantedCanary(env.TARPIT_SEED!, 'webhook', 'wiki', 'http://localhost:8787');
      assert.equal(r.stdout.trim(), expected.url);
    });

    it('rejects bad input with exit 1, nothing on stdout, a usage hint and no stack trace', async () => {
      const ok = ['--type', 'webhook', '--label', 'x1', '--origin', 'https://a.example', '--seed', SEED];
      const without = (flag: string): string[] => {
        const i = ok.indexOf(flag);
        return [...ok.slice(0, i), ...ok.slice(i + 2)];
      };
      const withValue = (flag: string, value: string): string[] => ok.map((v, i) => (ok[i - 1] === flag ? value : v));
      const cases: Array<[string, string[], RegExp]> = [
        ['invalid --type', withValue('--type', 'ftp'), /Usage: node src\/cli\.ts mint-canary/],
        ['missing --type', without('--type'), /Usage:/],
        ['missing --label', without('--label'), /Usage:/],
        ['--label with no value', [...without('--label'), '--label'], /Usage:/],
        ['label with no usable characters', withValue('--label', '!!!'), /label must contain/],
        ['missing --origin', without('--origin'), /Usage:/],
        ['plain-http public origin', withValue('--origin', 'http://a.example'), /--origin must be an https:\/\/ URL/],
        ['non-URL origin', withValue('--origin', 'not a url'), /--origin must be an https:\/\/ URL/],
        ['origin with embedded credentials', withValue('--origin', 'https://user:pw@a.example'), /--origin must be an https:\/\/ URL/],
        ['file: origin', withValue('--origin', 'file:///etc/passwd'), /--origin must be an https:\/\/ URL/],
        ['missing seed', without('--seed'), /TARPIT_SEED is missing or a placeholder/],
        ['placeholder seed', withValue('--seed', 'change-me'), /TARPIT_SEED is missing or a placeholder/],
      ];
      const results = await Promise.all(cases.map(([, args]) => cli(['mint-canary', ...args], { cwd: work })));
      results.forEach((r, i) => {
        const [name, , expected] = cases[i]!;
        assert.equal(r.code, 1, `${name}: expected exit 1\n${r.stderr}`);
        assert.equal(r.stdout, '', `${name}: stdout must stay empty so a redirect never plants a broken file`);
        assert.match(r.stderr, expected, name);
        assertNoStackTrace(r, name);
      });
    });
  });

  describe('paths', () => {
    const parse = (stdout: string) => {
      const [header, blank, ...rows] = stdout.trimEnd().split('\n');
      const entries = rows.map((row) => {
        const m = row.match(/^(\[robots\]| {8}) (\S+)\s+(\/\S*)$/);
        assert.ok(m, `unparseable catalog row: ${JSON.stringify(row)}`);
        return { robots: m[1] === '[robots]', category: m[2]!, path: m[3]! };
      });
      return { header: header!, blank, entries };
    };

    it('--seed/--org prints the same polymorphic catalog the engine will serve, without leaking the seed', async () => {
      const r = await cli(['paths', '--seed', SEED, '--org', 'acme'], { cwd: work });
      assert.equal(r.code, 0, r.stderr);
      assert.equal(r.stderr, '');
      const { header, blank, entries } = parse(r.stdout);
      const config = configFromEnv({ TARPIT_SEED: SEED, TARPIT_ORG_HINT: 'acme' });
      const catalog = buildDecoyCatalog(config);
      assert.equal(header, `Seed: ${SEED.slice(0, 8)}... (${SEED.length} chars) | Window: ${catalog.windowId} | Total Decoys: ${catalog.decoys.length}`);
      assert.equal(blank, '');
      assert.ok(!r.stdout.includes(SEED), 'full seed printed');
      assert.deepEqual(entries.map((e) => e.path), catalog.decoys.map((d) => d.path));
      assert.deepEqual(entries.map((e) => e.category), catalog.decoys.map((d) => d.category));
      assert.deepEqual(entries.filter((e) => e.robots).map((e) => e.path), catalog.decoys.filter((d) => d.advertisedInRobots).map((d) => d.path));
      assert.ok(entries.some((e) => e.robots) && entries.some((e) => !e.robots), 'expected both advertised and hidden decoys');
      assert.equal(new Set(entries.map((e) => e.path)).size, entries.length, 'duplicate decoy path');
      assert.ok(new Set(entries.map((e) => e.category)).size >= 5, 'catalog should span several decoy categories');
      const engine = new TarpitEngine(config);
      assert.deepEqual(entries.filter((e) => !engine.isDecoyCandidate(new URL(e.path, 'https://app.example.com'), 'GET')).map((e) => e.path), [], 'printed paths a live engine would not trap');
    });

    it('is deterministic per seed, polymorphic across seeds and org hints, and honours --per', async () => {
      const [a, b, otherSeed, otherOrg, small] = await Promise.all([
        cli(['paths', '--seed', SEED, '--org', 'acme'], { cwd: work }),
        cli(['paths', '--seed', SEED, '--org', 'acme'], { cwd: work }),
        cli(['paths', '--seed', `${SEED}-b`, '--org', 'acme'], { cwd: work }),
        cli(['paths', '--seed', SEED, '--org', 'globex'], { cwd: work }),
        cli(['paths', '--seed', SEED, '--per', '2'], { cwd: work }),
      ]);
      assert.equal(a.stdout, b.stdout);
      const pathsOf = (r: RunResult): string[] => parse(r.stdout).entries.map((e) => e.path);
      const overlap = pathsOf(a).filter((p) => pathsOf(otherSeed).includes(p));
      assert.ok(overlap.length < pathsOf(a).length / 2, `a different seed must yield a mostly different catalog (shared ${overlap.length}/${pathsOf(a).length})`);
      assert.notEqual(a.stdout, otherOrg.stdout, 'org hint must influence the catalog');
      assert.ok(pathsOf(small).length < pathsOf(a).length);
      assert.equal(pathsOf(small).length, buildDecoyCatalog(configFromEnv({ TARPIT_SEED: SEED, DECOYS_PER_CATEGORY: '2' })).decoys.length);
    });

    it('reads the seed from ./.env and warns (but still works) when no seed is configured', async () => {
      const { dir, env } = await freshInit(['--org', 'acme']);
      const fromFile = await cli(['paths'], { cwd: dir });
      assert.equal(fromFile.code, 0, fromFile.stderr);
      assert.deepEqual(parse(fromFile.stdout).entries.map((e) => e.path), buildDecoyCatalog(configFromEnv(env)).decoys.map((d) => d.path));
      const none = await cli(['paths'], { cwd: work });
      assert.equal(none.code, 0);
      assert.match(none.stderr, /TARPIT_SEED is unset or using a placeholder/);
    });
  });

  describe('test-alert', () => {
    let hook: Origin;
    let status = 200;
    const received: Array<{ method: string; url: string; contentType: string; body: string }> = [];
    before(async () => {
      hook = await listen((req, res) => {
        void readBody(req).then((body) => {
          received.push({ method: req.method ?? '', url: req.url ?? '', contentType: String(req.headers['content-type']), body });
          res.statusCode = status;
          res.end(status === 200 ? 'ok' : 'nope');
        });
      });
    });
    after(() => hook.close());

    const previewJson = (r: RunResult): Record<string, any> => JSON.parse(r.stdout.slice(r.stdout.indexOf('{')));

    it('--format slack|discord|pagerduty|generic previews valid, correctly shaped JSON without sending anything', async () => {
      const run = (format: string, env: Record<string, string> = {}) => cli(['test-alert', '--format', format, '--seed', SEED, '--webhook', `${hook.url}/hook`], { cwd: work, env });
      const [slack, discord, pagerduty, generic, json] = await Promise.all([run('slack'), run('discord'), run('pagerduty', { PAGERDUTY_ROUTING_KEY: 'fable-routing-key' }), run('generic'), run('json')]);
      for (const r of [slack, discord, pagerduty, generic, json]) {
        assert.equal(r.code, 0, r.stderr);
        assertNoStackTrace(r, 'test-alert preview');
      }
      assert.match(slack.stdout, /^Previewing slack alert payload/);
      const s = previewJson(slack);
      assert.match(s.text, /\[CRITICAL\] Attacker Trapped in TokenMire \(canary_asset_replayed_by_agent\)/);
      assert.deepEqual(s.blocks.map((b: { type: string }) => b.type), ['header', 'section', 'context']);
      assert.equal(s.blocks[1].fields.length, 6);

      assert.match(discord.stdout, /^Previewing discord alert payload/);
      const d = previewJson(discord);
      assert.deepEqual(d.allowed_mentions, { parse: [] }, 'attacker-controlled text must never ping @everyone');
      assert.equal(d.embeds[0].color, 0xdc2626);
      assert.ok(!Number.isNaN(Date.parse(d.embeds[0].timestamp)));

      assert.match(pagerduty.stdout, /^Previewing pagerduty alert payload/);
      const p = previewJson(pagerduty);
      assert.deepEqual([p.routing_key, p.event_action, p.payload.severity, p.payload.source], ['fable-routing-key', 'trigger', 'critical', 'tokenmire']);
      assert.match(p.dedup_key, /^tokenmire:198\.51\.100\.42:/);

      assert.match(generic.stdout, /^Previewing generic alert payload/);
      const g = previewJson(generic);
      assert.deepEqual([g.schema, g.severity, g.triggerReason], ['tokenmire.alert.v2', 'critical', 'canary_asset_replayed_by_agent']);
      assert.equal(g.event.session.ip, '198.51.100.42');

      assert.equal(previewJson(json).schema, 'tokenmire.alert.v2', 'an unknown format name falls back to the generic JSON payload');
      assert.equal(received.length, 0, 'a preview must never deliver');
    });

    it('--webhook <url> --send delivers one real HTTP POST whose body is the previewed payload', async () => {
      received.length = 0;
      const r = await cli(['test-alert', '--seed', SEED, '--webhook', `${hook.url}/hook`, '--send'], { cwd: work });
      assert.equal(r.code, 0, r.stderr);
      // The webhook path is a bearer secret: only the origin is printed (fable-v131-review, finding P2-5)
      assert.match(r.stdout, new RegExp(`^Sent generic test alert to http://127\\.0\\.0\\.1:${hook.port}/\\*\\*\\* -> HTTP 200`));
      assert.equal(received.length, 1);
      const [req] = received;
      assert.deepEqual([req!.method, req!.url, req!.contentType], ['POST', '/hook', 'application/json']);
      const body = JSON.parse(req!.body) as Record<string, any>;
      assert.equal(body.schema, 'tokenmire.alert.v2');
      assert.equal(body.severity, 'critical');
      assert.equal(body.event.category, 'admin_portal');
      assert.equal(body.event.canaryReplays[0].type, 'jwt_jti');
      assert.ok(!req!.body.includes(SEED), 'the seed must never travel in an alert');

      received.length = 0;
      const slack = await cli(['test-alert', '--seed', SEED, '--format', 'slack', '--webhook', `${hook.url}/hook`, '--send'], { cwd: work });
      assert.equal(slack.code, 0, slack.stderr);
      assert.ok(Array.isArray((JSON.parse(received[0]!.body) as { blocks: unknown[] }).blocks));
    });

    it('reads ALERT_WEBHOOK_URL / ALERT_FORMAT from ./.env when --send is used without --webhook', async () => {
      received.length = 0;
      const { dir } = await freshInit(['--webhook', `${hook.url}/from-dotenv`]);
      fs.appendFileSync(path.join(dir, '.env'), 'ALERT_FORMAT=discord\n');
      const r = await cli(['test-alert', '--send'], { cwd: dir });
      assert.equal(r.code, 0, r.stderr);
      assert.equal(received[0]?.url, '/from-dotenv');
      assert.ok(Array.isArray((JSON.parse(received[0]!.body) as { embeds: unknown[] }).embeds));
    });

    it('a rejected or unreachable webhook exits non-zero with a one-line reason (usable as a deploy gate)', async () => {
      received.length = 0;
      status = 500;
      try {
        const rejected = await cli(['test-alert', '--seed', SEED, '--webhook', `${hook.url}/hook`, '--send'], { cwd: work });
        assert.equal(received.length, 1);
        assert.match(rejected.stdout + rejected.stderr, /HTTP 500/);
        assert.equal(rejected.code, 1, 'a webhook that answered 500 was reported as a successful delivery');
      } finally {
        status = 200;
      }
      const dead = await freePort();
      const unreachable = await cli(['test-alert', '--seed', SEED, '--webhook', `http://127.0.0.1:${dead}/hook`, '--send'], { cwd: work });
      assert.equal(unreachable.code, 1);
      assertNoStackTrace(unreachable, 'test-alert --send (unreachable)');
      assert.match(unreachable.stderr, /Could not deliver test alert/);
    });

    it('--send with no webhook configured falls back to a preview instead of failing obscurely', async () => {
      const r = await cli(['test-alert', '--seed', SEED, '--send'], { cwd: work });
      assert.equal(r.code, 0, r.stderr);
      assert.match(r.stdout, /pass --webhook <url> --send to deliver/);
      assert.equal(previewJson(r).schema, 'tokenmire.alert.v2');
    });
  });

  it('unknown commands and bare invocation print usage covering every command', async () => {
    for (const args of [[], ['help'], ['definitely-not-a-command']]) {
      const r = await cli(args, { cwd: work });
      assert.equal(r.code, 0, r.stderr);
      for (const cmd of ['init', 'doctor', 'mint-canary', 'paths', 'test-alert']) assert.match(r.stdout, new RegExp(`node src/cli\\.ts ${cmd}\\b`));
      assert.match(r.stdout, /node src\/server\.ts/);
    }
  });
});

/* ====================================================================== 4. server boot */

describe('4. Fresh server boot and .env auto-load: node src/server.ts', () => {
  type Exit = { code: number | null; signal: NodeJS.Signals | null };
  interface Booted {
    child: ChildProcess;
    stdout: () => string;
    stderr: () => string;
    exited: Promise<Exit>;
  }

  /** Resolves once the startup banner is complete, or as soon as the process exits (boot failure). */
  function boot(cwd: string, env: Record<string, string> = {}): Promise<Booted> {
    return new Promise((resolve, reject) => {
      const child = track(spawn(process.execPath, [SERVER], { cwd, env: cleanEnv(cwd, env), stdio: ['ignore', 'pipe', 'pipe'] }));
      let stdout = '';
      let stderr = '';
      let settling = false;
      const exited = new Promise<Exit>((res) => child.once('close', (code, signal) => res({ code, signal })));
      const booted: Booted = { child, stdout: () => stdout, stderr: () => stderr, exited };
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error(`server did not start listening\nstdout: ${stdout}\nstderr: ${stderr}`));
      }, 20_000);
      child.stderr!.on('data', (c: Buffer) => (stderr += c.toString()));
      child.stdout!.on('data', (c: Buffer) => {
        stdout += c.toString();
        if (stdout.includes('sample decoy paths:') && !settling) {
          settling = true;
          setTimeout(() => {
            clearTimeout(timer);
            resolve(booted);
          }, 150);
        }
      });
      child.once('error', reject);
      void exited.then(() => {
        clearTimeout(timer);
        resolve(booted);
      });
    });
  }

  async function stop(server: Booted, signal: NodeJS.Signals = 'SIGTERM'): Promise<Exit & { ms: number }> {
    const t0 = Date.now();
    server.child.kill(signal);
    const killer = setTimeout(() => server.child.kill('SIGKILL'), 8000);
    const result = await server.exited;
    clearTimeout(killer);
    return { ...result, ms: Date.now() - t0 };
  }

  const running = (server: Booted | undefined): server is Booted => server !== undefined && server.child.exitCode === null && server.child.signalCode === null;

  /** `init`, then the two edits an operator makes for a stealth deployment on a non-default port. */
  async function stealthInstall(): Promise<{ dir: string; env: Record<string, string>; port: number; base: string }> {
    const fresh = await freshInit(['--org', 'acme']);
    const port = await freePort();
    const text = patchEnv(fresh.text, { PORT: String(port), TARPIT_MODE: 'stealth', BASE_TTFB_MS: null, DRIP_DELAY_MS: null, DRIP_CHUNKS: null });
    fs.writeFileSync(fresh.file, text, { mode: 0o600 });
    return { dir: fresh.dir, env: parseEnvFile(text), port, base: `http://127.0.0.1:${port}` };
  }

  describe('stealth deployment from a freshly generated .env', () => {
    let install: Awaited<ReturnType<typeof stealthInstall>>;
    let server: Booted;
    let catalog: ReturnType<typeof buildDecoyCatalog>;
    before(async () => {
      install = await stealthInstall();
      const doctor = await cli(['doctor'], { cwd: install.dir });
      assert.equal(doctor.code, 0, doctor.stdout);
      server = await boot(install.dir);
      catalog = buildDecoyCatalog(configFromEnv(install.env));
    });
    after(async () => {
      if (running(server)) await stop(server, 'SIGKILL');
    });

    it('boots with zero npm install (no node_modules anywhere near it) on the PORT from .env', () => {
      assert.ok(running(server), `server exited early\n${server.stderr()}`);
      assert.deepEqual(fs.readdirSync(install.dir), ['.env'], 'the install directory holds nothing but the generated .env');
      assert.ok(server.stdout().includes(`[tokenmire] listening on http://localhost:${install.port}`), server.stdout());
      assert.match(server.stdout(), /\[tokenmire\] active decoys: \d+ \(window=\d+, robots=\d+\)/);
      assert.match(server.stdout(), /\[tokenmire\] live dashboard: http:\/\/localhost:\d+\/_tarpit\/dashboard/);
      assert.doesNotMatch(server.stderr(), /WARNING: TARPIT_SEED is unset/, 'the seed in .env was not loaded');
      assert.equal(server.stderr(), '', 'a clean boot writes nothing to stderr (no experimental warnings, no errors)');
    });

    it('never logs the seed or dashboard token at startup', () => {
      const log = server.stdout() + server.stderr();
      assert.ok(!log.includes(install.env.TARPIT_SEED!));
      assert.ok(!log.includes(install.env.DASHBOARD_TOKEN!));
    });

    it('serves the polymorphic decoys derived from the .env seed, at wire speed, and logs each hit', async () => {
      const startupPaths = [...server.stdout().matchAll(/^ {2}- \[\w+\] (\/\S+)/gm)].map((m) => m[1]!);
      assert.ok(startupPaths.length >= 8, server.stdout());
      for (const p of startupPaths) assert.ok(catalog.byPath.has(p), `server advertised ${p}, which is not derived from the .env seed`);

      const decoy = catalog.decoys.find((d) => d.category === 'env_config') ?? catalog.decoys[0]!;
      const res = await get(install.base + decoy.path, { headers: { 'user-agent': 'fable-install-probe/1.0' } });
      const body = await res.text();
      assert.equal(res.status, 200, `decoy ${decoy.path} answered ${res.status}`);
      assert.ok(body.length > 50, 'decoy body is suspiciously small');

      const timings: number[] = [];
      for (const d of catalog.decoys.filter((x) => x.category === 'api_schema' || x.category === 'debug_telemetry').slice(0, 3)) {
        const t0 = performance.now();
        await (await get(install.base + d.path)).arrayBuffer();
        timings.push(performance.now() - t0);
      }
      assert.ok(timings.length > 0 && Math.min(...timings) < 300, `stealth decoys must not be tarpitted (fastest of ${timings.length}: ${Math.min(...timings).toFixed(0)}ms)`);

      const hits = server.stdout().split('\n').filter((l) => l.startsWith('{"type":"tokenmire_hit"')).map((l) => JSON.parse(l) as TarpitEvent & { type: string });
      const hit = hits.find((h) => h.path === decoy.path);
      assert.ok(hit, 'decoy hit was not logged as a tokenmire_hit JSON line');
      assert.equal(hit.userAgent, 'fable-install-probe/1.0');
      assert.equal(hit.statusCode, 200);

      const robots = await get(`${install.base}/robots.txt`);
      assert.equal(robots.status, 200);
      const robotsBody = await robots.text();
      // The live catalog may already be on a later epoch than the one computed here, so check behaviour:
      // every path the lure advertises must itself be a trap on this server.
      const advertised = [...robotsBody.matchAll(/^Disallow: (\/\S+)$/gm)].map((m) => m[1]!);
      assert.ok(advertised.length > 0, `robots.txt lure advertises no decoy paths:\n${robotsBody}`);
      for (const p of advertised) {
        const lure = await get(install.base + p);
        await lure.arrayBuffer();
        assert.notEqual(lure.status, 404, `robots.txt advertises ${p}, which the server does not trap`);
      }
    });

    it('answers the admin surface with a stealth 404 that is indistinguishable from any unknown route', async () => {
      const shape = async (res: Response) => ({ status: res.status, type: res.headers.get('content-type'), body: await res.text(), auth: res.headers.get('www-authenticate') });
      const unknown = await shape(await get(`${install.base}/no-such-route-${Date.now()}`));
      assert.equal(unknown.status, 404);
      const probes = await Promise.all([
        get(`${install.base}/_tarpit/dashboard`),
        get(`${install.base}/_tarpit/api/stats`),
        get(`${install.base}/_tarpit/siem/ndjson`),
        get(`${install.base}/_tarpit/dashboard`, { headers: { authorization: 'Bearer wrong-token-0123456789abcdef' } }),
        get(`${install.base}/_tarpit/api/stats?token=${install.env.DASHBOARD_TOKEN!.slice(0, 31)}`),
        get(`${install.base}/_tarpit/api/stats`, { headers: { authorization: `Basic ${Buffer.from(`admin:${install.env.DASHBOARD_TOKEN}`).toString('base64')}` } }),
      ]);
      for (const res of probes) assert.deepEqual(await shape(res), unknown, `${new URL(res.url).pathname} is distinguishable from an unknown route`);
    });

    it('returns 200 JSON on /_tarpit/api/stats (and the dashboard HTML) with Authorization: Bearer <DASHBOARD_TOKEN>', async () => {
      const auth = { authorization: `Bearer ${install.env.DASHBOARD_TOKEN}` };
      await (await get(install.base + catalog.decoys[0]!.path)).arrayBuffer();
      const res = await get(`${install.base}/_tarpit/api/stats`, { headers: auth });
      assert.equal(res.status, 200);
      assert.match(res.headers.get('content-type') ?? '', /^application\/json/);
      assert.equal(res.headers.get('cache-control'), 'no-store');
      const stats = (await res.json()) as { epoch: number; totals: Record<string, number>; sessions: Array<{ hitCount: number }>; recentEvents: TarpitEvent[] };
      assert.equal(typeof stats.epoch, 'number');
      assert.equal(typeof stats.totals, 'object');
      assert.ok(stats.sessions.length >= 1 && stats.sessions[0]!.hitCount >= 1, 'a decoy hit must show up as a session');
      assert.ok(stats.recentEvents.length >= 1);
      assert.ok(!JSON.stringify(stats).includes(install.env.DASHBOARD_TOKEN!), 'stats must not echo the token');

      const dash = await get(`${install.base}/_tarpit/dashboard`, { headers: auth });
      assert.equal(dash.status, 200);
      assert.match(dash.headers.get('content-type') ?? '', /^text\/html/);
      assert.match(dash.headers.get('content-security-policy') ?? '', /script-src 'nonce-/);
      await dash.arrayBuffer();
    });

    it('a planted canary minted from the same .env fires CRITICAL against the running server', async () => {
      const minted = await cli(['mint-canary', '--type', 'webhook', '--label', 'boot-check', '--origin', `http://127.0.0.1:${install.port}`], { cwd: install.dir });
      assert.equal(minted.code, 0, minted.stderr);
      const res = await get(minted.stdout.trim(), { method: 'POST', body: '{}' });
      assert.equal(res.status, 200);
      await res.arrayBuffer();
      const stats = (await (await get(`${install.base}/_tarpit/api/stats`, { headers: { authorization: `Bearer ${install.env.DASHBOARD_TOKEN}` } })).json()) as { recentEvents: TarpitEvent[] };
      const fired = stats.recentEvents.find((e) => e.category === 'planted_canary');
      assert.equal(fired?.severity, 'critical');
      assert.equal(fired?.triggerReason, 'planted_canary_triggered');
    });

    it('a second instance on the same port fails fast with a non-zero exit instead of hanging', async () => {
      const second = await boot(install.dir);
      const { code } = await second.exited;
      assert.notEqual(code, 0);
      assert.match(second.stderr(), /EADDRINUSE/);
      assert.ok(running(server), 'the first instance must be unaffected');
    });

    it('shuts down cleanly on SIGTERM: exit 0 (required for PID 1 in Docker), port released, no orphan', async () => {
      const pid = server.child.pid!;
      const result = await stop(server);
      assert.equal(result.signal, null, 'the process died from the signal instead of handling it; as PID 1 in a container it would ignore SIGTERM and be SIGKILLed after the grace period');
      assert.equal(result.code, 0);
      assert.ok(result.ms < 5000, `shutdown took ${result.ms}ms`);
      assert.equal(pidAlive(pid), false, 'orphaned server process');
      assert.equal(await portIsFree(install.port), true, 'port still bound after shutdown');
    });
  });

  it('explicit environment variables override .env (PORT and DASHBOARD_TOKEN), and SIGINT also exits 0', async () => {
    const install = await stealthInstall();
    const overridePort = await freePort();
    const overrideToken = 'fable-env-override-dashboard-token';
    const server = await boot(install.dir, { PORT: String(overridePort), DASHBOARD_TOKEN: overrideToken });
    try {
      assert.ok(server.stdout().includes(`listening on http://localhost:${overridePort}`), server.stdout() + server.stderr());
      assert.equal(await portIsFree(install.port), true, 'the .env PORT must not be bound when PORT is set explicitly');
      const base = `http://127.0.0.1:${overridePort}`;
      assert.equal((await get(`${base}/_tarpit/api/stats`, { headers: { authorization: `Bearer ${install.env.DASHBOARD_TOKEN}` } })).status, 404);
      const ok = await get(`${base}/_tarpit/api/stats`, { headers: { authorization: `Bearer ${overrideToken}` } });
      assert.equal(ok.status, 200);
      await ok.arrayBuffer();
    } finally {
      const result = await stop(server, 'SIGINT');
      assert.deepEqual([result.code, result.signal], [0, null]);
      assert.equal(pidAlive(server.child.pid!), false);
    }
  });

  it('SIGTERM does not wait for a tarpitted connection that is still being dripped', async () => {
    const fresh = await freshInit();
    const port = await freePort();
    fs.writeFileSync(fresh.file, patchEnv(fresh.text, { PORT: String(port), BASE_TTFB_MS: '0', DRIP_DELAY_MS: '5000', DRIP_CHUNKS: '20' }), { mode: 0o600 });
    const server = await boot(fresh.dir);
    const decoy = buildDecoyCatalog(configFromEnv(fresh.env)).decoys.find((d) => d.category === 'env_config')!;
    const held = get(`http://127.0.0.1:${port}${decoy.path}`).then((r) => r.arrayBuffer()).then(() => 'completed', () => 'aborted');
    await new Promise((resolve) => setTimeout(resolve, 400));
    const result = await stop(server);
    assert.deepEqual([result.code, result.signal], [0, null]);
    assert.ok(result.ms < 5000, `shutdown blocked on a dripping decoy stream for ${result.ms}ms`);
    assert.equal(await held, 'aborted', 'the in-flight tarpit stream should be cut, not allowed to hold the process open');
    assert.equal(await portIsFree(port), true);
  });

  it('with no .env at all it still boots (ephemeral seed warning) and keeps the admin surface closed', async () => {
    const dir = tmp();
    const port = await freePort();
    const server = await boot(dir, { PORT: String(port) });
    try {
      assert.match(server.stderr(), /WARNING: TARPIT_SEED is unset or using a placeholder/);
      assert.doesNotMatch(server.stdout(), /live dashboard/);
      assert.equal((await get(`http://127.0.0.1:${port}/_tarpit/dashboard`)).status, 404);
      assert.equal((await get(`http://127.0.0.1:${port}/robots.txt`)).status, 200);
    } finally {
      assert.equal((await stop(server)).code, 0);
    }
  });
});

/* ====================================================================== 5a. Express / Connect middleware */

describe('5a. Express-style middleware: createTarpitMiddleware (src/adapters/node.ts)', () => {
  const seed = 'fable-install-middleware-seed-001';
  const config = configFromEnv({ TARPIT_SEED: seed, TARPIT_MODE: 'stealth', TARPIT_ORG_HINT: 'acme' });
  const catalog = buildDecoyCatalog(config);
  const events: TarpitEvent[] = [];
  const appCalls: string[] = [];
  let app: Origin;

  before(async () => {
    const tarpit = createTarpitMiddleware(config, { onEvent: (e) => void events.push(e) });
    // The smallest possible Express: middleware first, then the application's own router as next()
    app = await listen((req, res) => {
      void tarpit(req, res, () => {
        const url = new URL(req.url ?? '/', 'http://app.local');
        appCalls.push(`${req.method} ${url.pathname}`);
        res.setHeader('x-served-by', 'real-app');
        if (req.method === 'GET' && url.pathname === '/health') {
          res.setHeader('content-type', 'application/json');
          res.end('{"ok":true}');
        } else if (req.method === 'POST') {
          void readBody(req).then((body) => {
            res.setHeader('content-type', 'application/json');
            res.end(JSON.stringify({ bytes: Buffer.byteLength(body), tail: body.slice(-8) }));
          });
        } else {
          res.statusCode = 404;
          res.end('app 404');
        }
      });
    });
  });
  after(() => app.close());

  const reset = (): void => {
    events.length = 0;
    appCalls.length = 0;
  };

  it('intercepts decoy paths before the application ever sees them', async () => {
    reset();
    const decoy = catalog.decoys.find((d) => d.category === 'env_config')!;
    const res = await get(app.url + decoy.path);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-served-by'), null, 'the real app answered a decoy path');
    assert.ok((await res.text()).length > 50);
    assert.deepEqual(appCalls, []);
    assert.equal(events.length, 1);
    assert.equal(events[0]!.path, decoy.path);
    assert.equal(events[0]!.category, 'env_config');
  });

  it('passes real application routes through to next() untouched, including large POST bodies', async () => {
    reset();
    const health = await get(`${app.url}/health`);
    assert.equal(health.status, 200);
    assert.equal(health.headers.get('x-served-by'), 'real-app');
    assert.deepEqual(await health.json(), { ok: true });

    const payload = `${'x'.repeat(256 * 1024)}END-MARK`;
    const post = await get(`${app.url}/api/orders`, { method: 'POST', body: payload, headers: { 'content-type': 'text/plain' } });
    assert.deepEqual(await post.json(), { bytes: payload.length, tail: 'END-MARK' }, 'request stream was consumed or truncated by the middleware');

    const missing = await get(`${app.url}/not-a-decoy`);
    assert.deepEqual([missing.status, await missing.text()], [404, 'app 404'], "the app's own 404 must be preserved");
    assert.deepEqual(appCalls, ['GET /health', 'POST /api/orders', 'GET /not-a-decoy']);
    assert.deepEqual(events, [], 'ordinary traffic on real routes must generate no events');
  });

  it('replaying an issued canary on a real route logs a CRITICAL replay and still forwards to next()', async () => {
    reset();
    const keyRe = new RegExp(`\\b(${j('AK', 'IA')}[A-Z2-7]{16})\\b`);
    let canary: string | undefined;
    for (const d of catalog.decoys.filter((x) => x.category === 'env_config')) {
      canary = (await (await get(app.url + d.path)).text()).match(keyRe)?.[1];
      if (canary) break;
    }
    assert.ok(canary, 'no env_config decoy issued an AWS-style canary key');
    reset();

    const viaHeader = await get(`${app.url}/health`, { headers: { 'x-api-key': canary } });
    assert.equal(viaHeader.status, 200);
    assert.equal(viaHeader.headers.get('x-served-by'), 'real-app');
    assert.deepEqual(await viaHeader.json(), { ok: true }, 'the real response must be unchanged: no tell that the replay was noticed');
    assert.deepEqual(appCalls, ['GET /health']);
    assert.equal(events.length, 1, 'the replay was not logged');
    const [event] = events;
    assert.equal(event!.severity, 'critical');
    assert.equal(event!.triggerReason, 'canary_asset_replayed_by_agent');
    assert.equal(event!.path, '/health');
    assert.ok(event!.artexIndicators.includes('canary:replayed:aws_access_key'), event!.artexIndicators.join(','));
    assert.equal(event!.canaryReplays.length, 1);

    reset();
    const payload = 'order=42&note=hello';
    const viaQuery = await get(`${app.url}/api/orders?access_key=${canary}`, { method: 'POST', body: payload });
    assert.deepEqual(await viaQuery.json(), { bytes: payload.length, tail: payload.slice(-8) }, 'replay inspection must not consume the POST body');
    assert.deepEqual(appCalls, ['POST /api/orders']);
    assert.equal(events.length, 1);
    assert.equal(events[0]!.method, 'POST');
    assert.equal(events[0]!.severity, 'critical');
  });

  it('a verified planted canary is trapped; a forged tag reaches the app with its body intact', async () => {
    reset();
    const minted = await mintPlantedCanary(seed, 'webhook', 'ci-runner', 'https://app.example.com');
    const planted = new URL(minted.url).pathname;
    const hit = await get(app.url + planted, { method: 'POST', body: '{"text":"hi"}' });
    assert.equal(hit.status, 200);
    assert.equal(hit.headers.get('x-served-by'), null);
    await hit.arrayBuffer();
    assert.deepEqual(appCalls, []);
    assert.deepEqual([events[0]?.severity, events[0]?.triggerReason], ['critical', 'planted_canary_triggered']);

    reset();
    const forged = planted.replace(/[0-9a-f]{16}$/, (tag) => (tag.startsWith('0') ? '1' : '0') + tag.slice(1));
    const res = await get(app.url + forged, { method: 'POST', body: 'forged-body' });
    assert.deepEqual(await res.json(), { bytes: 11, tail: 'ged-body' });
    assert.deepEqual(appCalls, [`POST ${forged}`]);
    assert.deepEqual(events, []);
  });

  it('without next() (bare http server) non-decoy routes get a plain 404 and TRACE is refused', async () => {
    const tarpit = createTarpitMiddleware(config);
    const bare = await listen((req, res) => void tarpit(req, res));
    try {
      const res = await get(`${bare.url}/health`);
      assert.deepEqual([res.status, await res.text()], [404, 'Not Found']);
      const trace = await new Promise<number>((resolve, reject) => {
        const req = http.request(`${bare.url}/health`, { method: 'TRACE' }, (r) => {
          r.resume();
          resolve(r.statusCode ?? 0);
        });
        req.on('error', reject);
        req.end();
      });
      assert.equal(trace, 405);
    } finally {
      await bare.close();
    }
  });
});

/* ====================================================================== 5b. deployment config integrity */

describe('5b. Deployment config integrity', () => {
  const read = (rel: string): string => fs.readFileSync(path.join(ROOT, rel), 'utf8');
  const exists = (rel: string): boolean => fs.existsSync(path.join(ROOT, rel));
  const pkg = JSON.parse(read('package.json')) as {
    version: string;
    type: string;
    bin: Record<string, string>;
    files: string[];
    scripts: Record<string, string>;
    engines: { node: string };
    [k: string]: unknown;
  };
  /** Source text of everything that reads configuration: a key nobody reads is documentation drift. */
  const configReaders = ['src/core/config.ts', 'src/server.ts', 'src/adapters/cloudflare.ts', 'src/cli.ts', 'docker-compose.yml'].map(read).join('\n');
  const isKnownConfigKey = (key: string): boolean => new RegExp(`\\b${key}\\b`).test(configReaders);

  function sourceFiles(dir: string): string[] {
    return fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? sourceFiles(`${dir}/${e.name}`) : e.name.endsWith('.ts') ? [`${dir}/${e.name}`] : []));
  }

  describe('package.json', () => {
    it('declares zero runtime (or any other) dependencies', () => {
      for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies', 'bundledDependencies', 'bundleDependencies']) {
        assert.deepEqual(Object.keys((pkg[field] as object | undefined) ?? {}), [], `${field} must be empty`);
      }
      assert.equal(pkg.type, 'module');
      assert.equal(pkg.version, '1.5.1');
    });

    it('every source import is a node: builtin or a relative .ts file that exists (so no install step can be needed)', () => {
      const offenders: string[] = [];
      let checked = 0;
      for (const file of [...sourceFiles('src'), ...sourceFiles('scripts')]) {
        for (const m of read(file).matchAll(/^(?:import|export)\s(?:[^'"`;]*?\sfrom\s+)?['"]([^'"]+)['"];?\s*$/gm)) {
          const spec = m[1]!;
          checked++;
          if (spec.startsWith('node:')) continue;
          if (!spec.startsWith('.')) offenders.push(`${file}: bare import "${spec}"`);
          else if (!spec.endsWith('.ts')) offenders.push(`${file}: "${spec}" lacks the .ts extension native type stripping needs`);
          else if (!fs.existsSync(path.resolve(ROOT, path.dirname(file), spec))) offenders.push(`${file}: "${spec}" does not exist`);
        }
      }
      assert.ok(checked > 100, `import scan looks broken (only ${checked} imports found)`);
      assert.deepEqual(offenders, []);
    });

    it('requires Node >= 22.18.0, and this runtime and the doctor agree', () => {
      const m = pkg.engines.node.match(/^>=\s*(\d+)\.(\d+)\.(\d+)$/);
      assert.ok(m, `engines.node "${pkg.engines.node}" is not a simple >= range`);
      const [major, minor] = m.slice(1).map(Number) as [number, number, number];
      assert.ok(major > 22 || (major === 22 && minor >= 18), `engines.node ${pkg.engines.node} allows a Node without native TypeScript`);
      const [curMajor, curMinor] = process.versions.node.split('.').map(Number) as [number, number];
      assert.ok(curMajor > major || (curMajor === major && curMinor >= minor), 'this test run itself is on an unsupported Node');
      const check = (v: string) => runConfigDoctor({}, v).checks.find((c) => c.id === 'node_version')!.status;
      assert.deepEqual([check('22.17.9'), check('22.18.0'), check('24.0.0'), check('20.19.0')], ['fail', 'pass', 'pass', 'fail']);
    });

    it('every script, bin and files entry points at something that exists', () => {
      const problems: string[] = [];
      for (const [name, command] of Object.entries(pkg.scripts)) {
        assert.match(command, /^(node|npx) /, `script "${name}" must not need a globally installed tool`);
        const targets = command.split(/\s+/).filter((tok) => /\.ts$/.test(tok));
        if (command.startsWith('node ') && targets.length === 0) problems.push(`${name}: no .ts target in "${command}"`);
        for (const target of targets) {
          if (target.includes('*')) {
            const re = new RegExp(`^${path.basename(target).replace(/[.]/g, '\\.').replace(/\*/g, '.*')}$`);
            if (!fs.readdirSync(path.join(ROOT, path.dirname(target))).some((f) => re.test(f))) problems.push(`${name}: glob ${target} matches nothing`);
          } else if (!exists(target)) problems.push(`${name}: ${target} does not exist`);
        }
      }
      for (const [name, target] of Object.entries(pkg.bin)) {
        if (!exists(target)) problems.push(`bin ${name}: ${target} does not exist`);
        else if (!read(target).startsWith('#!/usr/bin/env node\n')) problems.push(`bin ${name}: ${target} has no node shebang`);
      }
      for (const entry of pkg.files) if (!exists(entry)) problems.push(`files: ${entry} does not exist`);
      assert.deepEqual(problems, []);
      assert.deepEqual([pkg.scripts.init, pkg.scripts.doctor, pkg.scripts.dev, pkg.scripts.verify], ['node src/cli.ts init', 'node src/cli.ts doctor', 'node src/server.ts', 'node scripts/verify-all.ts']);
      assert.ok(pkg.files.includes('src/') && pkg.files.includes('.env.example') && pkg.files.includes('wrangler.toml'));
    });
  });

  describe('Dockerfile and docker-compose.yml', () => {
    const dockerfile = read('Dockerfile');
    const instructions = dockerfile.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
    const of = (keyword: string): string[] => instructions.filter((l) => l.startsWith(`${keyword} `)).map((l) => l.slice(keyword.length + 1).trim());

    it('runs the real server entrypoint on a Node that satisfies engines, as a non-root user', () => {
      const from = of('FROM').at(-1)!.match(/^node:(\d+)(?:\.(\d+))?[\w.-]*(?:@sha256:[0-9a-f]{64})?$/);
      assert.ok(from, `unexpected base image: ${of('FROM').join(', ')}`);
      const major = Number(from[1]);
      assert.ok(major > 22 || (major === 22 && (from[2] === undefined || Number(from[2]) >= 18)), 'base image Node is older than engines.node');
      const cmd = JSON.parse(of('CMD').at(-1)!) as string[];
      assert.deepEqual(cmd, ['node', 'src/server.ts'], 'JSON-array CMD so signals reach node directly, with no shell in between');
      assert.ok(exists(cmd[1]!));
      const user = of('USER').at(-1);
      assert.ok(user && user !== 'root' && user !== '0', 'container must not run as root');
      assert.ok(instructions.findIndex((l) => l.startsWith('USER ')) < instructions.findIndex((l) => l.startsWith('CMD ')));
      assert.equal(instructions.some((l) => /^RUN\s+npm\s+(ci|install)/.test(l)), false, 'a zero-dependency image needs no npm install layer');
    });

    it('copies only files that exist and never the build context root, a .env or node_modules', () => {
      const copies = of('COPY').map((l) => l.split(/\s+/).filter((tok) => !tok.startsWith('--')));
      assert.ok(copies.length >= 2);
      for (const tokens of copies) {
        for (const src of tokens.slice(0, -1)) {
          assert.ok(!['.', './', '*'].includes(src), 'COPY . would bake .env and .git into the image');
          assert.doesNotMatch(src, /\.env|node_modules/);
          assert.ok(exists(src), `COPY source ${src} does not exist`);
        }
      }
      const copied = copies.flatMap((t) => t.slice(0, -1));
      assert.ok(copied.includes('src') && copied.includes('package.json'), 'the image needs src/ and package.json ("type": "module")');
      assert.deepEqual(of('WORKDIR'), ['/app']);
    });

    it('agrees with the server default port and bakes in no secrets', () => {
      const envs = Object.fromEntries(of('ENV').map((l) => l.split('=') as [string, string]));
      assert.deepEqual(of('EXPOSE'), ['8787']);
      assert.equal(envs.PORT, '8787');
      assert.match(read('src/server.ts'), /: 8787;/, 'server fallback port drifted from the Dockerfile');
      for (const name of [...Object.keys(envs), ...of('ARG').map((a) => a.split('=')[0]!)]) {
        assert.ok(!SECRET_ENV_NAMES.includes(name) && !/SECRET|TOKEN|KEY|SEED|PASSWORD/.test(name), `${name} must be supplied at runtime, not baked into the image`);
      }
      // Ignore pinned OCI @sha256:<64-hex> image digests when scanning for baked secrets
      const dockerfileWithoutDigests = dockerfile.replace(/@sha256:[0-9a-f]{64}/g, '');
      assert.deepEqual(secretFindings(dockerfileWithoutDigests), []);
    });

    it('docker-compose.yml loads secrets from .env only and stays locked down', () => {
      const compose = read('docker-compose.yml');
      assert.match(compose, /build: \./);
      assert.match(compose, /env_file:\s*\n\s+- \.env\b/);
      assert.match(compose, /"\$\{PORT:-8787\}:8787"/);
      assert.match(compose, /read_only: true/);
      assert.match(compose, /no-new-privileges:true/);
      assert.match(compose, /cap_drop:\s*\n\s+- ALL/);
      for (const name of SECRET_ENV_NAMES) assert.doesNotMatch(compose, new RegExp(`${name}\\s*[=:]`), `${name} must not be inlined in docker-compose.yml`);
      assert.deepEqual(secretFindings(compose), []);
    });
  });

  describe('wrangler.toml', () => {
    const toml = read('wrangler.toml');
    const active = toml.split('\n').filter((l) => !l.trim().startsWith('#'));
    const activeVars = Object.fromEntries(active.flatMap((l) => {
      const m = l.trim().match(/^([A-Z][A-Z0-9_]*)\s*=\s*"([^"]*)"/);
      return m ? [[m[1]!, m[2]!]] : [];
    }));
    const worker = read('src/adapters/cloudflare.ts');

    it('points at the real Worker entrypoint, which exports a default handler and the TokenMireStateDO class', () => {
      assert.match(toml, /^name = "tokenmire"$/m);
      const main = toml.match(/^main = "([^"]+)"$/m)?.[1];
      assert.equal(main, 'src/adapters/cloudflare.ts');
      assert.ok(exists(main));
      assert.match(worker, /^export default /m);
      assert.match(worker, /^export class TokenMireStateDO\b/m);
      const date = toml.match(/^compatibility_date = "(\d{4}-\d{2}-\d{2})"$/m)?.[1];
      assert.ok(date && !Number.isNaN(Date.parse(date)), 'compatibility_date missing or malformed');
      assert.ok(Date.parse(date) <= Date.now(), `compatibility_date ${date} is in the future: wrangler deploy would reject it`);
    });

    it('optional KV / Durable Object blocks use the binding and class names the Worker actually reads', () => {
      assert.equal(toml.match(/class_name = "(\w+)"/)?.[1], 'TokenMireStateDO');
      assert.match(toml, /new_sqlite_classes = \["TokenMireStateDO"\]/);
      for (const binding of [toml.match(/binding = "(\w+)"/)?.[1], toml.match(/^# name = "(\w+)"$/m)?.[1]]) {
        assert.ok(binding, 'binding name not found in wrangler.toml');
        assert.match(worker, new RegExp(`\\b${binding}\\b`), `Worker never reads binding ${binding}`);
      }
      assert.equal(active.some((l) => /^\[\[(kv_namespaces|durable_objects\.bindings|migrations)\]\]/.test(l.trim())), false, 'optional bindings ship commented out: a fresh `wrangler deploy` must work with no KV/DO provisioned');
    });

    it('ships no secrets in [vars] (active or commented) and only documents secrets via `wrangler secret put`', () => {
      for (const name of SECRET_ENV_NAMES) {
        assert.ok(!(name in activeVars), `${name} must be a Worker secret, not a [vars] entry`);
        assert.doesNotMatch(toml, new RegExp(`^#?\\s*${name}\\s*=`, 'm'), `${name} has an assignment line (even commented) in wrangler.toml`);
      }
      for (const name of ['TARPIT_SEED', 'DASHBOARD_TOKEN', 'AI_API_KEY', 'HONEY_AWS_ACCESS_KEY_ID', 'HONEY_AWS_SECRET_ACCESS_KEY', 'HONEY_GITHUB_TOKEN', 'HONEY_OPENAI_API_KEY', 'HONEY_ANTHROPIC_API_KEY']) {
        assert.ok(toml.includes(`wrangler secret put ${name}`), `wrangler.toml should tell operators to \`wrangler secret put ${name}\``);
      }
      assert.deepEqual(secretFindings(toml), []);
    });

    it('every variable it sets or documents is one the code reads, and the active defaults pass the doctor', () => {
      const documented = [...toml.matchAll(/^#?\s*([A-Z][A-Z0-9_]{3,})\s*=\s*"/gm)].map((m) => m[1]!);
      assert.ok(documented.length >= 15);
      assert.deepEqual(documented.filter((k) => !isKnownConfigKey(k)), [], 'wrangler.toml mentions variables nothing reads');
      const report = runConfigDoctor({ ...activeVars, TARPIT_SEED: 'fable-wrangler-vars-seed-0123456789', DASHBOARD_TOKEN: 'fable-wrangler-dashboard-token-01' });
      assert.deepEqual(report.checks.filter((c) => c.status === 'fail').map((c) => c.message), []);
      assert.deepEqual(report.checks.filter((c) => c.status === 'warn').map((c) => c.id), ['alert_webhook']);
      if (activeVars.TARPIT_MODE === 'stealth') assert.ok(!('BASE_TTFB_MS' in activeVars) && !('DRIP_DELAY_MS' in activeVars));
    });
  });

  describe('.env.example', () => {
    const text = read('.env.example');
    const example = parseEnvFile(text);
    // Commented-out examples count as documented keys too
    const documentedKeys = new Set([...Object.keys(example), ...[...text.matchAll(/^#\s*([A-Z][A-Z0-9_]{3,})=/gm)].map((m) => m[1]!)]);

    it('contains zero literal secrets: every secret slot is empty or an obvious placeholder', () => {
      assert.deepEqual(secretFindings(text), []);
      assert.ok('TARPIT_SEED' in example, '.env.example must show TARPIT_SEED');
      assert.equal(isPlaceholderSeed(example.TARPIT_SEED!), true, 'the example seed must be one the runtime refuses to use');
      const filled = SECRET_ENV_NAMES.filter((name) => name !== 'TARPIT_SEED' && (example[name] ?? '') !== '' && !/^(replace-with-|change-me|your-)/i.test(example[name]!));
      assert.deepEqual(filled, [], 'secret variables with a real-looking value in .env.example');
    });

    it('used unchanged it cannot pass the doctor, and the only failure is the placeholder seed', () => {
      const report = runConfigDoctor(example);
      assert.equal(report.ok, false, 'copying .env.example without editing it must not look deployable');
      assert.deepEqual(report.checks.filter((c) => c.status === 'fail').map((c) => c.id), ['tarpit_seed']);
      const fixed = runConfigDoctor({ ...example, TARPIT_SEED: 'fable-example-seed-0123456789abcdef' });
      assert.equal(fixed.ok, true, 'with a real seed, every other example value must be valid');
    });

    it('documents only variables the code reads, and covers everything `init` writes', async () => {
      assert.deepEqual([...documentedKeys].filter((k) => !isKnownConfigKey(k)), [], '.env.example mentions variables nothing reads');
      const generated = await freshInit();
      assert.deepEqual(Object.keys(generated.env).filter((k) => !isKnownConfigKey(k)), [], '`init` writes variables nothing reads');
      assert.deepEqual(Object.keys(generated.env).filter((k) => !documentedKeys.has(k)), [], '`init` writes variables .env.example does not document');
      assert.ok(documentedKeys.has('TARPIT_MODE'), '.env.example should document the stealth switch');
    });

    it('.gitignore keeps real .env files out of git while the example stays tracked', () => {
      const ignore = read('.gitignore').split('\n').map((l) => l.trim());
      assert.ok(ignore.includes('.env') && ignore.includes('.env.*') && ignore.includes('!.env.example'));
      assert.ok(ignore.includes('node_modules/'));
    });
  });

  describe('docs/INSTALLATION.md stays executable', () => {
    const doc = read('docs/INSTALLATION.md');

    it('every npm script, node entrypoint and import it tells operators to use exists', async () => {
      const scripts = [...doc.matchAll(/npm run ([a-z][a-z:-]*)/g)].map((m) => m[1]!);
      assert.ok(scripts.includes('init') && scripts.includes('doctor') && scripts.includes('dev') && scripts.includes('verify'));
      assert.deepEqual(scripts.filter((s) => !(s in pkg.scripts)), []);
      const entrypoints = [...doc.matchAll(/node\s+(?:\/opt\/tokenmire\/)?((?:src|scripts)\/[\w./-]+\.ts)/g)].map((m) => m[1]!);
      assert.ok(entrypoints.includes('src/cli.ts') && entrypoints.includes('src/server.ts'));
      assert.deepEqual(entrypoints.filter((e) => !exists(e)), []);
      const imports = [...doc.matchAll(/import \{ (\w+) \} from '\.\/(src\/[\w./-]+\.ts)'/g)].map((m) => [m[1]!, m[2]!] as const);
      assert.ok(imports.length >= 2);
      for (const [name, file] of imports) {
        const mod = (await import(path.join(ROOT, file))) as Record<string, unknown>;
        assert.equal(typeof mod[name], 'function', `docs import { ${name} } from ${file}, which does not export it`);
      }
      assert.ok(imports.some(([name, file]) => name === 'createTarpitMiddleware' && file === 'src/adapters/node.ts'), 'the Express section must import the middleware from the adapter that ships');
    });

    it('its documented commands and flags are ones the CLI implements', () => {
      const cliSource = read('src/cli.ts');
      for (const [, cmd] of doc.matchAll(/node src\/cli\.ts ([a-z-]+)/g)) assert.ok(cliSource.includes(`cmd === '${cmd}'`), `docs use \`cli.ts ${cmd}\`, which is not a command`);
      for (const [, flag] of doc.matchAll(/cli\.ts [a-z-]+ [^\n`]*?--([a-z-]+)/g)) assert.match(cliSource, new RegExp(`flags(\\.${flag}\\b|\\['${flag}'\\])`), `docs use --${flag}, which the CLI never reads`);
      assert.match(doc, /Node\.js \*\*>= 22\.18\*\*/);
      assert.deepEqual(secretFindings(doc), []);
    });
  });
});

/* ====================================================================== hygiene */

describe('Hygiene: nothing is left behind', () => {
  it('this test file contains no secret-shaped literal (GitHub push protection)', () => {
    assert.deepEqual(secretFindings(fs.readFileSync(fileURLToPath(import.meta.url), 'utf8')), []);
  });

  it('every spawned process has exited and every temp directory is removed', async () => {
    for (let i = 0; i < 50 && children.size > 0; i++) await new Promise((resolve) => setTimeout(resolve, 100));
    assert.deepEqual([...children].map((c) => c.pid), [], 'child processes still running at the end of the suite');
    const used = [...tempDirs];
    assert.ok(used.length >= 10, 'expected the suite to have used isolated temp directories');
    assert.ok(used.every((dir) => path.basename(dir).startsWith(TMP_PREFIX) && path.dirname(dir) === path.resolve(os.tmpdir())), 'temp dirs must be mkdtemp directories directly under the OS temp directory');
    removeTempDirs();
    assert.deepEqual(used.filter((dir) => fs.existsSync(dir)), []);
    assert.deepEqual(fs.readdirSync(os.tmpdir()).filter((name) => name.startsWith(TMP_PREFIX)), [], 'stray temp directories from this suite');
  });
});
