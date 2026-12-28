#!/usr/bin/env node
/**
 * Unified TokenMire Verification Harness.
 * Runs all test suites with V8 coverage enforcement, CLI init/doctor smoke check,
 * and reports a concise pass/fail scorecard.
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

interface StepResult {
  name: string;
  ok: boolean;
  ms: number;
}

const results: StepResult[] = [];

function runStep(name: string, cmd: string, args: string[]): boolean {
  const t0 = Date.now();
  console.log(`\n=== [VERIFY] ${name} ===`);
  const res = spawnSync(cmd, args, { stdio: 'inherit', encoding: 'utf8' });
  const ms = Date.now() - t0;
  const ok = res.status === 0;
  results.push({ name, ok, ms });
  return ok;
}

const tmpEnv = path.join(os.tmpdir(), `tokenmire-verify-${Date.now()}.env`);

try {
  runStep('Full Test Suite + V8 Coverage (>=90% lines/funcs)', 'node', [
    '--test',
    '--experimental-test-coverage',
    '--test-coverage-lines=90',
    '--test-coverage-functions=90',
    'tests/tarpit.test.ts',
    'tests/adversarial-and-edge.test.ts',
    'tests/hardening-and-coverage.test.ts',
    'tests/audit-improvements.test.ts',
    'tests/fuzz-and-property.test.ts',
    'tests/stress-and-soak.test.ts',
    'tests/standards-conformance.test.ts',
    'tests/claude-independent-review.test.ts',
    'tests/enhancements.test.ts',
    'tests/graphql-resolver.test.ts',
    'tests/ai-honeypot-v2.test.ts',
    'tests/v1-2-phase1-hmac.test.ts',
    'tests/v1-2-phase2-strict-auth.test.ts',
    'tests/v1-2-phase3-byo-planted.test.ts',
    'tests/v1-2-phase4-s3-k8s.test.ts',
    'tests/v1-2-phase5-mitre-jobs.test.ts',
    'tests/v1-3-durable-state.test.ts',
    'tests/v1-3-real-client-interop.test.ts',
    'tests/v1-3-siem-e2e.test.ts',
    'tests/fable-comprehensive-suite.test.ts',
    'tests/fable-install-setup.test.ts',
    'tests/fable-chaos-and-soak.test.ts',
    'tests/fable-v131-review.test.ts',
    'tests/v1-4-production-hardening.test.ts',
    'tests/v1-5-edge-crowdsec.test.ts',
  ]);

  runStep('CLI Init (Non-Interactive)', 'node', [
    'src/cli.ts',
    'init',
    '--non-interactive',
    '--org',
    'verify',
    '--proxy',
    'cloudflare',
    '--out',
    tmpEnv,
  ]);

  runStep('CLI Config Doctor Validation', 'node', ['src/cli.ts', 'doctor', '--env', tmpEnv]);
} finally {
  if (fs.existsSync(tmpEnv)) {
    fs.rmSync(tmpEnv, { force: true });
  }
}

console.log('\n================ TOKENMIRE VERIFICATION SCORECARD ================');
let allPassed = true;
for (const r of results) {
  const icon = r.ok ? '[PASS]' : '[FAIL]';
  console.log(`${icon} ${r.name} (${r.ms}ms)`);
  if (!r.ok) allPassed = false;
}
console.log('==================================================================');

if (!allPassed) {
  process.exitCode = 1;
}
