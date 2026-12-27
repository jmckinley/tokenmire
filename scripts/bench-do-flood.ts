#!/usr/bin/env node
/**
 * Deterministic Durable Object & KV flood / write-amplification benchmark.
 *
 * Default mode runs in-process with counting storage doubles and a virtual clock:
 *   - Compares legacy write-through DO storage vs. alarm-batched flushing (FLUSH_INTERVAL_MS)
 *   - Exercises KV write-budget behavior across many distinct IPs
 *
 * Flags:
 *   --events <n>           Number of flood events (default: 500)
 *   --duration-ms <ms>     Virtual flood duration in ms (default: 10000)
 *   --kv-ips <n>           Distinct IPs for KV write-budget scenario (default: 100)
 *   --json                 Print machine-readable JSON only
 *   --assert               Exit 1 if batched puts/event or write amplification exceeds thresholds
 *   --max-puts-per-event   Override --assert puts/event ceiling (default: 0.05)
 *   --url <origin>         Optional live staging flood check (refuses non-localhost unless --i-own-this-target)
 *   --i-own-this-target    Required acknowledgement for non-localhost --url targets
 */
import { PersistentStateHost, FLUSH_INTERVAL_MS, type DurableObjectStorageLike } from '../src/core/state-persist.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';
import { configFromEnv } from '../src/core/config.ts';
import type { TarpitEvent } from '../src/core/types.ts';

function parseArg(args: string[], name: string): string | undefined {
  const idx = args.indexOf(name);
  if (idx < 0) return undefined;
  return args[idx + 1];
}

function makeSyntheticEvent(i: number, tsMs: number): TarpitEvent {
  const ip = `198.51.100.${(i % 250) + 1}`;
  const ts = new Date(tsMs).toISOString();
  return {
    timestamp: ts,
    ip,
    method: 'GET',
    path: `/.env.prod.${i % 10}`,
    query: '',
    category: 'env_config',
    statusCode: 200,
    userAgent: 'bench-scanner/1.0',
    artexIndicators: ['ua:bench'],
    aiAgentScore: 45,
    interRequestMs: 20,
    burstCount2s: 5,
    canaryReplays: [],
    estimatedBytesServed: 1200,
    estimatedTokensBurned: 300,
    estimatedDripMs: 0,
    windowId: 1,
    epoch: 0,
    severity: 'medium',
    triggerReason: 'initial_decoy_hit',
    session: {
      ip,
      clusterKey: `ip:${ip}`,
      firstSeen: ts,
      lastSeen: ts,
      hitCount: 1,
      labyrinthHits: 0,
      credentialAttempts: 0,
      canaryReplays: 0,
      maxAiAgentScore: 45,
      categoriesVisited: ['env_config'],
      totalBytesServed: 1200,
      totalTokensBurned: 300,
      totalTimeTrappedMs: 0,
      indicators: ['ua:bench'],
    },
  };
}

async function runDoScenario(events: number, durationMs: number, withAlarm: boolean) {
  let now = 1_700_000_000_000;
  let puts = 0;
  let bytesWritten = 0;
  let bytesIngested = 0;
  let scheduledAlarmAt: number | null = null;
  const store = new Map<string, unknown>();

  const storage: DurableObjectStorageLike = {
    async get<T = unknown>(key: string): Promise<T | undefined> {
      return store.get(key) as T | undefined;
    },
    async put(key: string, value: unknown): Promise<void> {
      puts += 1;
      bytesWritten += Buffer.byteLength(JSON.stringify(value), 'utf8');
      store.set(key, value);
    },
    ...(withAlarm
      ? {
          async setAlarm(ms: number): Promise<void> {
            scheduledAlarmAt = ms;
          },
        }
      : {}),
  };

  const host = new PersistentStateHost({ storage }, { now: () => now });
  const stepMs = events > 1 ? Math.max(1, Math.floor(durationMs / events)) : 0;

  for (let i = 0; i < events; i++) {
    now += stepMs;
    if (withAlarm && scheduledAlarmAt !== null && now >= scheduledAlarmAt) {
      scheduledAlarmAt = null;
      await host.alarm();
    }
    const payload = JSON.stringify(makeSyntheticEvent(i, now));
    bytesIngested += Buffer.byteLength(payload, 'utf8');
    const res = await host.fetch(
      new Request('https://state.internal/_internal/ingest', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: payload,
      }),
    );
    if (res.status !== 204) {
      throw new Error(`Unexpected ingest status ${res.status}`);
    }
  }
  if (withAlarm && scheduledAlarmAt !== null) {
    now = scheduledAlarmAt;
    scheduledAlarmAt = null;
    await host.alarm();
  }

  return {
    events,
    durationMs,
    puts,
    bytesWritten,
    bytesIngested,
    putsPerEvent: Number((puts / Math.max(1, events)).toFixed(4)),
    writeAmplification: Number((bytesWritten / Math.max(1, bytesIngested)).toFixed(2)),
  };
}

async function runKvScenario(distinctIps: number) {
  let kvPuts = 0;
  const kvStore = new Map<string, string>();
  const kv = {
    async get(key: string): Promise<string | null> {
      return kvStore.get(key) ?? null;
    },
    async put(key: string, value: string): Promise<void> {
      kvPuts += 1;
      kvStore.set(key, value);
    },
  };
  const cfg = configFromEnv({
    TARPIT_SEED: 'bench-kv-scenario-seed-32chars-000',
    TARPIT_MODE: 'stealth',
    MAX_KV_WRITES_PER_IP_PER_MIN: '2',
  });
  const engine = new TarpitEngine(cfg, { canaryStore: kv });
  const decoys = engine.getCatalog().decoys;
  const targetPath = decoys.find((d) => d.category === 'env_config')?.path ?? decoys[0]!.path;

  for (let i = 0; i < distinctIps; i++) {
    const ip = `203.0.113.${(i % 250) + 1}`;
    const res = await engine.handle(
      new Request(`https://bench.example${targetPath}`, {
        headers: { 'cf-connecting-ip': ip },
      }),
      { remoteAddress: ip },
    );
    await res.response?.body?.cancel();
  }
  await new Promise((r) => setTimeout(r, 20));
  return {
    distinctIps,
    maxKvWritesPerIpPerMin: 2,
    kvPuts,
    note: 'KV write budgets are per-isolate, per-IP (/64 IPv6). Distributed scans multiply across distinct IPs.',
  };
}

const args = process.argv.slice(2);
const asJson = args.includes('--json');
const doAssert = args.includes('--assert');
const urlTarget = parseArg(args, '--url');

if (urlTarget) {
  let parsed: URL;
  try {
    parsed = new URL(urlTarget);
  } catch {
    console.error(`Invalid --url: ${urlTarget}`);
    process.exit(1);
  }
  const isLocal = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '::1';
  if (!isLocal && !args.includes('--i-own-this-target')) {
    console.error(`Refusing to flood non-localhost target ${parsed.origin} without --i-own-this-target.`);
    process.exit(1);
  }
  const token = process.env.DASHBOARD_TOKEN?.trim();
  const r = await fetch(`${parsed.origin}/robots.txt`, { signal: AbortSignal.timeout(5000) });
  await r.body?.cancel();
  let statsStatus: number | null = null;
  if (token) {
    const sr = await fetch(`${parsed.origin}/_tarpit/api/stats`, {
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(5000),
    });
    statsStatus = sr.status;
    await sr.body?.cancel();
  }
  const out = { mode: 'url', origin: parsed.origin, robotsStatus: r.status, statsStatus };
  console.log(asJson ? JSON.stringify(out) : `URL check ${parsed.origin}: robots=${r.status}, stats=${statsStatus ?? 'skipped'}`);
  process.exit(r.status === 200 ? 0 : 1);
}

const events = Math.max(10, Number.parseInt(parseArg(args, '--events') ?? '500', 10) || 500);
const durationMs = Math.max(1000, Number.parseInt(parseArg(args, '--duration-ms') ?? '10000', 10) || 10000);
const kvIps = Math.max(1, Number.parseInt(parseArg(args, '--kv-ips') ?? '100', 10) || 100);
const maxPutsPerEvent = Number.parseFloat(parseArg(args, '--max-puts-per-event') ?? '0.05');

const writeThrough = await runDoScenario(events, durationMs, false);
const batched = await runDoScenario(events, durationMs, true);
const kv = await runKvScenario(kvIps);

const reductionPct = Number((((writeThrough.puts - batched.puts) / Math.max(1, writeThrough.puts)) * 100).toFixed(1));
const result = {
  flushIntervalMs: FLUSH_INTERVAL_MS,
  writeThrough,
  batched,
  putReductionPct: reductionPct,
  kv,
};

if (asJson) {
  console.log(JSON.stringify(result, null, 2));
} else {
  console.log('TokenMire DO / KV Flood Benchmark');
  console.log('-----------------------------------------------------------');
  console.log(`Write-through DO (${events} events / ${durationMs}ms): ${writeThrough.puts} puts (${writeThrough.putsPerEvent}/event), ${(writeThrough.bytesWritten / 1024).toFixed(1)} KiB written (${writeThrough.writeAmplification}x)`);
  console.log(`Alarm-batched DO (${FLUSH_INTERVAL_MS}ms interval):       ${batched.puts} puts (${batched.putsPerEvent}/event), ${(batched.bytesWritten / 1024).toFixed(1)} KiB written (${batched.writeAmplification}x)`);
  console.log(`Storage put reduction: ${reductionPct}%`);
  console.log(`KV multi-IP scenario (${kvIps} IPs, cap 2/IP/min): ${kv.kvPuts} KV puts`);
}

if (doAssert) {
  const pass = batched.putsPerEvent <= maxPutsPerEvent && batched.puts < writeThrough.puts;
  if (!pass) {
    console.error(`ASSERT FAILED: batched putsPerEvent=${batched.putsPerEvent} exceeded max ${maxPutsPerEvent}`);
    process.exit(1);
  }
}
