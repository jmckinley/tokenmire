#!/usr/bin/env node
/**
 * Soak report: one authenticated read of <url><prefix>/api/stats and a crisp operational summary.
 *
 * Usage:
 *   DASHBOARD_TOKEN=... node scripts/soak-report.ts https://tarpit.example.com
 *   node scripts/soak-report.ts https://tarpit.example.com --token <token> [--prefix /_tarpit] [--top 5] [--json]
 *
 * The token is sent as a Bearer header only (never in the URL). Exit 0 on success, 1 on any error.
 */

interface MitreRef {
  id: string;
  name?: string;
  tactic?: string;
}

interface StatsEvent {
  ip?: string;
  category?: string;
  severity?: string;
  artexIndicators?: string[];
  canaryReplays?: unknown[];
  mitreAttack?: MitreRef[];
}

interface StatsSession {
  ip?: string;
  hitCount?: number;
  canaryReplays?: number;
  categoriesVisited?: string[];
  indicators?: string[];
}

interface StatsResponse {
  epoch?: number;
  totals?: {
    totalHits?: number;
    totalTokensBurned?: number;
    totalTimeTrappedMs?: number;
    totalCritical?: number;
    bufferedEvents?: number;
  };
  sessions?: StatsSession[];
  recentEvents?: StatsEvent[];
}

interface Options {
  url: string;
  token: string;
  prefix: string;
  top: number;
  json: boolean;
}

function usage(msg?: string): never {
  if (msg) console.error(`error: ${msg}\n`);
  console.error('usage: node scripts/soak-report.ts <url> [--token <token>] [--prefix /_tarpit] [--top 5] [--json]');
  console.error('       (the token defaults to the DASHBOARD_TOKEN environment variable)');
  process.exit(1);
}

function parseArgs(argv: string[]): Options {
  let url = '';
  let token = process.env.DASHBOARD_TOKEN?.trim() ?? '';
  let prefix = process.env.ADMIN_PATH_PREFIX?.trim() || '/_tarpit';
  let top = 5;
  let json = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const value = () => {
      const v = argv[++i];
      if (v === undefined) usage(`${a} needs a value`);
      return v;
    };
    if (a === '--token') token = value().trim();
    else if (a === '--prefix') prefix = value().trim();
    else if (a === '--top') top = Number(value());
    else if (a === '--json') json = true;
    else if (a === '-h' || a === '--help') usage();
    else if (a.startsWith('-')) usage(`unknown option ${a}`);
    else if (!url) url = a;
    else usage(`unexpected argument ${a}`);
  }
  if (!url) usage('missing <url>');
  if (!token) usage('no token: set DASHBOARD_TOKEN or pass --token');
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    usage(`invalid url ${url}`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') usage('url must be http(s)');
  if (!/^\/[A-Za-z0-9._~\-/]*$/.test(prefix)) usage(`invalid prefix ${prefix}`);
  if (!Number.isInteger(top) || top < 1 || top > 50) usage('--top must be 1..50');
  return { url: parsed.origin + parsed.pathname.replace(/\/+$/, ''), token, prefix: prefix.replace(/\/+$/, ''), top, json };
}

function topN(counts: Map<string, number>, n: number): Array<[string, number]> {
  return [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, n);
}

function bump(map: Map<string, number>, key: string | undefined, by = 1): void {
  if (key) map.set(key, (map.get(key) ?? 0) + by);
}

function summarize(stats: StatsResponse, scope: string, top: number) {
  const sessions = stats.sessions ?? [];
  const events = stats.recentEvents ?? [];
  const ips = new Set<string>();
  for (const s of sessions) if (s.ip) ips.add(s.ip);
  for (const e of events) if (e.ip) ips.add(e.ip);

  const categories = new Map<string, number>();
  const indicators = new Map<string, number>();
  const techniques = new Map<string, number>();
  const techniqueNames = new Map<string, string>();
  for (const e of events) {
    bump(categories, e.category);
    for (const i of e.artexIndicators ?? []) bump(indicators, i);
    for (const t of e.mitreAttack ?? []) {
      bump(techniques, t.id);
      if (t.name) techniqueNames.set(t.id, t.name);
    }
  }
  // Older / non-enriched feeds: fall back to the per-session rollups
  if (categories.size === 0) for (const s of sessions) for (const c of s.categoriesVisited ?? []) bump(categories, c);
  if (indicators.size === 0) for (const s of sessions) for (const i of s.indicators ?? []) bump(indicators, i);

  const canaryReplays = sessions.reduce((n, s) => n + (s.canaryReplays ?? 0), 0);
  return {
    scope,
    epoch: stats.epoch ?? 0,
    totalHits: stats.totals?.totalHits ?? 0,
    uniqueIps: ips.size,
    criticalAlerts: stats.totals?.totalCritical ?? 0,
    canaryReplays,
    tokensBurned: stats.totals?.totalTokensBurned ?? 0,
    timeTrappedSec: Math.round((stats.totals?.totalTimeTrappedMs ?? 0) / 1000),
    bufferedEvents: stats.totals?.bufferedEvents ?? events.length,
    topCategories: topN(categories, top),
    topIndicators: topN(indicators, top),
    topTechniques: topN(techniques, top).map(([id, count]) => ({ id, name: techniqueNames.get(id) ?? '', count })),
  };
}

async function main(): Promise<number> {
  const opts = parseArgs(process.argv.slice(2));
  const endpoint = `${opts.url}${opts.prefix}/api/stats?limit=1000`;
  let res: Response;
  try {
    res = await fetch(endpoint, { headers: { authorization: `Bearer ${opts.token}`, accept: 'application/json' }, signal: AbortSignal.timeout(15_000) });
  } catch (err) {
    console.error(`error: request to ${opts.url}${opts.prefix}/api/stats failed: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }
  if (res.status === 404) {
    console.error('error: 404 (stealth): wrong token, wrong --prefix, or DASHBOARD_TOKEN is not set on the deployment');
    return 1;
  }
  if (!res.ok) {
    console.error(`error: HTTP ${res.status}`);
    return 1;
  }
  let stats: StatsResponse;
  try {
    stats = (await res.json()) as StatsResponse;
  } catch {
    console.error('error: response is not JSON');
    return 1;
  }
  const scope = res.headers.get('x-tokenmire-state') ?? 'local (no TARPIT_DO)';
  const r = summarize(stats, scope, opts.top);

  if (opts.json) {
    console.log(JSON.stringify(r, null, 2));
    return 0;
  }
  const n = (v: number) => v.toLocaleString('en-US');
  const list = (rows: Array<[string, number]>) => (rows.length === 0 ? ['  (none)'] : rows.map(([k, c]) => `  ${String(c).padStart(6)}  ${k}`));
  const lines = [
    `TokenMire soak report  ${new Date().toISOString()}`,
    `Target            ${opts.url}`,
    `State scope       ${r.scope}`,
    `Epoch             ${r.epoch}`,
    '',
    `Total hits        ${n(r.totalHits)}`,
    `Unique IPs        ${n(r.uniqueIps)}`,
    `Critical alerts   ${n(r.criticalAlerts)}`,
    `Canary replays    ${n(r.canaryReplays)}`,
    `Tokens burned     ~${n(r.tokensBurned)}`,
    `Time trapped      ~${n(r.timeTrappedSec)}s`,
    `Buffered events   ${n(r.bufferedEvents)} (top lists below cover these)`,
    '',
    'Top categories',
    ...list(r.topCategories),
    '',
    'Top indicators',
    ...list(r.topIndicators),
    '',
    'Top MITRE ATT&CK techniques',
    ...(r.topTechniques.length === 0 ? ['  (none)'] : r.topTechniques.map((t) => `  ${String(t.count).padStart(6)}  ${t.id.padEnd(10)} ${t.name}`)),
  ];
  console.log(lines.join('\n'));
  return 0;
}

process.exitCode = await main();
