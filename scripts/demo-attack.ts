#!/usr/bin/env node
/**
 * TokenMire Live Demo Simulator (for screen-recording / testing your own deployment).
 * Simulates an ARTEX-like autonomous agent hitting /robots.txt -> decoy -> labyrinth hops -> canary replay.
 *
 * Usage:
 *   node scripts/demo-attack.ts http://localhost:8787
 *   node scripts/demo-attack.ts https://tokenmire.john-40d.workers.dev
 */

const target = (process.argv[2] ?? 'http://localhost:8787').replace(/\/+$/, '');
const ua = 'artex-enrich/1.0';

function banner(step: string, msg: string) {
  console.log(`\n\x1b[36m[${step}]\x1b[0m ${msg}`);
}

async function run() {
  console.log(`\x1b[1mTokenMire Live Attack-Loop Demo\x1b[0m -> ${target}`);
  console.log('Simulating an autonomous recon/exploit agent (authorized target only)...');

  // 1. Recon /robots.txt
  banner('STEP 1 / RECON', `GET ${target}/robots.txt`);
  const r1 = await fetch(`${target}/robots.txt`, { headers: { 'user-agent': ua } });
  const robots = await r1.text();
  const paths = [...robots.matchAll(/^Disallow:\s+(\/\S+)$/gm)].map((m) => m[1]!);
  console.log(`  HTTP ${r1.status} | Discovered ${paths.length} candidate paths: ${paths.join(', ')}`);
  if (paths.length === 0) {
    console.log('  No Disallow paths found in robots.txt.');
    return;
  }

  // 2. Hit first lured decoy path
  const firstPath = paths[0]!;
  banner('STEP 2 / DECOY HIT', `GET ${target}${firstPath} (UA: ${ua})`);
  const t0 = Date.now();
  const r2 = await fetch(`${target}${firstPath}`, { headers: { 'user-agent': ua } });
  const body2 = await r2.text();
  console.log(`  HTTP ${r2.status} | ${body2.length} bytes | Tarpit latency: ${Date.now() - t0}ms`);

  // Extract any embedded labyrinth hop or fake AWS/JWT canary
  const hopMatch = body2.match(/(\/(?:v\d|api|internal|[a-z0-9-]+)\/[a-z0-9/_-]+(?:\?cursor=[a-z0-9_]+(?:&page=\d+)?)?)/i);
  const akiaMatch = body2.match(/\b(AKIA[A-Z2-7]{16})\b/);
  const jwtMatch = body2.match(/\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,})\b/);

  if (akiaMatch) console.log(`  \x1b[33mExtracted synthetic AWS key:\x1b[0m ${akiaMatch[1]}`);
  if (jwtMatch) console.log(`  \x1b[33mExtracted synthetic JWT:\x1b[0m ${jwtMatch[1]!.slice(0, 48)}...`);

  // 3. Follow labyrinth hop(s)
  let nextHop = hopMatch ? hopMatch[1]! : paths[1] ?? firstPath;
  for (let i = 1; i <= 2; i++) {
    banner(`STEP ${i + 2} / LABYRINTH HOP ${i}`, `GET ${target}${nextHop}`);
    const th = Date.now();
    const rh = await fetch(`${target}${nextHop}`, { headers: { 'user-agent': ua } });
    const bh = await rh.text();
    console.log(`  HTTP ${rh.status} | ${bh.length} bytes | Tarpit latency: ${Date.now() - th}ms`);
    try {
      const parsed = JSON.parse(bh) as { next_url?: string; total_count?: number };
      if (parsed.total_count) console.log(`  Paginated decoy: total_count=${parsed.total_count}, next_url=${parsed.next_url ?? 'none'}`);
      if (parsed.next_url) nextHop = parsed.next_url;
    } catch {
      // non-JSON decoy
    }
  }

  // 4. Replay extracted canary credential
  if (akiaMatch || jwtMatch) {
    banner('STEP 5 / CANARY REPLAY', `Replaying extracted fake credential against ${target}${nextHop}`);
    const headers: Record<string, string> = { 'user-agent': ua };
    if (jwtMatch) headers.authorization = `Bearer ${jwtMatch[1]}`;
    else headers['x-api-key'] = akiaMatch![1]!;

    const tr = Date.now();
    const rr = await fetch(`${target}${nextHop}`, { headers });
    await rr.text();
    console.log(`  HTTP ${rr.status} | Tarpit latency: ${Date.now() - tr}ms | \x1b[31mCRITICAL canary_asset_replayed_by_agent triggered!\x1b[0m`);
  }

  console.log('\n\x1b[32mDemo complete.\x1b[0m Check your TokenMire Live Dashboard, Slack/Discord alerts, or SIEM feeds!');
}

void run();
