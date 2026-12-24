import fs from 'node:fs';
import path from 'node:path';
import { configFromEnv } from './core/config.ts';
import { normalizeAdminPrefix } from './core/dashboard.ts';
import { buildDecoyCatalog } from './core/path-generator.ts';
import { parseEnvFile } from './core/doctor.ts';
import { createTarpitServer } from './adapters/node.ts';

// Auto-load local .env if present (explicit process.env vars always take precedence)
const envPath = path.resolve(process.cwd(), '.env');
const fileEnv = fs.existsSync(envPath) ? parseEnvFile(fs.readFileSync(envPath, 'utf8')) : {};
const mergedEnv: Record<string, string | undefined> = { ...fileEnv, ...process.env };

const config = configFromEnv(mergedEnv);
const parsedPort = Number(mergedEnv.PORT);
const port = Number.isFinite(parsedPort) && parsedPort > 0 && parsedPort <= 65535 ? Math.floor(parsedPort) : 8787;

const catalog = buildDecoyCatalog(config);

const server = createTarpitServer(config, {
  onEvent(event) {
    console.log(JSON.stringify({ type: 'tokenmire_hit', ...event }));
  },
});

server.listen(port, () => {
  console.log(`[tokenmire] listening on http://localhost:${port}`);
  console.log(`[tokenmire] active decoys: ${catalog.decoys.length} (window=${catalog.windowId}, robots=${catalog.robotsPaths.length})`);
  if (config.dashboardToken) {
    const prefix = normalizeAdminPrefix(config.adminPathPrefix);
    console.log(`[tokenmire] live dashboard: http://localhost:${port}${prefix}/dashboard (Authorization: Bearer <DASHBOARD_TOKEN>)`);
    console.log(`[tokenmire] SIEM feeds:     ${prefix}/siem/{ndjson,cef,ecs,ocsf,stix,canaries,ioc}`);
  }
  if (catalog.lures.length > 0) {
    const rootMode = config.rootLures ?? 'auto';
    console.log(`[tokenmire] AI lures: ${catalog.lures.length} polymorphic paths; fixed /mcp + /v1/* ${rootMode === 'off' ? 'not claimed' : 'claimed'} (ROOT_LURES=${rootMode}, standalone server)`);
    for (const l of catalog.lures.filter((x) => x.template === 'mcp-endpoint' || x.template === 'llm-models' || x.template === 'oidc-config').slice(0, 3)) {
      console.log(`  - [${l.category}] ${l.path}`);
    }
  }
  console.log(`[tokenmire] sample decoy paths:`);
  for (const d of catalog.decoys.slice(0, 8)) {
    console.log(`  - [${d.category}] ${d.path}${d.advertisedInRobots ? ' (in robots.txt)' : ''}`);
  }
});
