# TokenMire Installation & Deployment Guide (v1.3.0)

This guide walks through installing, configuring, and hardening TokenMire across local Node.js, Cloudflare Workers, Express/Node middleware, and Docker/Nginx.

> **Disclaimer:** TokenMire is MIT-licensed, strictly passive, and provided **"AS IS"** with no warranty or liability. Deploy only on infrastructure you own or are authorized to protect.

---

## 1. Prerequisites

| Deployment Target | Requirements |
| :--- | :--- |
| **Node.js (Standalone or Middleware)** | Node.js **>= 22.18** (native TypeScript execution, zero `npm install` needed). |
| **Cloudflare Workers** | Free or paid Cloudflare account + `npx wrangler` (v4+). |
| **Docker / Compose** | Docker Engine 24+ and Docker Compose v2. |

Clone the repository (not required if using the 1-Click Cloudflare Workers button or prebuilt Docker image):

```bash
git clone https://github.com/jmckinley/tokenmire.git
cd tokenmire
```

Check that everything passes locally before you deploy. This runs 512 tests with a 90% V8 coverage gate (currently 98.1%), plus CLI smoke tests, in about 12 seconds:

```bash
npm run verify
```

---

## 2. Option A: Local / Bare-Metal / VM (Node.js)

### Step 1: Generate a Secure `.env`

```bash
npm run init
```

The wizard generates random `TARPIT_SEED` and `DASHBOARD_TOKEN` values and writes `.env` with file permissions `0600`.

### Step 2: Validate Configuration

```bash
npm run doctor
```

Fix any `[FAIL]` items and review `[WARN]` items before starting.

### Step 3: Match Your Real Site's Headers (Recommended)

Compare your production origin's headers against TokenMire's decoy headers to generate a safe `MIRROR_HEADERS_JSON` snippet (per-request headers like `Set-Cookie`, `Date`, `ETag`, `CF-RAY`, and `Content-Encoding` are left out):

```bash
node src/cli.ts doctor --compare https://your-production-site.example/
```

Copy the suggested `MIRROR_HEADERS_JSON='...'` line into `.env`.

### Step 4: Start the Server

```bash
npm run dev
```

For production Linux VMs, run `node /opt/tokenmire/src/server.ts` under `systemd` with `EnvironmentFile=/opt/tokenmire/.env` and a non-root service user (`Restart=always`).

### Step 5: Smoke-Test Locally

In a second terminal:

```bash
node scripts/demo-attack.ts http://localhost:8787
```

Then open `http://localhost:8787/_tarpit/dashboard` and authenticate with your `DASHBOARD_TOKEN`.

---

## 3. Option B: Cloudflare Workers (Recommended Edge Deployment)

TokenMire runs on the **Cloudflare Workers free tier** with zero runtime dependencies.

### Step 1: Authenticate Wrangler

```bash
npx wrangler login
```

### Step 2: Set Required Secrets (Never Commit to `wrangler.toml`)

```bash
# Required: persistent 32+ char seed so all edge isolates agree on paths & HMAC canaries
npx wrangler secret put TARPIT_SEED

# Recommended: enables stealth dashboard & SIEM pull feeds under /_tarpit/*
npx wrangler secret put DASHBOARD_TOKEN

# Optional: Slack, Discord, PagerDuty, or generic webhook
npx wrangler secret put ALERT_WEBHOOK_URL

# Optional: SIEM push (Splunk HEC, Sentinel, Elastic, Datadog)
npx wrangler secret put SIEM_PUSH_URL
npx wrangler secret put SIEM_PUSH_TOKEN
```

If you also want to embed **Bring-Your-Own (BYO) Real Honey Credentials** (zero-permission keys monitored in your AWS CloudTrail, GitHub, or LLM provider console):

```bash
npx wrangler secret put HONEY_AWS_ACCESS_KEY_ID
npx wrangler secret put HONEY_AWS_SECRET_ACCESS_KEY
npx wrangler secret put HONEY_GITHUB_TOKEN
npx wrangler secret put HONEY_OPENAI_API_KEY
npx wrangler secret put HONEY_ANTHROPIC_API_KEY
```

### Step 3: Choose Standalone vs. Reverse Proxy Mode

- **Standalone Honeypot Subdomain (e.g., `ops-staging.yourdomain.com`):**
  Leave `UPSTREAM_ORIGIN` unset. `ROOT_LURES=auto` automatically claims `/mcp`, `/v1/models`, and `/v1/chat/completions` in addition to all polymorphic routes.
- **In Front of an Existing Site:**
  Set `UPSTREAM_ORIGIN = "https://your-real-origin.example"` in `wrangler.toml`. Non-decoy traffic forwards transparently to your origin, `/robots.txt` merges with your real origin's `robots.txt` (preserving SEO), and `ROOT_LURES=auto` avoids claiming `/mcp` or `/v1/*` so real APIs are never shadowed.

### Step 4: Optional `TARPIT_KV` Namespace (Cross-Isolate Session Sharing)

Stateless HMAC `AKIA` keys, AI provider canaries, ES256 OIDC JWTs, K8s service-account tokens, and planted canaries work across every isolate with **zero KV writes**. Bind `TARPIT_KV` only if you also want cross-isolate tracking for stateful decoy login cookies and legacy tokens:

```bash
npx wrangler kv namespace create TARPIT_KV
```

Uncomment the `[[kv_namespaces]]` block in `wrangler.toml` and paste your namespace `id`. `MAX_KV_WRITES_PER_IP_PER_MIN` (default `20`) caps per-IP (IPv6 `/64`) writes per minute.

### Step 5: Optional `TARPIT_DO` Durable Object (Unified Global Dashboard & Pull SIEM)

By default on Cloudflare Workers, push webhooks (`ALERT_WEBHOOK_URL`) and push SIEM (`SIEM_PUSH_URL`) aggregate globally, while `/_tarpit/api/stats` and pull SIEM feeds read the answering isolate's in-memory buffer.

To unify `/_tarpit/api/stats` and pull `/_tarpit/siem/*` across every Cloudflare edge PoP with durable storage across restarts/evictions:

1. Uncomment the `[[durable_objects.bindings]]` (`name = "TARPIT_DO"`, `class_name = "TokenMireStateDO"`) and `[[migrations]]` (`new_sqlite_classes = ["TokenMireStateDO"]`) blocks in `wrangler.toml`.
2. Deploy with `npx wrangler deploy`.
3. Authenticated stats/SIEM responses will carry `X-TokenMire-State: global` when served from `TARPIT_DO`, or `X-TokenMire-State: local` if falling back fail-open to local isolate state.

### Step 6: Deploy and Verify

Before the first deploy, you can run the Worker on the real workerd runtime:

```bash
npm run verify:workerd
```

This starts `wrangler dev --local` with a local KV namespace and a SQLite-backed `TokenMireStateDO`, runs an end-to-end suite against it (stealth admin routes, login, strict auth, MCP, LLM gateway, S3 via `curl --aws-sigv4`, Kubernetes, export jobs, planted canaries and the Durable Object feeds), then shuts everything down. It needs `npx wrangler` and `curl` on your PATH.

Then deploy:

```bash
npx wrangler deploy
```

Verify live responses (replace with your Worker URL):

```bash
curl -i https://your-worker.workers.dev/robots.txt          # 200
curl -i -X POST https://your-worker.workers.dev/mcp        # 401 JSON-RPC Unauthorized
curl -i https://your-worker.workers.dev/_tarpit/dashboard  # 404 (stealth without token)
```

---

## 4. Option C: Express / Node.js Middleware

Mount TokenMire ahead of your application routes. Non-decoy requests are pre-checked without consuming `req` body streams, while canary replays in headers, cookies, and query parameters are still detected on real routes.

```ts
import express from 'express';
import { configFromEnv } from './src/core/config.ts';
import { createTarpitMiddleware } from './src/adapters/node.ts';

const app = express();
const config = configFromEnv({
  ...process.env,
  TRUSTED_PROXY: 'xff',       // or 'cloudflare' / 'none'
  TRUSTED_PROXY_HOPS: '1',    // exact number of trusted reverse proxies
});

app.use(createTarpitMiddleware(config));

// Your real routes remain untouched
app.get('/health', (_req, res) => res.json({ ok: true }));
app.listen(3000);
```

> **Important:** Set `TRUSTED_PROXY` and `TRUSTED_PROXY_HOPS` accurately when behind Nginx, ALB, or Cloudflare so client IPs cannot be spoofed via `X-Forwarded-For`.

---

## 5. Option D: Docker Compose & Nginx Sidecar

### Quick Docker Compose Start

```bash
cp .env.example .env
npm run init   # or edit .env with strong random TARPIT_SEED & DASHBOARD_TOKEN
docker compose up -d
```

### Nginx Reverse Proxy Snippet

Forward traffic to TokenMire on port `8787` (passing `X-Forwarded-For` and setting `TRUSTED_PROXY=xff`, `TRUSTED_PROXY_HOPS=1` in `.env`):

```nginx
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;   # preserves slow-drip chunk delivery
}
```

---

## 6. Option E: Vercel Edge, Deno Deploy & Bun (`src/adapters/edge.ts`)

TokenMire ships a runtime-neutral Web Standard Fetch adapter with zero Node.js dependencies.

```ts
// Vercel Edge Middleware (middleware.ts)
import { createVercelEdgeMiddleware } from './src/adapters/edge.ts';

export const middleware = createVercelEdgeMiddleware({
  TARPIT_SEED: process.env.TARPIT_SEED,
  DASHBOARD_TOKEN: process.env.DASHBOARD_TOKEN,
  TARPIT_MODE: 'stealth',
  AUTH_GATE_MODE: 'strict',
});
```

For Deno Deploy, Bun, or Fastly Compute, use `createEdgeHandler(env)` and pass `{ remoteAddress, waitUntil }` in the context argument. `createEdgeHandler` defaults to `TRUSTED_PROXY=none` so direct-facing runtimes cannot have `X-Forwarded-For` spoofed into ban feeds; set `TRUSTED_PROXY=xff` only behind a reverse proxy that overwrites the header.

---

## 7. Production Hardening Checklist

1. **Persistent Strong Seed:** Set a random 32+ character `TARPIT_SEED`. Never rely on the ephemeral fallback in multi-isolate Cloudflare Workers deployments.
2. **Choose Your Operating Profile:**
   - **High-Stealth / Canary-First:** `TARPIT_MODE=stealth`, `AUTH_GATE_MODE=strict`, `AUTH_GATE_GRAPHQL=auto`. Wire-speed decoys, zero timing tells, strict cross-isolate credential verification.
   - **Active Delay / Token-Burn Tarpit:** `TARPIT_MODE=tarpit`, `THROTTLE_AFTER_HITS=2`, `HEAD_MATCH_TTFB=true`, `AUTH_GATE_LABYRINTH=true`.
3. **Wire Out-of-Band Alerts:** Configure `ALERT_WEBHOOK_URL` (Slack, Discord, or PagerDuty) and/or `SIEM_PUSH_URL` (Splunk HEC, Sentinel, Elastic) so every isolate pushes alerts globally.
4. **Match Origin Headers:** Run `node src/cli.ts doctor --compare <origin-url>` and set `MIRROR_HEADERS_JSON`.
5. **Run Preflight Validation:** Run `npm run doctor` (or `node src/cli.ts doctor --prod` for fail-closed production checks) after any `.env` change and confirm `0 failed`.
6. **Protect Your Admin Token:** Never expose `DASHBOARD_TOKEN` in public links or client-side code. Use `Authorization: Bearer <DASHBOARD_TOKEN>` for dashboard and SIEM pulls.
