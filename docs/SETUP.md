# TokenMire Installation, Configuration & SIEM Integration Guide

> **Disclaimer (No Warranty / No Liability):** TokenMire is provided strictly **"AS IS"** under the [MIT License](../LICENSE) with no warranties or guarantees of any kind. You are solely responsible for testing in a non-production environment first, ensuring authorization and legal/compliance approval for your jurisdiction, and managing any third-party cloud, Cloudflare, or AI API costs.

This guide walks through deploying **TokenMire** across Cloudflare Workers, Node.js/Express, Docker/Nginx, and wiring it into Slack, PagerDuty, and your SIEM/WAF stack.

---

## 1. Local Setup & Preflight Validation (60 Seconds)

```bash
# Generate a secure .env (chmod 0600) with random TARPIT_SEED & DASHBOARD_TOKEN
npm run init

# Non-interactive CI/automation mode:
node src/cli.ts init --non-interactive --org acme --proxy cloudflare

# Validate your config before starting or deploying
npm run doctor

# Start locally (automatically loads .env)
npm run dev
```

---

## 2. Deploy on Cloudflare Workers (Edge Drop-In)

Put TokenMire in front of an existing site. Legitimate traffic passes through to your origin, and ARTEX-style agents get stuck in decoys at the edge:

1. Set your secrets (never commit these to `wrangler.toml`):
   ```bash
   npx wrangler secret put TARPIT_SEED
   npx wrangler secret put DASHBOARD_TOKEN
   # Optional: Slack/Discord/PagerDuty webhook
   npx wrangler secret put ALERT_WEBHOOK_URL
   # Optional: AI synthesizer key (Gemini or OpenAI-compatible)
   npx wrangler secret put AI_API_KEY
   ```
2. Edit `wrangler.toml` to point `UPSTREAM_ORIGIN` at your real app (and optionally set `TARPIT_ORG_HINT` and `AI_PROVIDER`):
   ```toml
   UPSTREAM_ORIGIN = "https://your-real-app.example.com"
   TARPIT_ORG_HINT = "acme"
   ```
3. Deploy:
   ```bash
   npx wrangler deploy
   ```
4. Cloudflare automatically sets `TRUSTED_PROXY="cloudflare"` and provides `request.cf` (`JA4`, `JA3`, `ASN`, `country`) for cross-IP campaign clustering.

---

## 3. Embed in Node.js / Express

TokenMire pre-checks URLs *before* reading `req` body streams, so legitimate `POST`/`PUT` routes (and `express.json()`) work untouched:

```ts
import express from 'express';
import { createTarpitMiddleware } from './src/adapters/node.ts';
import { configFromEnv } from './src/core/config.ts';

const app = express();

// Mount BEFORE your real routes and body parsers
app.use(
  createTarpitMiddleware(
    configFromEnv({
      ...process.env,
      TRUSTED_PROXY: 'xff', // if behind Nginx/ALB; use 'none' if direct
    }),
  ),
);

app.use(express.json());
app.post('/api/checkout', (req, res) => res.json({ ok: true }));
app.listen(3000);
```

---

## 4. Docker Compose & Nginx Sidecar

Run TokenMire as a hardened, read-only container:

```bash
npm run init          # creates .env
docker compose up -d
```

Optional Nginx snippet to mirror headers and forward `X-Forwarded-For`:
```nginx
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_buffering off; # required for slow-drip tarpit streaming
}
```
*(Set `TRUSTED_PROXY=xff` in `.env` when behind Nginx/ALB.)*

---

## 5. Alerting (Slack, Discord, PagerDuty)

Set `ALERT_WEBHOOK_URL`. TokenMire picks the payload format from the URL:
* **Slack:** `https://hooks.slack.com/services/...` → sends Block Kit alerts.
* **Discord:** `https://discord.com/api/webhooks/...` → sends color-coded Embeds.
* **PagerDuty:** `https://events.pagerduty.com/v2/enqueue` + `PAGERDUTY_ROUTING_KEY=<key>` → triggers deduplicated Events v2 incidents.

Test your webhook before deploying:
```bash
node src/cli.ts test-alert --webhook "https://hooks.slack.com/services/..." --send
```

---

## 6. SIEM, Threat-Intel & WAF Feeds

All pull feeds require `Authorization: Bearer <DASHBOARD_TOKEN>` (or `?token=<DASHBOARD_TOKEN>`) and return a **stealth `404`** when unauthenticated.

### Pull Feeds
| Endpoint | Format | Target Platforms |
| :--- | :--- | :--- |
| `GET /_tarpit/siem/cef` | ArcSight CEF | Splunk, QRadar, Microsoft Sentinel, ArcSight |
| `GET /_tarpit/siem/ecs` | Elastic ECS 8.11 (NDJSON) | Elastic, Datadog, Google Chronicle |
| `GET /_tarpit/siem/ocsf` | OCSF v1.3 (`class_uid: 2004`) | AWS Security Lake, CrowdStrike, Splunk |
| `GET /_tarpit/siem/stix` | STIX 2.1 Bundle | MISP, OpenCTI, Microsoft Sentinel TI |
| `GET /_tarpit/siem/canaries` | JSON + CloudTrail KQL/Splunk | AWS CloudTrail, Okta, SIEM watchlists |
| `GET /_tarpit/siem/ndjson` | Raw NDJSON (`?since=<iso>`) | Vector, Fluent Bit, Cribl, custom scripts |
| `GET /_tarpit/siem/ioc` | Plain-text IP list (`?min_severity=high`) | Cloudflare WAF, AWS WAF, Palo Alto EDL |
| `GET /_tarpit/siem/crowdsec` | CrowdSec Decisions JSON (`?min_severity=high&ttl_sec=14400`) | CrowdSec LAPI / Bouncers |

### Push SIEM Forwarding (Splunk HEC / Sentinel / Datadog)
Stream every trapped event immediately (independent of Slack alert cooldowns):
```bash
SIEM_PUSH_URL="https://splunk.example.com:8088/services/collector/raw"
SIEM_PUSH_TOKEN="Splunk your-hec-token"
SIEM_PUSH_FORMAT="cef"   # ecs | cef | ocsf | ndjson
```

### Example: Poll the Canary Watchlist for AWS CloudTrail
```bash
curl -H "Authorization: Bearer $DASHBOARD_TOKEN" \
  https://your-domain.com/_tarpit/siem/canaries | jq .detection_queries.aws_cloudtrail_kql
```

---

## 7. Optional AI Decoy Synthesizer

Off by default (`AI_PROVIDER=none`, \$0 cost). To generate AI decoys that match your business domain:

```bash
# Option A: Google Gemini Flash-Lite (recommended: fast, and costs pennies a month)
AI_PROVIDER=gemini
AI_MODEL=gemini-2.5-flash-lite
AI_API_KEY=your-gemini-key
AI_BUSINESS_CONTEXT="B2B healthcare billing SaaS"
AI_MAX_CALLS_PER_HOUR=30

# Option B: Self-hosted Ollama (zero third-party data egress)
AI_PROVIDER=openai
AI_BASE_URL=http://localhost:11434/v1
AI_MODEL=llama3.2
AI_API_KEY=ollama
```

---

## 8. Environment Variable Reference

See [`.env.example`](../.env.example) for the complete, commented list of all 26 configuration variables.
