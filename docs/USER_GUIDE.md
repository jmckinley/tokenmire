# TokenMire User & Operator Guide (v1.3.0)

This guide explains how to operate TokenMire day-to-day: choosing operating modes, understanding every decoy and protocol lure, planting offline Canarytokens, embedding BYO honey keys, integrating SIEM feeds, and triaging alerts.

---

## 1. How TokenMire Works

TokenMire is a **strictly passive**, zero-dependency deception engine. It never scans back, never sends outbound traffic to attackers, and never embeds prompt injections.

1. **Polymorphic Catalogs:** From your private `TARPIT_SEED` (and optional `TARPIT_ORG_HINT`), TokenMire derives 42 rotating decoy routes across 7 classic categories plus 13 AI/infrastructure lures and 4 stateless labyrinth hop grammars. Paths rotate every `ROTATION_WINDOW_HOURS` (default `24h`) with graceful previous-window overlap so active attacker sessions never hit sudden 404s.
2. **Stateless Cryptographic Canaries:** AWS `AKIA` key pairs (HMAC-SHA256), OpenAI/Anthropic/Gemini/Hugging Face keys, LLM gateway keys, MCP tokens, Kubernetes service-account tokens, and ES256 OIDC login JWTs are all verifiable statelessly across every isolate with **zero database and zero KV writes**.
3. **Closed-Loop Detection:** When an attacker harvests a fake credential from one decoy and replays it on another decoy, protocol lure, or even a **real application route**, TokenMire escalates immediately to `CRITICAL` (`aiAgentScore: 100`).

---

## 2. Choosing an Operating Mode

| Profile | Recommended Env Vars | Best For |
| :--- | :--- | :--- |
| **Balanced Tarpit (Default)** | `TARPIT_MODE=tarpit`, `THROTTLE_AFTER_HITS=2`, `HEAD_MATCH_TTFB=true`, `AUTH_GATE_LABYRINTH=true` | Slowing autonomous AI scanners (ARTEX, CAIRN, PentAGI), burning their token budgets and wall-clock time while keeping Hit-1 fast. |
| **Silent Canary / Stealth** | `TARPIT_MODE=stealth` (remove `BASE_TTFB_MS`/`DRIP_*`), `AUTH_GATE_MODE=strict`, `AUTH_GATE_GRAPHQL=auto` | Maximum realism against skilled red-teamers. Wire-speed responses with zero `HEAD`/`GET` or `200`/`404` timing tells and strict cross-isolate auth. |
| **Standalone Honeypot** | `UPSTREAM_ORIGIN=` (unset), `ROOT_LURES=auto` | Dedicated honeypot domain/subdomain claiming `/mcp`, `/v1/models`, and `/v1/chat/completions`. |
| **Production Reverse Proxy** | `UPSTREAM_ORIGIN=https://app.example.com`, `ROOT_LURES=auto` | Running in front of a live app without shadowing real `/mcp`, `/v1/*`, or `/robots.txt` SEO rules. |

---

## 3. Decoy & Lure Surfaces

### Classic Decoys (7 Categories)
- **Config & Secrets (`env_config`, `crypto_infra`):** `.env`, YAML, JSON, TOML, INI, Terraform v4 `.tfstate`, `.git/config` (IEEE CRC32 `ghp_` tokens), `.npmrc` (`npm_` tokens), `openssl`-valid ECDSA P-256 TLS keys, `ssh-keygen`-valid Ed25519 SSH keys, and valid `.kube/config` files.
- **Portals & Schemas (`admin_portal`, `api_schema`, `graphql_internal`):** HTML sign-in portals with seed-signed 32-hex `_csrf` tokens (`403` missing/forged, `415` multipart), fresh CSPRNG session cookies, ES256 JWTs, OpenAPI specs, and a query-aware GraphQL resolver (defeats fragment-doubling DoS in <1 ms).
- **Dumps & Telemetry (`data_dump`, `debug_telemetry`):** Real gzipped `.sql.gz`/`.json.gz` streams, CSV/JSONL exports, and audit logs linking into 4 paginated labyrinth hop grammars.

### AI Agent Lures (`ENABLE_AI_LURES=true`, default)
- **MCP Server (`ai_mcp`):** Stateless Streamable HTTP JSON-RPC 2.0 server (revisions up to `2025-11-25`), Bearer-gated, advertising 5-8 rotating tenant-flavored bait tools. Enforces `required` arguments (`-32602`) and varies synthetic output per argument digest without reflecting attacker input.
- **OpenAI LLMJacking Gateway (`ai_llm_api`):** `/v1/models` (200 with deployment-unique model timestamps on canary keys) and `/v1/chat/completions` (`401` on missing/foreign keys, `429 insufficient_quota` on canary keys; zero inference, zero SSE).
- **OIDC Discovery & JWKS (`oidc_discovery`):** Polymorphic issuer path (never touches root `/.well-known/*`), real WebCrypto ES256 JWKS that cryptographically verifies decoy admin login JWTs, plus `/connect/token` (`client_secret_basic` + `client_secret_post`) and `/connect/userinfo`.

### Infrastructure & Workflow Lures (v1.2 / v1.3)
- **S3-Compatible Object Store (`s3_lure`):** MinIO/Ceph-flavored path-style S3 endpoint referenced via `S3_ENDPOINT_URL` in `.env` and `.tfstate`. Verifies real **WebCrypto AWS SigV4** signatures against HMAC `AKIA` pool pairs or your BYO honey AWS pair (`403` XML on invalid/missing signatures; `200` sorted `ListBucketResult` XML with `max-keys`/`delimiter=/` `<CommonPrefixes>`, `?location`, real RFC 1321 MD5 `ETag` headers, and HTTP `Range` `206`/`416` on `GetObject`).
- **Kubernetes API (`k8s_api`):** Referenced by the `.kube/config` decoy (`server:` points to a Rancher/Teleport-style proxied HTTPS path with no fake CA). Serves `/version` (`1.30` to `1.32`), `/api`, `/apis` (both classic discovery and `kubectl` v1.27 to 1.36+ **Aggregated Discovery** negotiating `v2` vs `v2beta1` `APIGroupDiscoveryList`), `/api/v1` (`APIResourceList`), `/api/v1/namespaces`, and `/api/v1/namespaces/<ns>/secrets` with `Audit-Id` headers and Kubernetes `Status` error objects.
- **Async Export Job Polling (`export_job`):** Linked from admin logins and labyrinth pages. `POST` returns `202 Accepted` with a unique HMAC-signed `job_id`; `GET` transitions deterministically from `queued` -> `processing` -> `completed` (linking to a labyrinth export hop) -> `410 Gone` after 1 hour. Unsigned/tampered IDs return `404`.

---

## 4. Bring-Your-Own (BYO) Real Honey Credentials

Fake keys tested directly against real AWS or GitHub APIs are invisible to any web honeypot. TokenMire v1.2 can embed **your own zero-permission, provider-monitored honey keys** in decoys, with no outbound calls:

```bash
# Example: zero-permission AWS IAM user monitored in CloudTrail
HONEY_AWS_ACCESS_KEY_ID=AKIA...
HONEY_AWS_SECRET_ACCESS_KEY=...
HONEY_GITHUB_TOKEN=ghp_...
HONEY_OPENAI_API_KEY=sk-proj-...
HONEY_ANTHROPIC_API_KEY=sk-ant-api03-...
```

- **Off-origin detection:** If an attacker takes the key to AWS/GitHub/OpenAI, your CloudTrail or provider audit log fires.
- **On-origin detection:** If an attacker replays the key against TokenMire (including the S3 SigV4 lure or any real route), TokenMire fires `CRITICAL` (`canary:replayed:byo_honey_key`).
- **Zero telemetry leakage:** Raw BYO secret values are scrubbed (including percent-encoded and JSON-escaped forms) before truncation across paths, queries, user agents, snippets, fingerprints, SIEM feeds, and optional AI synthesis. Only masked hints are logged.

---

## 5. Minting & Planting Offline Canarytokens

Use `mint-canary` to create **non-rotating, permanent** tripwires you can drop outside TokenMire (private GitHub repos, Confluence/Notion wikis, CI pipelines, or developer laptops):

```bash
# 1. Plant a decoy .mcp.json in a repo or laptop
node src/cli.ts mint-canary --type mcp --label eng-laptop --origin https://your-host.example > .mcp.json

# 2. Plant a decoy kubeconfig
node src/cli.ts mint-canary --type kubeconfig --label ci-runner --origin https://your-host.example > kubeconfig.yaml

# 3. Plant a webhook URL in an internal wiki or Slack bookmark
node src/cli.ts mint-canary --type webhook --label finance-wiki --origin https://your-host.example

# 4. Also supported: --type s3 and --type env
```

- Trigger URLs use `/_c/<kind>/<label>/<16-hex-hmac-tag>` under a non-rotating HMAC namespace.
- Any hit to a valid trigger fires `CRITICAL` (`planted_canary_triggered`) with indicator `canary:planted:<kind>:<label>` so you immediately know **which** planted artifact was accessed.
- Forged tags return stealth `404` and never drain POST bodies in Node middleware.
- **Note:** Rotating `TARPIT_SEED` invalidates previously minted planted canaries.

---

## 6. Stealth Dashboard, Alerts & 7 SIEM Feeds

When `DASHBOARD_TOKEN` is set, TokenMire serves a hidden admin surface under `ADMIN_PATH_PREFIX` (default `/_tarpit`). Unauthenticated requests return a plain `404` indistinguishable from any missing route.

### Accessing the Dashboard & Feeds

```bash
# Live HTML dashboard (sets HttpOnly cookie on first valid auth)
open "http://localhost:8787/_tarpit/dashboard"   # or pass Authorization: Bearer <DASHBOARD_TOKEN>

# JSON stats & recent events
curl -H "Authorization: Bearer $DASHBOARD_TOKEN" http://localhost:8787/_tarpit/api/stats

# Pull SIEM feeds
curl -H "Authorization: Bearer $DASHBOARD_TOKEN" http://localhost:8787/_tarpit/siem/ecs
curl -H "Authorization: Bearer $DASHBOARD_TOKEN" http://localhost:8787/_tarpit/siem/ocsf
curl -H "Authorization: Bearer $DASHBOARD_TOKEN" http://localhost:8787/_tarpit/siem/cef
curl -H "Authorization: Bearer $DASHBOARD_TOKEN" http://localhost:8787/_tarpit/siem/stix
curl -H "Authorization: Bearer $DASHBOARD_TOKEN" http://localhost:8787/_tarpit/siem/ndjson
curl -H "Authorization: Bearer $DASHBOARD_TOKEN" http://localhost:8787/_tarpit/siem/canaries
```

### Filtered WAF Blocklist Feed (`/_tarpit/siem/ioc`)

Filter the pull IOC feed with query parameters. Invalid values fail closed with `400 Bad Request`:

```bash
curl -H "Authorization: Bearer $DASHBOARD_TOKEN" \
  "http://localhost:8787/_tarpit/siem/ioc?min_severity=critical&canary_only=true&ttl_sec=3600"
```

- `min_severity`: `medium` | `high` | `critical`
- `canary_only`: `true` | `false` | `1` | `0`
- `ttl_sec`: integer `1..604800` (up to 7 days)

> **Operational Tip:** Never link TokenMire decoy URLs inside public HTML `<img>` tags or public pages, and pair automated WAF blocking with credential-bearing canary replays or rate limits to prevent cross-site blocklist poisoning.

### Quick Health Check for a Live Deployment

`scripts/soak-report.ts` makes one authenticated read of `/_tarpit/api/stats` and prints a short summary: totals, severities, top IPs, canary replays and MITRE techniques. The token goes in a Bearer header only, never in the URL.

```bash
DASHBOARD_TOKEN=... node scripts/soak-report.ts https://your-host.example
node scripts/soak-report.ts https://your-host.example --token <token> --prefix /_tarpit --top 5 --json
```

It exits `0` on success and `1` on any error, so you can run it from cron or CI after a soak period.

### Push Webhooks & Push SIEM
- Set `ALERT_WEBHOOK_URL` (auto-detects Slack Block Kit, Discord Embeds, PagerDuty Events v2, or generic JSON). Test with:
  ```bash
  node src/cli.ts test-alert --format slack --webhook "$ALERT_WEBHOOK_URL" --send
  ```
- Set `SIEM_PUSH_URL`, `SIEM_PUSH_TOKEN`, and `SIEM_PUSH_FORMAT` (`ecs`, `cef`, `ocsf`, or `ndjson`) for real-time push forwarding across all Cloudflare Workers isolates.

---

## 7. Interpreting Telemetry, Scores & MITRE Tags

- **`aiAgentScore` (0-100):** Combines canary replays, labyrinth depth, credential submission, parallel worker fan-out (>=3 hits in 2s), machine-speed cadence (<=1s), and AI protocol interaction (MCP/LLM/K8s/S3).
- **Severity Ladder:**
  - `medium`: initial decoy hit, passive async job poll.
  - `high`: labyrinth hop followed, foreign LLM key probe, async export job requested.
  - `critical`: any canary replay, credential submission, MCP tool call, LLMJacking inference attempt, S3 SigV4 bucket/object access, K8s secrets read, planted canary hit, or sustained autonomous loop.
- **MITRE ATT&CK & MITRE Engage:** Every event includes `mitreAttack` (e.g., `T1595.002` Active Scanning, `T1552.001` Credentials In Files, `T1552.007` Container API, `T1528` Steal Application Access Token, `T1530` Data from Cloud Storage, `T1613` Container Discovery, `T1496.004` Cloud Service Hijacking) and `mitreEngage` (`Expose`, `Elicit`, `Affect`), mapped into ECS `threat.*`, OCSF `finding_info.attacks`, CEF `cs4`, and STIX 2.1 `attack-pattern` objects.

---

## 8. CLI Reference & Troubleshooting

```bash
npm run init                                          # Interactive setup wizard -> 0600 .env
npm run doctor                                        # Validate config (pass/warn/fail)
node src/cli.ts doctor --compare https://origin.com/  # Diff origin vs decoy headers safely
node src/cli.ts paths --seed <seed> --org acme        # Preview current polymorphic catalog
node src/cli.ts mint-canary --type mcp --label dev --origin https://origin.com
node src/cli.ts test-alert --format slack             # Preview or send test alert
npm run verify                                        # Run all 512 tests + V8 coverage + CLI smoke
npm run verify:workerd                                # End-to-end suite on real workerd (wrangler dev --local)
node scripts/soak-report.ts https://your-host.example # Summarize a live deployment's stats
```

### Common Troubleshooting
- **Cloudflare Workers dashboard shows only partial traffic:** Without `TARPIT_DO`, `/_tarpit/dashboard` and pull feeds read the answering isolate's in-memory buffer. Bind the optional `TokenMireStateDO` Durable Object (`TARPIT_DO`, see [Installation Guide](./INSTALLATION.md)) for durable global aggregation (`X-TokenMire-State: global`), and/or configure `ALERT_WEBHOOK_URL` and `SIEM_PUSH_URL` for global push delivery.
- **`npm run doctor` warns about `BASE_TTFB_MS` in `stealth` mode:** Explicitly set timing variables override the `stealth` preset. Remove `BASE_TTFB_MS`, `DRIP_DELAY_MS`, and `DRIP_CHUNKS` from `.env` or `wrangler.toml` when using `TARPIT_MODE=stealth`.
- **`kubectl` or `aws s3` gets `401` / `403`:** Confirm `TARPIT_SEED` is identical across all isolates (never ephemeral), and for S3 verify the client clock is within 15 minutes of UTC.

---

## Operational Rollout & Proof Runbook

Automated tests and local `workerd` verify protocol correctness, write-amplification bounds (`npm run bench:do -- --assert`), retry/timeout logic, and stealth-404 parity. Before widening a deployment to inline production traffic or automated WAF blocking, run this phased operator checklist:

1. **Days 1 to 7 (Standalone Sensor):** Deploy on a dedicated custom hostname (leave `UPSTREAM_ORIGIN` unset, `TARPIT_MODE=stealth`, `REQUIRE_PERSISTENT_SEED=true`, `AUTH_GATE_MODE=strict`, and leave `EPOCH_REFRESH_COOLDOWN_MIN` unset on Workers). Run `node scripts/soak-report.ts https://your-sensor.example` daily and reconcile Durable Object totals against Cloudflare Workers Logs and billing usage.
2. **Week 2 (Live SIEM Tenant Verification):** Enable `SIEM_PUSH_URL` in one format (`ocsf`, `ecs`, or `cef`) pointing to a non-production index in Splunk, Microsoft Sentinel, or Elastic. Confirm field parsing and trigger one planted canary (`mint-canary`) plus one BYO honey key to confirm end-to-end alerting.
3. **Week 3 (IOC Feed in Log-Only Mode):** Subscribe your WAF to `/_tarpit/siem/ioc?min_severity=critical&canary_only=true&ttl_sec=3600` in log-only mode for 7 days to verify zero false positives on shared NAT/CGNAT traffic before enforcing blocks.
4. **Week 4+ (Optional Inline Pilot):** Only after confirming clean logs, stable DO/KV billing, and WebSocket/`UPSTREAM_TIMEOUT_MS` behavior on a staging route, pilot `UPSTREAM_ORIGIN` on one low-risk app with a rehearsed kill switch (remove the Worker route).

