# TokenMire (`tokenmire`)

> **Make AI hackers pay for your defense.**

[![CI](https://github.com/jmckinley/tokenmire/actions/workflows/ci.yml/badge.svg)](https://github.com/jmckinley/tokenmire/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](./LICENSE)
[![Provided AS-IS](https://img.shields.io/badge/Provided-AS--IS%20%7C%20No%20Warranty-64748b.svg)](./LICENSE)
[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/jmckinley/tokenmire)

A zero-dependency passive tarpit and deception utility built to slow down autonomous offensive AI agents (such as ARTEX, ScopeWeaver, AntiFox, and PentAGI), consume their LLM token budgets, and emit MITRE-enriched SIEM and alert telemetry.

**Documentation:** **[Installation Guide](./docs/INSTALLATION.md)** · **[User & Operator Guide](./docs/USER_GUIDE.md)** · **[Integration Recipes](./docs/SETUP.md)** · **[Overview & Comparison Deck](./docs/TokenMire-Overview-Deck.pdf)** · **[v1.5.1 Release](https://github.com/jmckinley/tokenmire/releases/tag/v1.5.1)** · **[Landing Page](https://jmckinley.github.io/tokenmire/)**

> **Disclaimer:** TokenMire is provided **"AS IS"** with **no warranty and no liability** (see [LICENSE](./LICENSE) and [Disclaimer](#disclaimer--limitation-of-liability) below). It is not legal or security advice and does not guarantee prevention or detection of any attack. Deploy only on infrastructure you own or are authorized to protect, at your own risk.

---

## Quickstart (Zero `npm install` Needed)

Requires **Node.js >= 22.18** (uses native TypeScript execution).

```bash
# 1. Interactive setup wizard (generates random TARPIT_SEED + DASHBOARD_TOKEN into .env)
npm run init

# 2. Validate your configuration
npm run doctor

# 3. Start TokenMire locally (auto-loads .env)
npm run dev
```

Open `http://localhost:8787/_tarpit/dashboard` (using your `DASHBOARD_TOKEN` from `.env`), then run `node scripts/demo-attack.ts http://localhost:8787` in another terminal to watch a simulated agent get trapped.

---

## What It Does

1. **Per-Deployment Polymorphic Paths & 4 Hop Grammars**
   * Derives decoy paths and synthetic asset names from your private `TARPIT_SEED` (plus optional `TARPIT_ORG_HINT`), rotates every 24 hours, and refreshes on a cooldown after critical hits while keeping the previous window/epoch valid for overlap.
   * Follow-up breadcrumbs use 4 stateless URL shapes (REST IDs, signed query cursors, nested org slugs, underscore routes) verifiable at the edge without a database.
2. **Syntactically Valid Content Traps (7 Categories)**
   * **Crypto, SSH & Cloud Keys:** OpenSSH v1 PEM (`id_ed25519`), PKCS#8 TLS `.key`, Kubernetes `.kube/config`, Base32 `[A-Z2-7]` AWS `AKIA` keys, and decodable Base64URL JSON JWTs (`alg`, `typ`, `sub`, `iss`, `exp`).
   * **Infra & CI/CD Secrets:** Terraform v4 `.tfstate` (RDS + IAM + S3), `.git/config` (`ghp_` tokens), `.npmrc` (`npm_` tokens), and `.env`/YAML/TOML/INI configs.
   * **Accounts, Dumps & Recovery:** Seed admin passwords and 8-digit MFA recovery codes linked to live decoy login portals, SQL/CSV/JSONL dumps (with real `.gz` streams), bcrypt hashes, OpenAPI/GraphQL schemas, and `405`/`400` responses for bad methods. No custom `X-*` tarpit headers.
3. **Optional AI Decoy Synthesis**
   * Off by default (`AI_PROVIDER=none`, $0 API cost). Optionally connect `gemini` (`gemini-2.5-flash-lite`) or `openai` (OpenAI, Groq, OpenRouter, or local Ollama) with caching and a strict `AI_MAX_CALLS_PER_HOUR` cap.
4. **Closed-Loop Canary Replay & Behavioral Signals**
   * Tracks issued fake AWS keys, JWT `jti`s, API secrets, and session cookies. Replaying any issued canary (even from a rotated IP) escalates immediately to `CRITICAL`.
   * Computes an `aiAgentScore` (0-100) from canary replays, labyrinth depth, parallel worker bursts (>= 3 hits in 2s), and fast inter-request cadence (<= 1s), and logs Cloudflare `JA4`/`JA3` and ASN when available.
5. **Escalating Alerts, Stealth Dashboard & 7 SIEM Feeds**
   * Formats **Slack Block Kit**, **Discord Embeds**, **PagerDuty Events v2**, and generic JSON (`medium` -> `high` -> `critical`, bypassing cooldowns on escalation).
   * Pull and push feeds: **CEF**, **ECS**, **OCSF v1.3** (AWS Security Lake), **STIX 2.1**, **NDJSON**, **Canary Watchlists** (CloudTrail KQL/Splunk queries), and **WAF IP Blocklists (IOC)**.
6. **AI Agent Lures (v2, on by default)**
   * **MCP server** (stateless Streamable HTTP, Bearer-gated, protocol revisions up to `2025-11-25`, 5-8 rotating bait tools), **OpenAI-compatible gateway** (`/v1/models` lists models; `/v1/chat/completions` answers `429 insufficient_quota` as plain JSON on canary keys and `401` on foreign/missing keys, no inference and no SSE), **AI config decoys** (`.mcp.json`, gateway YAML, `.env.ai`), and **OIDC discovery + JWKS** under a per-deployment issuer path. Decoy admin logins return ES256 tokens that verify against that JWKS.
   * The **GraphQL decoy** parses real queries (regex-free parser with hard budgets): it returns exactly the selected fields, paginated synthetic rows with canary keys, and introspection only when asked.
   * Fake OpenAI / Anthropic / Google AI / Hugging Face keys and the gateway key are derived from `TARPIT_SEED` + rotation window, so any isolate detects a replay with **zero KV writes**. Using one is `CRITICAL`; presenting an unknown key to the LLM lure is `HIGH` and only a masked hint is logged. Lure paths and keys do not change on an epoch refresh.
   * Everything is passive: no instructions to clients, no outbound calls, no third-party URLs.
7. **Infrastructure Lures, Honey Credentials & Planted Canaries (v1.2)**
   * **S3-compatible bucket** (MinIO-style, path-style) that verifies real AWS SigV4. Only a request signed with an issued HMAC `AKIA` pool key or your BYO honey AWS pair sees the bucket, so every such request is `CRITICAL`.
   * **Kubernetes API** advertised by the `.kube/config` decoy: `/version` is anonymous, discovery needs a credential, and listing or reading secrets is `CRITICAL`.
   * **Async export-job API** (seed-drawn path, never a bare `/jobs`): `POST` returns `202` with a signed, stateless `job_id`, and `GET <job_id>` walks queued, processing and completed (download link = labyrinth hop) before returning `410`. Valid polls are passive `medium` telemetry. Queued jobs (`high`) and forged-id probes (`medium`) are a severity floor, so bursty or known-agent traffic still escalates to `critical`.
   * **BYO honey credentials** (`HONEY_*` below): real but powerless keys you already monitor provider-side, embedded in matching decoys and detected on any route. Raw values never reach telemetry.
   * **Planted canaries:** `node src/cli.ts mint-canary --type <mcp|kubeconfig|webhook|s3|env> --label <name> --origin <https://...>` prints a file to plant outside TokenMire (repo, wiki, laptop). It never expires, and any request to its trigger URL is `CRITICAL`.
8. **MITRE ATT&CK & Engage Enrichment, IOC Filters (v1.2)**
   * Every event carries MITRE ATT&CK (Enterprise v16) techniques and MITRE Engage goals, exported in CEF (`cs4`), ECS (`threat.*`), OCSF and STIX 2.1 (attack-pattern objects related to each indicator).
   * The WAF IP blocklist `/_tarpit/siem/ioc` accepts `min_severity=medium|high|critical`, `canary_only=true|false|1|0` and `ttl_sec=1..604800` (case-insensitive). Any other value returns `400 {"error":"invalid_query_param","message":...}` instead of a wider feed.
   * `canary_only=true` lists canary-replayed sessions. A replay seen only in a query string can be planted cross-site (for example, a decoy URL in a public `<img>` tag), so pair automated blocking with credential-bearing replays or WAF rate-limits, and never expose decoy paths in public pages.

### Operating Modes & Edge Tuning

| Variable | Default | Effect |
|----------|---------|--------|
| `TARPIT_MODE` | `tarpit` | `stealth` (Silent Canary Mode) defaults `BASE_TTFB_MS=0`, `DRIP_DELAY_MS=0`, `DRIP_CHUNKS=1`, so decoys answer at wire speed with no `HEAD`/`GET` or `404`/`200` timing tell. Decoys, labyrinth hops, signed `_csrf`, canary replay detection, alerts and SIEM feeds all stay on. Explicitly set timing vars still win, so remove them from `.env` / `wrangler.toml` when switching (`npm run doctor` warns if they are left in). |
| `HEAD_MATCH_TTFB` | `false` | `true` makes decoy `HEAD` wait the same TTFB as `GET` (capped at 10 s, abortable, no body, identical `Content-Length`). Applies whenever the effective `BASE_TTFB_MS` is above 0 (so not in stealth mode unless you set latency explicitly); never applied to `401`s or warm-up hits below `THROTTLE_AFTER_HITS`. When on, `HEAD` also gets the same `429` as `GET` at the concurrency cap. |
| `MAX_KV_WRITES_PER_IP_PER_MIN` | `20` | Per-isolate, per-IP (IPv6: per /64) rate limit (0..1000) on canary writes to `TARPIT_KV`. It helps protect KV write volume from one client spamming logins; it is not a global or daily quota. Over-budget canaries are still tracked in memory on the isolate that issued them and are offered to KV again the next time they are served; `0` turns KV writes off and keeps reads. |
| `ENABLE_AI_LURES` | `true` | `false` removes the v2 lures (MCP, LLM gateway, AI config files, OIDC) and their breadcrumbs in `.env` / tfstate / OpenAPI decoys; login tokens go back to unsigned decoys. |
| `AUTH_GATE_MODE` | `permissive` | `strict` makes auth-gated labyrinth hops (and gated GraphQL) accept only credentials TokenMire can verify: its ES256 JWTs, stateless AI/gateway/MCP/HMAC-`AKIA` canaries, or registered session tokens. `permissive` accepts any plausibly shaped credential. |
| `AUTH_GATE_GRAPHQL` | `false` | `true` requires a credential before GraphQL queries, mutations or introspection run (unauthenticated POSTs get `401` `UNAUTHENTICATED`). `auto` gates when `AUTH_GATE_MODE=strict` or `TARPIT_MODE=stealth`. |
| `HONEY_AWS_ACCESS_KEY_ID` / `HONEY_AWS_SECRET_ACCESS_KEY` | unset | BYO honey AWS pair, embedded in `.env` / tfstate decoys and accepted by the S3 lure's SigV4 check. Set both. Use secrets, not plain vars. |
| `HONEY_GITHUB_TOKEN` | unset | BYO honey GitHub PAT, embedded in `.git/config` decoys. |
| `HONEY_OPENAI_API_KEY` / `HONEY_ANTHROPIC_API_KEY` | unset | BYO honey LLM keys, embedded in AI config decoys. Use of any `HONEY_*` value on any route is `CRITICAL`, and raw values are scrubbed from telemetry. |
| `ROOT_LURES` | `auto` | Controls the well-known root paths `/v1/models`, `/v1/chat/completions` and `/mcp` (never `/.well-known/*`). `auto` claims them only when TokenMire is standalone (Worker without `UPSTREAM_ORIGIN`, or `createTarpitServer`), so those fixed paths never shadow a real app behind it; `on` always claims them (only if your origin does not serve them); `off` never. Polymorphic lure paths are served in every mode, ahead of the origin like any other decoy path. Each one carries a seed-derived service, environment or org segment (for example `/api/v2/billing/mcp`, never a bare `/api/v1/mcp` or `/api/v1/ai`), so a collision with a real route is unlikely but not impossible: check the current catalog if your origin uses similar paths. |

---

## Deployment, Installation & User Guides

* **[Installation & Deployment Guide (`docs/INSTALLATION.md`)](./docs/INSTALLATION.md):** Step-by-step setup for Node.js/systemd, Cloudflare Workers (secrets, `TARPIT_KV`, standalone vs. `UPSTREAM_ORIGIN`), Express middleware, Docker Compose/Nginx, and a production hardening checklist.
* **[User & Operator Guide (`docs/USER_GUIDE.md`)](./docs/USER_GUIDE.md):** Operating profiles (tarpit vs. stealth vs. strict auth), decoy & lure surfaces (MCP, LLMJacking, S3 SigV4, Kubernetes API, async export jobs), BYO real honey credentials, `mint-canary` offline tripwires, MITRE ATT&CK/Engage telemetry, and troubleshooting.
* **[SIEM & Webhook Integration Recipes (`docs/SETUP.md`)](./docs/SETUP.md):** Copy-paste configs for Slack, Discord, PagerDuty, Splunk HEC, Microsoft Sentinel, AWS Security Lake (OCSF), Elastic, MISP/OpenCTI (STIX 2.1), CloudTrail Canary Watchlists, and Cloudflare WAF IP lists.

---

## CLI Commands

```bash
npm run init                                     # Interactive setup wizard -> writes 0600 .env
npm run doctor                                   # Preflight config validator (pass/warn/fail)
node src/cli.ts doctor --compare https://your-origin.example/   # Diff origin vs decoy response headers
node src/cli.ts mint-canary --type mcp --label ci-laptop --origin https://your-origin.example > .mcp.json
npm run dev                                      # Start local server (auto-loads .env)
npm run verify                                   # Full harness: 823 tests, 90% V8 coverage gate (currently 99.1%), CLI init/doctor
npm run test:coverage                            # Run the 823 tests with V8 coverage thresholds
npm run bench:do -- --assert                     # Deterministic DO/KV flood write-amplification benchmark
npm run verify:workerd                           # Run the Cloudflare adapter on real workerd (wrangler dev --local) and test it end to end
node src/cli.ts paths --seed <seed> --org acme   # Preview polymorphic decoy catalog
node src/cli.ts test-alert --format slack        # Preview or send a test alert (--webhook <url> --send)
node scripts/demo-attack.ts http://localhost:8787 # Simulate an automated agent loop
node scripts/soak-report.ts https://your-host.example # One-shot summary of a live deployment's /_tarpit/api/stats
```

`npm run verify:workerd` needs `npx wrangler` and `curl` on your PATH. It starts the Worker locally with a KV namespace and a SQLite-backed `TokenMireStateDO`, so it catches runtime differences that the Node test suite cannot. `scripts/soak-report.ts` reads `DASHBOARD_TOKEN` from the environment (or `--token`), sends it only as a Bearer header, and prints top IPs, severities, canary replays and MITRE techniques. Add `--json` for machine-readable output.

## Contributing, Decks & Videos
* **Want to contribute?** See [CONTRIBUTING.md](./CONTRIBUTING.md) for the codebase map and enhancement ideas (Vercel/Fastly adapters, Durable Object centralized dashboard, CrowdSec feeds).
* **Product Overview & Competitive Comparison Deck (8 Slides, PDF):** [TokenMire-Overview-Deck.pdf](https://github.com/jmckinley/tokenmire/releases/download/v1.5.0/TokenMire-Overview-Deck.pdf) ([local copy](./docs/TokenMire-Overview-Deck.pdf))
* **Product Overview + 5 Live Attacks Video (v1.5.0, 7m12s, 1080p):** [TokenMire-Overview-and-Demo.mp4](https://github.com/jmckinley/tokenmire/releases/download/v1.5.0/TokenMire-Overview-and-Demo.mp4)
* **Live Attack Walkthrough Video (v1.5.0, 5 Scenarios, 1080p):** [TokenMire-Live-Demo.mp4](https://github.com/jmckinley/tokenmire/releases/download/v1.5.0/TokenMire-Live-Demo.mp4)
* **Red-Team Summary PDF (v1.2.0, 7 Rounds):** [TokenMire-RedTeam-Deck.pdf](https://github.com/jmckinley/tokenmire/releases/download/v1.2.0/TokenMire-RedTeam-Deck.pdf)
* **Live Attack Case Study PDF:** [TokenMire-Live-Attack-Deck.pdf](https://github.com/jmckinley/tokenmire/releases/download/v1.2.0/TokenMire-Live-Attack-Deck.pdf)
* **3-Min Red-Team Narrated Video:** [TokenMire-RedTeam-Deck.mp4](https://github.com/jmckinley/tokenmire/releases/download/v1.2.0/TokenMire-RedTeam-Deck.mp4)
* **Landing Page:** https://jmckinley.github.io/tokenmire/

---

## Disclaimer & Limitation of Liability

TokenMire is provided **"AS IS"**, without warranty of any kind, express or implied, including without limitation warranties of merchantability, fitness for a particular purpose, non-infringement, or security effectiveness. The authors and contributors assume **zero liability** for any direct, indirect, incidental, consequential, or other damages (including downtime, service disruption, data loss, false positives/negatives, third-party cloud or LLM API bills, or legal/regulatory claims) arising from the use or inability to use this software. You are solely responsible for reviewing the code, testing before production use, and complying with all applicable laws and agreements. See [LICENSE](./LICENSE) and [SECURITY.md](./SECURITY.md).
