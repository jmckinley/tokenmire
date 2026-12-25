# Changelog

All notable changes to **TokenMire** are documented in this file.

## [1.3.0] - 2026-12-25

### Added
- **Global state via Durable Object (`TARPIT_DO`, class `TokenMireStateDO`):** every isolate forwards honey-scrubbed events to one Durable Object, so `/api/stats` and the pull SIEM / IOC feeds report global sessions and totals (`X-TokenMire-State: global` or `local`). The aggregate (totals, sessions, last 1,000 events) is persisted to Durable Object storage under `tm:state:v1` and rehydrated on cold start, so eviction or a deploy no longer empties the feeds. All Durable Object and storage calls fail open.
- **Kubernetes aggregated discovery:** `/api` and `/apis` answer `apidiscovery.k8s.io/v2` to kubectl 1.30+ and `v2beta1` to clients that only accept v2beta1 (kubectl 1.26 to 1.29). The advertised server version is now 1.30 or later.
- **S3 lure realism:** MD5 ETags, `Range` requests (206 / 416), `ListObjectsV2` paging, `delimiter` and `max-keys`.

### Fixed (final review)
- The push circuit breaker's half-open state allows exactly one probe at a time.
- Ingested events with an invalid `ip` are stored as `unknown`, so they cannot inject lines into the IOC blocklist.
- `PRODUCT_VERSION` (CEF and OCSF) and `package.json` report `1.3.0`.

## [1.2.0] - 2026-12-24

### Added
- **HMAC canaries & strict auth gate:** stateless HMAC-derived AWS `AKIA` pool keys verifiable on any isolate with zero KV. `AUTH_GATE_MODE=strict` accepts only credentials TokenMire can verify; `AUTH_GATE_GRAPHQL` (`auto`/`true`/`false`) gates GraphQL behind a credential.
- **BYO honey credentials:** `HONEY_AWS_ACCESS_KEY_ID` + `HONEY_AWS_SECRET_ACCESS_KEY`, `HONEY_GITHUB_TOKEN`, `HONEY_OPENAI_API_KEY`, `HONEY_ANTHROPIC_API_KEY` are embedded in matching decoys and detected on any route. Raw values are scrubbed from telemetry.
- **Planted canaries:** `tokenmire mint-canary --type <mcp|kubeconfig|webhook|s3|env>` mints never-expiring, HMAC-tagged files to plant in repos, wikis or laptops. Any request to their trigger URL is `CRITICAL`.
- **Infrastructure lures:** a SigV4-verified S3-compatible bucket, a kube-apiserver behind the `.kube/config` decoy, and a stateless async export-job API (`POST` queues, `GET <job_id>` polls queued, then processing, then completed, then `410`).
- **MITRE ATT&CK (v16) + MITRE Engage enrichment** on every event, carried in CEF, ECS, OCSF and STIX 2.1 (attack-pattern SDOs and relationships).
- **IOC feed filters:** `/_tarpit/siem/ioc?min_severity=&canary_only=&ttl_sec=`.
- **`doctor --compare <url>`:** diffs your origin's response headers against a decoy's so mirrored headers match.

### Fixed (pre-release review)
- Job-lure severity is now a floor, not a pin. Bursty or known-agent `POST`s and forged-id probes escalate to `critical` like any other lure. Valid polls stay passive `medium`, and expired (`410`) ids are no longer treated as passive polls.
- Job ids carry a fresh random nonce, so two jobs queued in the same second never share an id.
- The IOC feed fails closed. Unrecognised `min_severity`, `canary_only` or `ttl_sec` values return `400 {"error":"invalid_query_param"}` instead of the widest feed. `ttl_sec` is capped at 604800 (7 days).

## [1.1.0] - 2026-12-23

### Added
- **AI Honeypot v2 Lures (`ENABLE_AI_LURES`, `ROOT_LURES`):**
  - **Stateless Decoy MCP Server:** JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`, up to `2025-11-25`) with Bearer auth gating, 8 adaptive tenant-flavored bait tools dripping synthetic credentials + labyrinth cursors, and strict `401`/`405`/`406`/`415`/`400` validation.
  - **OpenAI-Compatible LLMJacking Lure:** `/v1/models` (`200` on canary key) and `/v1/chat/completions` (`429 insufficient_quota` on both streaming and non-streaming requests, `401` on foreign keys with masked logging).
  - **Synthetic AI/LLM Provider Canaries:** Stateless seed+window OpenAI (`sk-proj-...`), Anthropic (`sk-ant-api03-...`), Google AI (`AIzaSy...`), Hugging Face (`hf_...`), gateway, and MCP tokens—zero added KV writes and cross-isolate replay detection.
  - **Query-Aware GraphQL Resolver:** Hand-written zero-regex parser with fragment-doubling defense, nested `__typename`, conflicting-alias `400` validation, and paginated synthetic rows + labyrinth `nextCursor`.
  - **Matching OIDC Discovery & ES256 JWKS:** Seed+window WebCrypto P-256 signing for admin-portal login JWTs (verified against served JWKS; zero private `d` leakage; polymorphic issuer path only so root `/.well-known/*` is never shadowed).
- **Edge State & Stealth Controls:** Optional `TARPIT_KV` SHA-256 canary persistence with IPv6 `/64` per-IP write budgeting (`MAX_KV_WRITES_PER_IP_PER_MIN`), `TARPIT_MODE=stealth` (Silent Canary Mode), `HEAD_MATCH_TTFB`, `THROTTLE_AFTER_HITS`, and `AUTH_GATE_LABYRINTH`.
- **Hardened Verification Suite:** Expanded to **271 passing tests** (`97.6%` line coverage, `98.0%` function coverage) across five rounds of live black-box red-teaming and independent adversarial reviews.

## [1.0.0] - 2026-12-21

### Added
- **Polymorphic Decoy Engine:** Per-deployment `TARPIT_SEED` + `TARPIT_ORG_HINT`, 24-hour time-window rotation, and cooldown-gated post-attack epoch refresh (`EPOCH_REFRESH_COOLDOWN_MIN`) with graceful previous-window/epoch overlap.
- **4 Polymorphic Labyrinth Hop Grammars:** Stateless edge-verifiable breadcrumbs (REST IDs, signed query cursors, nested org paths, underscore service routes) with monotonic pagination.
- **Cryptographically Valid Prized Fake Assets:** Real Base64URL JSON JWTs, Base32 `[A-Z2-7]` AWS `AKIA` keys, valid bcrypt hashes, true `.gz` gzip streams, strict HTTP method enforcement (`405`/`400`), and zero synthetic `X-*` headers.
- **Optional Nimble AI Decoy Synthesizer:** Zero-dependency `fetch()` adapter for Gemini (`gemini-2.5-flash-lite`) and OpenAI-compatible endpoints (OpenAI, Groq, OpenRouter, Ollama) with caching, hourly budget caps, and instant local fallback.
- **Closed-Loop Autonomous Agent Signals:** Cross-IP Canary Replay Detection, `aiAgentScore` (0–100) with parallel worker fan-out & machine-speed cadence tracking, and Cloudflare `JA4`/`JA3`/ASN clustering.
- **Escalating Alerts & 7 SIEM / Threat-Intel Feeds:** Slack Block Kit, Discord Embeds, PagerDuty Events v2, Stealth Live Dashboard (`/_tarpit/dashboard`), Push SIEM Forwarder, and pull feeds for **CEF**, **ECS**, **OCSF v1.3**, **STIX 2.1**, **NDJSON**, **Canary Watchlists** (CloudTrail KQL/Splunk), and **WAF IP Blocklists (IOC)**.
- **60-Second DX:** Interactive `tokenmire init` wizard, `tokenmire doctor` preflight validator, `.env.example`, hardened `docker-compose.yml`, Cloudflare Workers & Node/Express adapters, GitHub Actions CI/GHCR release workflows, and static landing page.
