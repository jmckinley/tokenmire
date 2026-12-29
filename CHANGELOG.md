# Changelog

All notable changes to **TokenMire** are documented in this file.

## [1.5.1] - 2026-12-29

### Added
- **Fail-closed production doctor profile (`doctor --prod` / `--profile prod`):** upgrades missing `REQUIRE_PERSISTENT_SEED`, permissive `AUTH_GATE_MODE`, `DASHBOARD_ALLOW_QUERY_TOKEN=true`, and Workers `EPOCH_REFRESH_COOLDOWN_MIN > 0` from warnings to hard failures (exit code `1`), and rejects near-miss flag spellings (`--prod=true`, unknown `--profile`) fail-closed (`src/core/doctor.ts`, `src/cli.ts`).
- **KV quota exhaustion & write failure visibility (`src/core/kv-canary-store.ts`):** tracks `writeFailureCount`, `quotaExhaustedCount`, `lastErrorAt`, sanitized `lastError`, and `degraded` state (5-minute transient window, 24-hour quota recovery window), emits rate-limited `console.warn` logs (max once per 60 seconds), supports fault-isolated `onKvWriteError` hooks, and exposes `kvHealth` on authenticated `/_tarpit/api/stats` responses whenever `TARPIT_KV` is bound.
- **Container supply-chain hardening (`.github/workflows/release.yml`):** builds the candidate container locally with release tags/labels, scans it with SHA-pinned Trivy (`exit-code: 1` on fixable `CRITICAL`), generates and uploads an SPDX SBOM artifact (`anchore/sbom-action`), pushes the verified image to GHCR, and publishes GitHub build provenance attestation (`actions/attest-build-provenance`).

## [1.5.0] - 2026-12-28

### Added
- **Runtime-neutral Edge & Vercel Edge Middleware adapter (`src/adapters/edge.ts`):** adds `createEdgeHandler` and `createVercelEdgeMiddleware` using pure Web Standard Fetch APIs (zero `node:*`, `Buffer`, or `process` dependencies) for Vercel Edge, Deno Deploy, Bun, and WinterCG runtimes, with `ctx.remoteAddress` support for direct-facing runtimes.
- **CrowdSec decision feed (`/_tarpit/siem/crowdsec`):** exposes active attacker IPs as CrowdSec-compatible ban decisions (`formatCrowdSecDecisions` in `src/core/siem.ts`) with fail-closed query parameter validation (`min_severity`, `canary_only`, `ttl_sec`) and global `TARPIT_DO` aggregation support.
- **Expanded live `workerd` verification (`scripts/verify-workerd.ts`, 13/13 checks):** adds Check #12 proving real SQLite `TokenMireStateDO` `alarm()` persistence across a hard `workerd` kill and restart, and Check #13 proving a live RFC 6455 WebSocket echo round-trip plus `UPSTREAM_TIMEOUT_MS` `504` handling through `UPSTREAM_ORIGIN`.
- **Adversarial test expansion (823 total tests):** expanded `tests/v1-5-edge-crowdsec.test.ts` to 59 tests covering Edge adapter proxy trust, hook fault isolation, strict IP validation, TTL boundary clamping, and WebSocket framing edge cases.

### Security & Hardening
- **`createEdgeHandler` proxy trust (`src/adapters/edge.ts`):** defaults to `TRUSTED_PROXY=none` so direct-facing runtimes (Deno, Bun, Fastly) cannot have `X-Forwarded-For` spoofed into ban feeds; `createVercelEdgeMiddleware` retains `xff` trust where Vercel overwrites the header.
- **Hook fault isolation (`src/adapters/edge.ts`):** isolates throwing `onEvent` and `waitUntil` callbacks so host hook errors cannot disable the decoy response or fail open to the real app.
- **Strict IP validation and deduplication on ban feeds (`src/core/siem.ts`):** both `/siem/crowdsec` and `/siem/ioc` now accept only valid IPv4/IPv6 addresses (`isValidIp`), deduplicate IPs, and clamp invalid direct-call TTLs to the default duration.

## [1.4.0] - 2026-12-26

### Added
- **Fail-closed persistent seed guard (`REQUIRE_PERSISTENT_SEED=true`):** refuses to fall back to an ephemeral seed when `TARPIT_SEED` is unset or a placeholder. Node exits with code `1`; Cloudflare Workers disables the decoy engine and passes through to `UPSTREAM_ORIGIN` (or returns `503` standalone) while logging once per isolate.
- **Workers config doctor (`doctor --target workers` / `doctor --wrangler [path]`):** inspects `wrangler.toml [vars]`, warns if `EPOCH_REFRESH_COOLDOWN_MIN > 0` on Workers, and treats omitted `[vars]` secrets as Wrangler secret reminders.
- **Inline proxy WebSocket support & upstream timeout (`UPSTREAM_TIMEOUT_MS`):** forwards `GET` requests with `Upgrade: websocket` (keeping `h2c` and `POST` upgrades stripped), enforces a 30-second default header-only timeout (`504 Gateway Timeout`, `502 Bad Gateway` on upstream errors), and propagates client disconnects.
- **Alarm-batched Durable Object persistence (`FLUSH_INTERVAL_MS = 2000`):** leading-edge write followed by 2-second `TokenMireStateDO.alarm()` batched flushing cuts DO storage writes by 98.8% under flood while keeping sparse traffic immediately durable and leaving evicted empty instances safe on alarm wake.
- **Bounded push retries & SIEM circuit breaker (`src/core/http-retry.ts`):** retries alert webhooks and SIEM push up to 2 times on `5xx`/`429`/timeout with fresh per-attempt signals (never retrying other `4xx`), plus consecutive-failure and in-flight burst suppression on `SiemPushForwarder`.
- **DO/KV flood benchmark (`npm run bench:do`):** deterministic write-amplification benchmark (`scripts/bench-do-flood.ts`, `--json`, `--assert`) gated in CI.
- **Supply-chain, container & strict dashboard auth hardening:** 40-char SHA-pinned GitHub Actions, read-only CI permissions, `.github/dependabot.yml`, digest-pinned `Dockerfile` base image + zero-dependency `src/healthcheck.ts` (`HEALTHCHECK` verified in `docker-smoke`), and `DASHBOARD_ALLOW_QUERY_TOKEN` (defaults to `false` under `AUTH_GATE_MODE=strict`, with stealth `POST <prefix>/dashboard` cookie login).

### Changed (Behavior Notes)
- `wrangler.toml` no longer sets `EPOCH_REFRESH_COOLDOWN_MIN = "120"`, and the Workers adapter defaults blank or non-numeric values to `0` to prevent per-isolate epoch drift.
- Under `AUTH_GATE_MODE=strict`, `?token=` query login is disabled by default (`DASHBOARD_ALLOW_QUERY_TOKEN=false`). Use `Authorization: Bearer` or `POST <prefix>/dashboard`, or set `DASHBOARD_ALLOW_QUERY_TOKEN=true` explicitly.
- Inline proxy requests to `UPSTREAM_ORIGIN` now enforce a 30-second response-header timeout by default (configurable via `UPSTREAM_TIMEOUT_MS`, 1000 to 120000 ms).
- Global Durable Object snapshots batch storage writes on a 2-second alarm interval under flood (worst-case hard-kill loss window is 2 seconds of the global aggregate; isolate logs and push SIEM are unaffected).

### Security & Hardening (Fable Review)
- Bounded and shape-validated `x-ja4` / `x-ja3-hash` / `cf-ipcountry` / `x-client-as-org` headers so oversized client headers cannot cause Durable Object `413` global-feed evasion (`src/core/signals.ts`).
- Capped per-event `canaryReplays` (16) and `method` (16 chars), added guaranteed-fit `serializeEventForIngest` slimming (`src/core/state-sync.ts`), raised DO normalizer canary string cap to 1024 for K8s SA tokens (`src/core/event-normalize.ts`), removed `Host`-header SSH key comment cache poisoning (`src/core/tarpit-engine.ts`), redacted webhook URLs in `test-alert --send` (`src/cli.ts`), escaped backslash path aliases (`src/adapters/node.ts`), stripped Unicode line breaks in CEF (`src/core/siem.ts`), tightened short honey masking (`src/core/honey-credentials.ts`), and added fail-open exception handling in `src/adapters/cloudflare.ts`.

## [1.3.1] - 2026-12-26

### Added
- **Expanded verification harness (707 tests, 98.9% line coverage):** added three independent QA suites (`tests/fable-comprehensive-suite.test.ts`, `tests/fable-install-setup.test.ts`, and `tests/fable-chaos-and-soak.test.ts`) covering full kill-chain flows, 38 forged JWT variants, honey-credential scrubbing across encodings, CLI/setup/Express/deployment configs, mid-stream TCP socket resets, 4,200-IP LRU memory bounds, 24-hour window rollover, and 1,781 parser fuzz inputs.
- **Real Docker container smoke job in CI (`docker-smoke`):** builds `Dockerfile`, verifies live `/robots.txt`, stealth `/_tarpit/dashboard` (`404`), and Bearer `/_tarpit/api/stats` (`200`), and asserts clean `docker stop` exit code `0`.
- **Product overview deck and 5-attack demo videos:** added the 8-slide [TokenMire-Overview-Deck.pdf](./docs/TokenMire-Overview-Deck.pdf) and uploaded the 1080p `TokenMire-Overview-and-Demo.mp4` (7m 12s) and `TokenMire-Live-Demo.mp4` walkthroughs to GitHub Releases.

### Fixed
- **Base64 honey-credential scrubbing (`src/core/honey-credentials.ts`):** base64 and base64url spellings of BYO honey credentials are now detected and scrubbed at all three byte alignments (including percent-encoded forms) across stats, pull feeds, SIEM push, and webhooks.
- **Cross-isolate Kubernetes JWT attribution (`src/core/tarpit-engine.ts`):** login JWTs replayed against the Kubernetes lure from a different isolate now record `jwt_token` canary replays consistently.
- **Repeated IOC query parameters (`src/core/siem.ts`):** duplicate `min_severity`, `canary_only`, or `ttl_sec` query parameters now fail closed with `400` instead of silently using the first value.
- **Client IP attribution on >16 KB POST bodies & abort log spam (`src/adapters/node.ts`):** captures `socket.remoteAddress` before reading the request body so oversized POSTs keep their real IP, and stops logging benign client mid-body resets.
- **CLI setup & alert hardening (`src/cli.ts`):** `init` now refuses to overwrite an existing `.env` with a live seed unless `--force` is passed, sanitizes newlines in free-text flags, quotes values containing `#`, and makes `test-alert --send` exit `1` on HTTP errors or unreachable webhooks.
- **Graceful Docker PID-1 shutdown (`src/server.ts`):** added `SIGTERM`/`SIGINT` handlers so `docker stop` exits `0` promptly instead of waiting for `SIGKILL`.
- **S3 lure parity (`src/core/s3-lure.ts`, `src/core/s3-listing.ts`):** SigV4 header parsing now rejects duplicate or unknown fields, and `max-keys=0` returns zero `<Contents>` entries like AWS S3.
- **CI determinism (`.github/workflows/ci.yml`, `scripts/verify-workerd.ts`):** pinned `wrangler@4.78.0` and tightened `verify-workerd` to poll specifically for the honey replay event and assert zero raw/percent-encoded/base64 leaks across stats, STIX, and IOC feeds.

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
  - **Synthetic AI/LLM Provider Canaries:** Stateless seed+window OpenAI (`sk-proj-...`), Anthropic (`sk-ant-api03-...`), Google AI (`AIzaSy...`), Hugging Face (`hf_...`), gateway, and MCP tokens. No added KV writes, and replays are detected across isolates.
  - **Query-Aware GraphQL Resolver:** Hand-written zero-regex parser with fragment-doubling defense, nested `__typename`, conflicting-alias `400` validation, and paginated synthetic rows + labyrinth `nextCursor`.
  - **Matching OIDC Discovery & ES256 JWKS:** Seed+window WebCrypto P-256 signing for admin-portal login JWTs (verified against served JWKS; zero private `d` leakage; polymorphic issuer path only so root `/.well-known/*` is never shadowed).
- **Edge State & Stealth Controls:** Optional `TARPIT_KV` SHA-256 canary persistence with IPv6 `/64` per-IP write budgeting (`MAX_KV_WRITES_PER_IP_PER_MIN`), `TARPIT_MODE=stealth` (Silent Canary Mode), `HEAD_MATCH_TTFB`, `THROTTLE_AFTER_HITS`, and `AUTH_GATE_LABYRINTH`.
- **Hardened Verification Suite:** Expanded to **271 passing tests** (`97.6%` line coverage, `98.0%` function coverage) across five rounds of live black-box red-teaming and independent adversarial reviews.

## [1.0.0] - 2026-12-21

### Added
- **Polymorphic Decoy Engine:** Per-deployment `TARPIT_SEED` + `TARPIT_ORG_HINT`, 24-hour time-window rotation, and cooldown-gated post-attack epoch refresh (`EPOCH_REFRESH_COOLDOWN_MIN`) with graceful previous-window/epoch overlap.
- **4 Polymorphic Labyrinth Hop Grammars:** Stateless edge-verifiable breadcrumbs (REST IDs, signed query cursors, nested org paths, underscore service routes) with monotonic pagination.
- **Cryptographically Valid Prized Fake Assets:** Real Base64URL JSON JWTs, Base32 `[A-Z2-7]` AWS `AKIA` keys, valid bcrypt hashes, true `.gz` gzip streams, strict HTTP method enforcement (`405`/`400`), and zero synthetic `X-*` headers.
- **Optional AI Decoy Synthesizer:** Zero-dependency `fetch()` adapter for Gemini (`gemini-2.5-flash-lite`) and OpenAI-compatible endpoints (OpenAI, Groq, OpenRouter, Ollama) with caching, hourly budget caps, and instant local fallback.
- **Closed-Loop Autonomous Agent Signals:** Cross-IP Canary Replay Detection, `aiAgentScore` (0-100) with parallel worker fan-out & machine-speed cadence tracking, and Cloudflare `JA4`/`JA3`/ASN clustering.
- **Escalating Alerts & 7 SIEM / Threat-Intel Feeds:** Slack Block Kit, Discord Embeds, PagerDuty Events v2, Stealth Live Dashboard (`/_tarpit/dashboard`), Push SIEM Forwarder, and pull feeds for **CEF**, **ECS**, **OCSF v1.3**, **STIX 2.1**, **NDJSON**, **Canary Watchlists** (CloudTrail KQL/Splunk), and **WAF IP Blocklists (IOC)**.
- **60-Second DX:** Interactive `tokenmire init` wizard, `tokenmire doctor` preflight validator, `.env.example`, hardened `docker-compose.yml`, Cloudflare Workers & Node/Express adapters, GitHub Actions CI/GHCR release workflows, and static landing page.
