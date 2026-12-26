# TokenMire v1.3.1 Launch Posts & Follow-Up Copy

Copy-paste drafts for Reddit follow-up comments, Hacker News, LinkedIn, and X.

---

## 0. Reddit Follow-Up Comment (For Existing Thread)

> Quick update after putting TokenMire through seven rounds of independent black-box red-teaming (Claude Code + Fable, running from `/tmp` with `curl` only and zero source access):
>
> **What changed in `v1.3.1`:**
> - **HMAC-SHA256 stateless canaries & non-rotating planted tripwires:** cross-isolate `AKIA` verification with zero KV writes, plus `node src/cli.ts mint-canary` for permanent offline webhook/MCP/kubeconfig/S3/env tripwires.
> - **Strict auth realism & BYO real honey credentials:** `AUTH_GATE_MODE=strict` (6/6 perfect in Round 7: rejects `Basic`, random Bearer, `alg:none`, and tampered ES256 JWTs), `AUTH_GATE_GRAPHQL`, and optional `HONEY_*` slots to embed your own zero-permission CloudTrail/GitHub/AI honey keys with masked telemetry.
> - **Real-client S3 SigV4, Kubernetes API & async export job lures:** MinIO/Ceph S3 lure with real WebCrypto AWS SigV4, RFC 1321 MD5 `ETag`, HTTP `Range` (`206`/`416`), and `?location` (verified with real `curl --aws-sigv4`); K8s API with `v2`/`v2beta1` Aggregated Discovery (verified with real `kubectl` 1.36); and HMAC-signed async export jobs.
> - **Native MITRE ATT&CK & MITRE Engage enrichment** across JSON, ECS, OCSF v1.3, CEF, and STIX 2.1, fail-closed `/_tarpit/siem/ioc` filters, and optional durable Cloudflare Durable Object (`TARPIT_DO`) global state.
>
> **Verification:** 707/707 tests passing (98.9% line coverage, 98.1% function coverage, zero runtime deps, real Cloudflare `workerd` + Docker smoke CI green) across 7 rounds of black-box red-teaming. In Round 7, the black-box agent hit 93 decoys, triggered 130 canary replays and 19 MITRE STIX attack patterns, burned ~16.6k tokens and 32.6s of delay, and found zero crashes, 500s, or auth bypasses.
>
> - **8-Slide Overview & Competitive Comparison PDF:** https://github.com/jmckinley/tokenmire/releases/download/v1.3.1/TokenMire-Overview-Deck.pdf
> - **Overview + 5 Live Attacks Video (7m 12s, 1080p):** https://github.com/jmckinley/tokenmire/releases/download/v1.3.1/TokenMire-Overview-and-Demo.mp4
> - **Standalone 5-Scenario Live Attack Video (3m 25s, 1080p):** https://github.com/jmckinley/tokenmire/releases/download/v1.3.1/TokenMire-Live-Demo.mp4
> - **Reproduce locally in 15 seconds:** `git clone https://github.com/jmckinley/tokenmire && cd tokenmire && npm run verify` (add `npm run verify:workerd` to run the same checks on real workerd)

---

## 1. Hacker News (`Show HN`)

**Title:** `Show HN: TokenMire v1.3 - Polymorphic edge honeypot for AI hacking agents, MCP, S3 & K8s`

**URL:** `https://github.com/jmckinley/tokenmire`

**First Comment:**

> Hey HN,
>
> I put together TokenMire, a small MIT-licensed passive edge honeypot with zero runtime dependencies. It runs on Cloudflare Workers (free tier), Node/Express, or Docker.
>
> Autonomous offensive tools (ARTEX, CAIRN, PentAGI) and automated MCP / LLMJacking scanners no longer spray static wordlists. They parse OpenAPI and GraphQL schemas, dump MCP `tools/list` catalogs, extract cloud and LLM keys from `.env` or `terraform.tfstate`, verify JWTs against JWKS, and chain follow-up calls on their own. Every hop costs the attacker real LLM tokens and wall-clock time.
>
> Classic static honeypots get blocklisted fast, so TokenMire takes a different approach:
>
> - **Polymorphic & stateless:** Decoy paths, 4 labyrinth hop grammars, AI provider canaries, and the ES256 OIDC signing key are derived from a per-deployment seed + 24h rotation window, so stateless Workers isolates stay consistent with zero database.
> - **AI Honeypot v2 lures:** Stateless JSON-RPC 2.0 MCP server (Bearer-gated, 5-8 rotating bait tools dripping canary keys + labyrinth links), OpenAI-compatible LLMJacking gateway (`/v1/models` 200, `/v1/chat/completions` `429 insufficient_quota` on canary keys and `401` on foreign/missing), query-aware GraphQL resolver (zero-regex parser, fragment-doubling proof), and matching ES256 OIDC/JWKS under a polymorphic issuer path (never touches root `/.well-known/*`). Safe `ROOT_LURES=auto` only claims `/mcp` and `/v1/*` when standalone.
> - **Offline-valid fake assets:** `openssl`-valid ECDSA P-256 and `ssh-keygen`-valid Ed25519 keys, IEEE CRC32 GitHub/npm tokens, signed `_csrf` tokens, real `.gz` streams, and format-exact OpenAI/Anthropic/Gemini/Hugging Face canaries.
> - **Stealth or tarpit:** Choose drip throttling (with optional `HEAD_MATCH_TTFB=true` and `THROTTLE_AFTER_HITS=2`) or wire-speed Silent Canary Mode (`TARPIT_MODE=stealth`). Exports Slack/Discord/PagerDuty webhooks plus CEF, ECS, OCSF v1.3, STIX 2.1, NDJSON, CloudTrail watchlists, and WAF IP lists.
>
> We put it through 7 rounds of independent black-box red-teaming and now run 707 tests (98.9% line coverage) in CI, including real `curl --aws-sigv4` and `kubectl` 1.36 interop tests, a Docker container smoke check, and an end-to-end run on workerd. Strictly passive (no hack-back), MIT licensed, provided as-is.
>
> Code: https://github.com/jmckinley/tokenmire
> Overview Deck (PDF): https://github.com/jmckinley/tokenmire/releases/download/v1.3.1/TokenMire-Overview-Deck.pdf
> Overview + 5 Live Attacks Video (1080p): https://github.com/jmckinley/tokenmire/releases/download/v1.3.1/TokenMire-Overview-and-Demo.mp4
> Overview site: https://jmckinley.github.io/tokenmire/
>
> I'd like red-team and blue-team feedback: what still gives it away, and what lures would you add next?

---

## 2. LinkedIn

> Autonomous AI hacking tools and automated MCP / LLMJacking scanners changed the economics of web recon. Instead of spraying static wordlists, they dump MCP tool catalogs, query GraphQL schemas, pull API keys out of `.env` or `terraform.tfstate` files, and chain requests without a human watching.
>
> Every fake response they parse costs them real LLM tokens and time, and any replayed credential gives defenders a high-confidence 100/100 alert.
>
> I just released TokenMire v1.3.1, a free MIT-licensed, zero-dependency passive edge honeypot for Cloudflare Workers (free tier), Node/Express, and Docker: https://github.com/jmckinley/tokenmire
>
> What's inside v1.3.1:
> - Stateless decoy MCP server (JSON-RPC 2.0, 5-8 rotating bait tools), OpenAI LLMJacking gateway, WebCrypto AWS SigV4 S3 lure (MD5 ETag + Range), Kubernetes API lure (`v2`/`v2beta1` aggregated discovery tested with real `kubectl` 1.36), and HMAC-signed async export jobs
> - HMAC-SHA256 stateless canaries, non-rotating `mint-canary` planted tripwires, and BYO real CloudTrail/GitHub/AI honey credentials
> - Strict cross-isolate auth (`AUTH_GATE_MODE=strict`), query-aware GraphQL, ES256 OIDC/JWKS, and optional durable Cloudflare Durable Object (`TARPIT_DO`) global state
> - Native MITRE ATT&CK & MITRE Engage enrichment across 7 SIEM feeds (STIX 2.1, OCSF v1.3, CEF, ECS, CloudTrail watchlists, filtered WAF IOCs)
>
> We put it through 7 rounds of independent black-box red-teaming and chaos testing (707/707 tests passing, 98.9% line coverage, real workerd and Docker CI).
>
> Overview Deck PDF: https://github.com/jmckinley/tokenmire/releases/download/v1.3.1/TokenMire-Overview-Deck.pdf
> Overview + 5 Live Attacks Video: https://github.com/jmckinley/tokenmire/releases/download/v1.3.1/TokenMire-Overview-and-Demo.mp4
>
> Strictly passive, MIT licensed, provided as-is. Red-team critiques and PRs welcome.

---

## 3. X / Twitter

> Autonomous AI scanners are now sweeping the internet for exposed MCP servers, GraphQL schemas, and LLM API keys.
>
> I just shipped TokenMire v1.3.1 (MIT, zero deps, runs free on Cloudflare Workers / Node / Docker): polymorphic passive honeypot with MCP, LLMJacking, S3 SigV4 (MD5/Range), K8s API (tested with kubectl 1.36), HMAC stateless canaries, BYO honey keys, durable DO state, and MITRE ATT&CK SIEM feeds.
>
> 707 tests (98.9% cov), real workerd + Docker CI, 7 live red-team rounds.
>
> Code + Release: https://github.com/jmckinley/tokenmire/releases/tag/v1.3.1
