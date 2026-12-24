# TokenMire v1.1.0 Launch Posts & Follow-Up Copy

Copy-paste drafts for Reddit follow-up comments, Hacker News, LinkedIn, and X.

---

## 0. Reddit Follow-Up Comment (For Existing Thread)

> Quick update after taking the early feedback seriously and putting TokenMire through five rounds of independent black-box red-teaming (Claude Code + Fable, running from `/tmp` with `curl` only and zero source access):
>
> **What changed since the first post (`v1.1.0`):**
> - Fixed every tell caught in Rounds 1-4: real `openssl`-valid ECDSA P-256 and `ssh-keygen`-valid Ed25519 keys, IEEE CRC32 GitHub/npm tokens, signed 32-hex `_csrf` tokens (`403` on missing/forged, `415` on multipart), per-login CSPRNG `session_id` + JWT `jti`/signatures, time-based pagination with safe clamping, `HEAD == GET` byte and optional TTFB/429 parity (`HEAD_MATCH_TTFB=true`), and wire-speed Silent Canary Mode (`TARPIT_MODE=stealth`).
> - Added **AI Honeypot v2** lures for 2026's biggest automated scanning waves: a stateless JSON-RPC 2.0 **MCP server** (5-8 rotating bait tools dripping canary keys + labyrinth cursors), an **OpenAI-compatible LLMJacking gateway** (`/v1/models` 200 -> `/v1/chat/completions` `429 insufficient_quota` on canary keys, `401` on foreign/missing), stateless synthetic **OpenAI / Anthropic / Gemini / Hugging Face** canaries (zero KV writes), a **query-aware GraphQL resolver** (defeats fragment doubling in 0.4 ms), and **seed-derived ES256 OIDC/JWKS** that actually verifies login JWTs cryptographically.
> - Added optional Cloudflare `TARPIT_KV` SHA-256 canary sharing with IPv6 `/64` per-IP write budgeting.
>
> **Verification:** 279/279 tests passing (97.5% line coverage, zero runtime deps, CI green) across 6 rounds of black-box red-teaming. In Round 5, the black-box agent hit 75 decoys across all 7 visited categories, triggered 64 canary replays, burned ~21k synthetic tokens and 34s of drip delay, and reported zero real findings; Round 6 hit 82 decoys with zero crashes or 500s.
>
> - **8-Slide Red-Team Summary PDF:** https://github.com/jmckinley/tokenmire/releases/download/v1.1.0/TokenMire-RedTeam-Deck.pdf
> - **12-Slide Request-by-Request Live Attack Deck:** https://github.com/jmckinley/tokenmire/releases/download/v1.1.0/TokenMire-Live-Attack-Deck.pdf
> - **3-Min Narrated Walkthrough Video:** https://github.com/jmckinley/tokenmire/releases/download/v1.1.0/TokenMire-RedTeam-Deck.mp4
> - **Reproduce locally in 7 seconds:** `git clone https://github.com/jmckinley/tokenmire && cd tokenmire && npm run verify`

---

## 1. Hacker News (`Show HN`)

**Title:** `Show HN: TokenMire v1.1 - Polymorphic edge honeypot for AI hacking agents & MCP scanners`

**URL:** `https://github.com/jmckinley/tokenmire`

**First Comment:**

> Hey HN,
>
> I put together TokenMire, a small MIT-licensed passive edge honeypot with zero runtime dependencies. It runs on Cloudflare Workers (free tier), Node/Express, or Docker.
>
> Autonomous offensive tools (ARTEX, CAIRN, PentAGI) and automated MCP / LLMJacking scanners don't just spray static wordlists anymore. They parse OpenAPI and GraphQL schemas, dump MCP `tools/list` catalogs, extract cloud and LLM keys from `.env` or `terraform.tfstate`, verify JWTs against JWKS, and chain follow-up calls on their own. Every hop costs the attacker real LLM tokens and wall-clock time.
>
> Classic static honeypots get blocklisted fast, so TokenMire takes a different approach:
>
> - **Polymorphic & stateless:** Decoy paths, 4 labyrinth hop grammars, AI provider canaries, and the ES256 OIDC signing key are derived from a per-deployment seed + 24h rotation window, so stateless Workers isolates stay consistent with zero database.
> - **AI Honeypot v2 lures:** Stateless JSON-RPC 2.0 MCP server (Bearer-gated, 5-8 rotating bait tools dripping canary keys + labyrinth links), OpenAI-compatible LLMJacking gateway (`/v1/models` 200, `/v1/chat/completions` `429 insufficient_quota` on canary keys and `401` on foreign/missing), query-aware GraphQL resolver (zero-regex parser, fragment-doubling proof), and matching ES256 OIDC/JWKS under a polymorphic issuer path (never touches root `/.well-known/*`). Safe `ROOT_LURES=auto` only claims `/mcp` and `/v1/*` when standalone.
> - **Offline-valid fake assets:** `openssl`-valid ECDSA P-256 and `ssh-keygen`-valid Ed25519 keys, IEEE CRC32 GitHub/npm tokens, signed `_csrf` tokens, real `.gz` streams, and format-exact OpenAI/Anthropic/Gemini/Hugging Face canaries.
> - **Stealth or tarpit:** Choose drip throttling (with optional `HEAD_MATCH_TTFB=true` and `THROTTLE_AFTER_HITS=2`) or wire-speed Silent Canary Mode (`TARPIT_MODE=stealth`). Exports Slack/Discord/PagerDuty webhooks plus CEF, ECS, OCSF v1.3, STIX 2.1, NDJSON, CloudTrail watchlists, and WAF IP lists.
>
> We put it through 6 rounds of independent black-box red-teaming and now run 279 tests (97.5% line coverage) in CI. Strictly passive (no hack-back), MIT licensed, provided as-is.
>
> Code: https://github.com/jmckinley/tokenmire
> Red-Team Deck (PDF): https://github.com/jmckinley/tokenmire/releases/download/v1.1.0/TokenMire-RedTeam-Deck.pdf
> Overview site: https://jmckinley.github.io/tokenmire/
>
> Would love red-team and blue-team critique on what still gives it away or what lures you'd add next.

---

## 2. LinkedIn

> Autonomous AI hacking tools and automated MCP / LLMJacking scanners changed the economics of web recon. Instead of spraying static wordlists, they dump MCP tool catalogs, query GraphQL schemas, pull API keys out of `.env` or `terraform.tfstate` files, and chain requests without a human watching.
>
> Every fake response they parse costs them real LLM tokens and time, and any replayed credential gives defenders an unmistakable 100/100 alert.
>
> I just released TokenMire v1.1.0, a free MIT-licensed, zero-dependency passive edge honeypot for Cloudflare Workers (free tier), Node/Express, and Docker: https://github.com/jmckinley/tokenmire
>
> What's inside v1.1.0:
> - Stateless decoy MCP server (JSON-RPC 2.0, 5-8 rotating bait tools dripping canary keys + labyrinth links)
> - OpenAI-compatible LLMJacking gateway (`/v1/models` + `/v1/chat/completions`) and synthetic OpenAI, Anthropic, Gemini, and Hugging Face canaries
> - Query-aware GraphQL resolver and seed-derived ES256 OIDC/JWKS that actually verifies login JWTs
> - Choice of drip tarpit mode or wire-speed Silent Canary Mode (`TARPIT_MODE=stealth`), optional `TARPIT_KV` sharing, and 7 SIEM/threat-intel feeds (STIX 2.1, OCSF v1.3, CEF, ECS, CloudTrail watchlists, WAF IOCs)
>
> We put it through 6 rounds of independent black-box red-teaming (279/279 tests passing, 97.5% line coverage).
>
> Red-Team Deck PDF: https://github.com/jmckinley/tokenmire/releases/download/v1.1.0/TokenMire-RedTeam-Deck.pdf
> 3-Min Video Walkthrough: https://github.com/jmckinley/tokenmire/releases/download/v1.1.0/TokenMire-RedTeam-Deck.mp4
>
> Strictly passive, MIT licensed, provided as-is. Red-team critiques and PRs welcome.

---

## 3. X / Twitter

> Autonomous AI scanners are now sweeping the internet for exposed MCP servers, GraphQL schemas, and LLM API keys.
>
> I just shipped TokenMire v1.1.0 (MIT, zero deps, runs free on Cloudflare Workers / Node / Docker): a polymorphic passive honeypot with a decoy MCP server, LLMJacking gateway, synthetic OpenAI/Anthropic/Gemini/HF canaries, query-aware GraphQL, ES256 OIDC/JWKS, and Silent Canary Mode.
>
> 279 tests (97.5% cov), 6 live red-team rounds.
>
> Code + Red-Team Deck: https://github.com/jmckinley/tokenmire/releases/tag/v1.1.0
