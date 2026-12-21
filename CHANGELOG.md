# Changelog

All notable changes to **TokenMire** are documented in this file.

## [1.0.0] - 2026-12-21

### Added
- **Polymorphic Decoy Engine:** Per-deployment `TARPIT_SEED` + `TARPIT_ORG_HINT`, 24-hour time-window rotation, and cooldown-gated post-attack epoch refresh (`EPOCH_REFRESH_COOLDOWN_MIN`) with graceful previous-window/epoch overlap.
- **4 Polymorphic Labyrinth Hop Grammars:** Stateless edge-verifiable breadcrumbs (REST IDs, signed query cursors, nested org paths, underscore service routes) with monotonic pagination.
- **Cryptographically Valid Prized Fake Assets:** Real Base64URL JSON JWTs, Base32 `[A-Z2-7]` AWS `AKIA` keys, valid bcrypt hashes, true `.gz` gzip streams, strict HTTP method enforcement (`405`/`400`), and zero synthetic `X-*` headers.
- **Optional Nimble AI Decoy Synthesizer:** Zero-dependency `fetch()` adapter for Gemini (`gemini-2.5-flash-lite`) and OpenAI-compatible endpoints (OpenAI, Groq, OpenRouter, Ollama) with caching, hourly budget caps, and instant local fallback.
- **Closed-Loop Autonomous Agent Signals:** Cross-IP Canary Replay Detection, `aiAgentScore` (0–100) with parallel worker fan-out & machine-speed cadence tracking, and Cloudflare `JA4`/`JA3`/ASN clustering.
- **Escalating Alerts & 7 SIEM / Threat-Intel Feeds:** Slack Block Kit, Discord Embeds, PagerDuty Events v2, Stealth Live Dashboard (`/_tarpit/dashboard`), Push SIEM Forwarder, and pull feeds for **CEF**, **ECS**, **OCSF v1.3**, **STIX 2.1**, **NDJSON**, **Canary Watchlists** (CloudTrail KQL/Splunk), and **WAF IP Blocklists (IOC)**.
- **60-Second DX:** Interactive `tokenmire init` wizard, `tokenmire doctor` preflight validator, `.env.example`, hardened `docker-compose.yml`, Cloudflare Workers & Node/Express adapters, GitHub Actions CI/GHCR release workflows, and static landing page.
