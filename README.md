# TokenMire (`tokenmire`)

> **Make AI hackers pay for your defense.**

[![CI](https://github.com/jmckinley/tokenmire/actions/workflows/ci.yml/badge.svg)](https://github.com/jmckinley/tokenmire/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](./LICENSE)
[![Provided AS-IS](https://img.shields.io/badge/Provided-AS--IS%20%7C%20No%20Warranty-64748b.svg)](./LICENSE)
[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/jmckinley/tokenmire)

A zero-dependency passive tarpit and deception utility built to slow down autonomous offensive AI agents (such as ARTEX, ScopeWeaver, AntiFox, and PentAGI), consume their LLM token budgets, and emit SIEM and alert telemetry.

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

Open the printed dashboard URL (`http://localhost:8787/_tarpit/dashboard?token=...`), then run `node scripts/demo-attack.ts http://localhost:8787` in another terminal to watch a simulated agent get trapped.

---

## What It Does

1. **Per-Deployment Polymorphic Paths & 4 Hop Grammars**
   * Derives decoy paths and synthetic asset names from your private `TARPIT_SEED` (plus optional `TARPIT_ORG_HINT`), rotates every 24 hours, and refreshes on a cooldown after critical hits while keeping the previous window/epoch valid for overlap.
   * Follow-up breadcrumbs use 4 stateless URL shapes (REST IDs, signed query cursors, nested org slugs, underscore routes) verifiable at the edge without a database.
2. **Syntactically Valid Content Traps (7 Categories)**
   * **Crypto, SSH & Cloud Keys:** OpenSSH v1 PEM (`id_ed25519`), PKCS#8 TLS `.key`, Kubernetes `.kube/config`, Base32 `[A-Z2-7]` AWS `AKIA` keys, and decodable Base64URL JSON JWTs (`alg`, `typ`, `sub`, `iss`, `exp`).
   * **Infra & CI/CD Secrets:** Terraform v4 `.tfstate` (RDS + IAM + S3), `.git/config` (`ghp_` tokens), `.npmrc` (`npm_` tokens), and `.env`/YAML/TOML/INI configs.
   * **Accounts, Dumps & Recovery:** Seed admin passwords and 8-digit MFA recovery codes linked to live decoy login portals, SQL/CSV/JSONL dumps (with real `.gz` streams), bcrypt hashes, OpenAPI/GraphQL schemas, and `405`/`400` responses for bad methods—no bespoke `X-*` tarpit headers.
3. **Optional AI Decoy Synthesis**
   * Off by default (`AI_PROVIDER=none`, $0 API cost). Optionally connect `gemini` (`gemini-2.5-flash-lite`) or `openai` (OpenAI, Groq, OpenRouter, or local Ollama) with caching and a strict `AI_MAX_CALLS_PER_HOUR` cap.
4. **Closed-Loop Canary Replay & Behavioral Signals**
   * Tracks issued fake AWS keys, JWT `jti`s, API secrets, and session cookies. Replaying any issued canary (even from a rotated IP) escalates immediately to `CRITICAL`.
   * Computes an `aiAgentScore` (0-100) from canary replays, labyrinth depth, parallel worker bursts (>= 3 hits in 2s), and fast inter-request cadence (<= 1s), and logs Cloudflare `JA4`/`JA3` and ASN when available.
5. **Escalating Alerts, Stealth Dashboard & 7 SIEM Feeds**
   * Formats **Slack Block Kit**, **Discord Embeds**, **PagerDuty Events v2**, and generic JSON (`medium` -> `high` -> `critical`, bypassing cooldowns on escalation).
   * Pull and push feeds: **CEF**, **ECS**, **OCSF v1.3** (AWS Security Lake), **STIX 2.1**, **NDJSON**, **Canary Watchlists** (CloudTrail KQL/Splunk queries), and **WAF IP Blocklists (IOC)**.

---

## Deployment & Integration Guides

See **[docs/SETUP.md](./docs/SETUP.md)** for copy-paste guides covering:
* Cloudflare Workers (in front of an existing site — note: in-memory session/canary/telemetry state is per-isolate on Workers; push webhooks and push SIEM work globally, while pull dashboard/canary feeds reflect the hit isolate; Durable Objects/KV backing is tracked in [CONTRIBUTING.md](./CONTRIBUTING.md))
* Express / Node.js middleware (skips non-decoy routes before touching request bodies)
* Docker Compose & Nginx sidecar (`ghcr.io/jmckinley/tokenmire:latest`)
* Slack, Discord, and PagerDuty webhooks
* Splunk HEC, Microsoft Sentinel, AWS Security Lake (OCSF), Elastic, MISP/OpenCTI (STIX 2.1), CloudTrail Canary Watchlists, and Cloudflare WAF IP lists

---

## CLI Commands

```bash
npm run init                                     # Interactive setup wizard -> writes 0600 .env
npm run doctor                                   # Preflight config validator (pass/warn/fail)
npm run dev                                      # Start local server (auto-loads .env)
npm run verify                                   # Full verification harness (49 tests, >=90% V8 coverage, CLI init/doctor)
npm run test:coverage                            # Run 49 tests with V8 coverage thresholds
node src/cli.ts paths --seed <seed> --org acme   # Preview polymorphic decoy catalog
node src/cli.ts test-alert --format slack        # Preview or send a test alert (--webhook <url> --send)
node scripts/demo-attack.ts http://localhost:8787 # Simulate an automated agent loop
```

## Contributing & Overview Deck
* **Want to contribute?** See [CONTRIBUTING.md](./CONTRIBUTING.md) for the codebase map and enhancement ideas (Vercel/Fastly adapters, Cloudflare KV/DO state, Terraform/K8s decoys, CrowdSec feeds).
* **Overview PDF:** [docs/TokenMire-Deck.pdf](./docs/TokenMire-Deck.pdf) (source: [docs/tokenmire-deck.html](./docs/tokenmire-deck.html))
* **Landing Page:** https://jmckinley.github.io/tokenmire/

---

## Disclaimer & Limitation of Liability

TokenMire is provided **"AS IS"**, without warranty of any kind, express or implied, including without limitation warranties of merchantability, fitness for a particular purpose, non-infringement, or security effectiveness. The authors and contributors assume **zero liability** for any direct, indirect, incidental, consequential, or other damages (including downtime, service disruption, data loss, false positives/negatives, third-party cloud or LLM API bills, or legal/regulatory claims) arising from the use or inability to use this software. You are solely responsible for reviewing the code, testing before production use, and complying with all applicable laws and agreements. See [LICENSE](./LICENSE) and [SECURITY.md](./SECURITY.md).
