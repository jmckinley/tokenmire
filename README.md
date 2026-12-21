# TokenMire (`tokenmire`)

> **Make AI hackers pay for your defense.**

[![CI](https://github.com/jmckinley/tokenmire/actions/workflows/ci.yml/badge.svg)](https://github.com/jmckinley/tokenmire/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](./LICENSE)
[![Provided AS-IS](https://img.shields.io/badge/Provided-AS--IS%20%7C%20No%20Warranty-64748b.svg)](./LICENSE)
[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/jmckinley/tokenmire)

A **nimble, zero-dependency passive tarpit & AI deception utility** built to slow down **ARTEX** and other autonomous offensive AI agents (ScopeWeaver, AntiFox, PentAGI, HexStrike), consume their LLM token budgets, and emit SIEM/alert telemetry.

> **Disclaimer:** TokenMire is provided **"AS IS"** with **no warranty and no liability** (see [LICENSE](./LICENSE) and [Disclaimer](#disclaimer--limitation-of-liability) below). It does not constitute legal or security advice and makes no guarantee of preventing or detecting any attack. Use strictly on infrastructure you own or are explicitly authorized to protect, at your own risk.

---

## 60-Second Quickstart (Zero `npm install` Needed)

Requires **Node.js >= 22.18** (uses native TypeScript execution).

```bash
# 1. Interactive setup wizard (generates random TARPIT_SEED + DASHBOARD_TOKEN into .env)
npm run init

# 2. Verify your configuration
npm run doctor

# 3. Start TokenMire locally (auto-loads .env)
npm run dev
```

Open the printed Stealth Dashboard URL (`http://localhost:8787/_tarpit/dashboard?token=...`), then `curl` any printed decoy path in another terminal to watch the trap fire live!

---

## Core Capabilities

1. **Per-Deployment Polymorphism & 4 Labyrinth Hop Grammars**
   * Every deployment derives unique decoy paths from a private `TARPIT_SEED` (+ optional `TARPIT_ORG_HINT` and 24-hour auto-rotation with graceful overlap)—near-zero overlap across companies.
   * Follow-up breadcrumbs use 4 distinct stateless URL shapes (REST IDs, signed query cursors, nested org slugs, underscore routes) so ARTEX cannot skip them with a single regex.
2. **Cryptographically Valid Randomized Prized Fake Assets**
   * Real Base64URL JSON JWTs (`alg`, `typ`, `sub`, `iss`, `exp`), strict Base32 `[A-Z2-7]` AWS `AKIA` keys, valid bcrypt hashes, true `.gz` gzip streams, monotonic pagination, strict `405`/`400` HTTP semantics, and zero synthetic `X-*` tarpit headers.
3. **Optional Nimble AI Decoy Synthesizer**
   * 100% optional (`AI_PROVIDER=none` by default = \$0 cost). Plug in `gemini` (`gemini-2.5-flash-lite`) or `openai` (OpenAI, Groq, OpenRouter, or self-hosted Ollama) with `AI_BUSINESS_CONTEXT`, caching, and `AI_MAX_CALLS_PER_HOUR` budget caps.
4. **Closed-Loop Autonomous Agent Signals**
   * **Canary Replay Detection:** Tracks every fake AWS key, JWT `jti`, API secret, and session cookie issued. If an attacker replays one (even from a rotated IP), escalates immediately to `CRITICAL`.
   * **AI Agent Score (0–100):** Combines canary replays, labyrinth depth, parallel worker fan-out ($\ge 3$ hits in 2s), and machine-speed cadence ($\le 1\text{s}$).
   * **JA4 / ASN Clustering:** Captures Cloudflare `JA4`/`JA3` and ASN to correlate campaigns across rotating proxy IPs.
5. **Escalating Alerts, Stealth Dashboard & 7 SIEM / Threat-Intel Feeds**
   * Auto-formatted **Slack Block Kit**, **Discord Embeds**, **PagerDuty Events v2**, or **SIEM JSON** (`medium` → `high` → `critical`, bypassing cooldowns on escalation).
   * Pull & Push feeds: **CEF**, **ECS**, **OCSF v1.3** (AWS Security Lake), **STIX 2.1**, **NDJSON**, **Canary Watchlists** (CloudTrail KQL/Splunk), and **WAF IP Blocklist (IOC)**.

---

## Deployment & Integration Guides

See **[docs/SETUP.md](./docs/SETUP.md)** for complete copy-paste guides covering:
* **Cloudflare Workers** (putting TokenMire in front of an existing app)
* **Express / Node.js Middleware** (zero body-drain on legitimate `POST` routes)
* **Docker Compose & Nginx Sidecar**
* **Slack, Discord & PagerDuty Alerting**
* **Splunk HEC, Microsoft Sentinel, AWS Security Lake (OCSF), Elastic, MISP/OpenCTI (STIX 2.1) & Cloudflare WAF Auto-Blocking**
* **Full Environment Variable Reference**

---

## CLI Commands

```bash
npm run init                                     # Interactive setup wizard -> writes 0600 .env
npm run doctor                                   # Preflight config validator (pass/warn/fail)
npm run dev                                      # Start local server (auto-loads .env)
npm test                                         # Run full 18+ test suite
node src/cli.ts paths --seed <seed> --org acme   # Preview polymorphic decoy catalog
node src/cli.ts test-alert --format slack        # Preview or send a test alert (--webhook <url> --send)
```

## Contributing & Pitch Deck
* **Want to enhance TokenMire?** See [CONTRIBUTING.md](./CONTRIBUTING.md) for the codebase map and high-impact enhancement ideas (new edge adapters, decoy formats, SIEM feeds, KV/Redis backends).
* **Overview PDF deck:** [docs/TokenMire-Deck.pdf](./docs/TokenMire-Deck.pdf) (editable source: [docs/tokenmire-deck.html](./docs/tokenmire-deck.html))

---

## Disclaimer & Limitation of Liability

TokenMire is provided **"AS IS"**, without warranty of any kind, express or implied, including without limitation warranties of merchantability, fitness for a particular purpose, non-infringement, or security effectiveness. The authors and contributors assume **zero liability** for any direct, indirect, incidental, consequential, or other damages—including downtime, service disruption, data loss, false positives/negatives, third-party cloud/LLM API bills, or legal/regulatory claims—arising from the use or inability to use this software. You are solely responsible for reviewing the code, testing before production use, and ensuring compliance with all applicable laws and agreements. See [LICENSE](./LICENSE) and [SECURITY.md](./SECURITY.md) for full terms.
