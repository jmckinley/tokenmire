# TokenMire Launch Posts (Ready to Copy & Paste)

All posts are written in a factual, open-source, no-hype tone consistent with TokenMire's MIT AS-IS license.

---

## 1. Hacker News (`Show HN`)

**Title:** `Show HN: TokenMire – Open-source polymorphic edge tarpit to slow down AI hacking agents`

**URL:** `https://github.com/jmckinley/tokenmire`

**Top Comment:**
> Hi HN — I built **TokenMire**, a small, zero-dependency, MIT-licensed passive tarpit designed to slow down autonomous offensive AI frameworks (like ARTEX and its forks) and give lean security teams high-signal telemetry.
>
> Traditional static honeypots are easy to blocklist in a single PR because their URLs, headers, and templates are hardcoded. TokenMire takes a different approach:
>
> - **Per-deployment polymorphism + rotation:** Every deployment derives its decoy paths and synthetic named assets (domains, SQL tables, credentials, HTML portals) from a private `TARPIT_SEED` + 24h time window + cooldown-gated post-attack epoch refresh (with graceful overlap so in-flight sessions don't hit sudden 404s).
> - **4 stateless labyrinth hop grammars:** Follow-up breadcrumbs use 4 distinct URL shapes (REST IDs, signed query cursors, nested org slugs, underscore routes) verifiable across edge isolates without a database.
> - **Syntactically valid fake assets:** Base64URL JSON JWTs, Base32 `[A-Z2-7]` AWS `AKIA` keys, valid bcrypt hashes, true `.gz` gzip streams, monotonic pagination, and strict `405`/`400` method semantics—no bespoke `X-*` tarpit headers.
> - **Closed-loop canary replay & SIEM feeds:** Tracks issued fake keys/JWTs and escalates to `CRITICAL` if an automated agent replays one (even across rotated IPs), plus pull/push feeds for CEF, ECS, OCSF v1.3, STIX 2.1, NDJSON, Canary Watchlists, and WAF IP lists.
> - **Optional AI decoy synthesizer:** Off by default ($0 cost), or plug in Gemini Flash-Lite / OpenAI / local Ollama with caching and a strict hourly call cap.
>
> It's 100% passive (no hack-back), provided AS-IS under MIT, and runs on Cloudflare Workers, Node.js/Express, or Docker (`ghcr.io/jmckinley/tokenmire:latest`). Would love red-team critiques, evasion ideas, or PRs (especially Cloudflare KV/DO state, Vercel/Fastly adapters, and new decoy formats).

---

## 2. Reddit (`r/netsec` / `r/blueteamsec`)

**Title:** `TokenMire: Open-source polymorphic edge tarpit & canary-replay detector for autonomous AI hacking agents (ARTEX, etc.)`

**Body:**
> Released **TokenMire** (MIT, zero runtime dependencies) — a passive deception layer you can drop in front of a web app (Cloudflare Workers, Express/Node middleware, or Docker sidecar) to slow down autonomous AI pentest/hacking agents and alert your SOC.
>
> **Why we built it:**
> After red-teaming a basic honeypot from an ARTEX maintainer's perspective, we realized static paths, invalid Base64 JWTs, `.sql.gz` files serving plain text, and bespoke `X-*` headers get caught in 1–3 requests. TokenMire addresses those tells with:
> - Per-seed polymorphic decoy catalogs + 24h rotation + post-attack epoch refresh (with overlap)
> - 4 stateless labyrinth hop URL grammars (resists single-regex skip-lists)
> - Syntactically valid synthetic assets (real Base64URL JWTs, Base32 AWS `AKIA`, valid bcrypt, real gzip streams)
> - Closed-loop **Canary Replay Detection** (catches an agent replaying a fake JWT/AKIA even after rotating IPs) + parallel worker fan-out scoring + Cloudflare JA4/ASN capture
> - Built-in Slack/Discord/PagerDuty escalating alerts + 7 SIEM/TI feeds (CEF, ECS, OCSF, STIX 2.1, NDJSON, Canary Watchlists with CloudTrail KQL/Splunk queries, and WAF IOC lists)
>
> **Repo:** https://github.com/jmckinley/tokenmire  
> **Container:** `ghcr.io/jmckinley/tokenmire:latest`  
> **Overview Deck (PDF):** https://github.com/jmckinley/tokenmire/releases/latest/download/TokenMire-Deck.pdf
>
> Strictly passive (no counter-exploitation), MIT licensed, provided AS-IS. Feedback and PRs welcome—especially red-team findings on any tells we missed.

---

## 3. LinkedIn (Security / AppSec / DevOps Audience)

> Autonomous AI hacking frameworks like ARTEX have changed the economics of web reconnaissance—chaining mundane exposures at machine speed.
>
> I just open-sourced **TokenMire** (MIT license, zero dependencies) for blue teams and developers to fork, test, and enhance: https://github.com/jmckinley/tokenmire
>
> The idea is simple: instead of relying on static honeypots that get blocklisted in 24 hours, TokenMire generates a unique, rotating decoy surface per deployment—complete with syntactically valid fake assets, adaptive slow-drip latency, and stateless labyrinth hops that consume an automated agent's time and LLM token budget.
>
> What's included out of the box:
> - Cloudflare Workers, Node.js/Express middleware, and Docker Compose support
> - Closed-loop Canary Replay detection (flags when an agent actually parses and replays a fake credential)
> - Escalating Slack, Discord, and PagerDuty alerts
> - Native SIEM & threat-intel feeds: CEF, ECS, OCSF (AWS Security Lake), STIX 2.1, Canary Watchlists, and WAF IP blocklists
> - Optional, budget-capped AI decoy synthesis (Gemini / OpenAI / local Ollama)
>
> It's purely open source (MIT, provided AS-IS) and built to be extended by the community. Check out the repo or the 10-slide overview PDF in the v1.0.0 release, and feel free to open a PR or red-team it!
>
> #Cybersecurity #AppSec #BlueTeam #OpenSource #AISecurity #CloudflareWorkers
