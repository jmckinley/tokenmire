# TokenMire Launch Posts

Draft posts for Hacker News, Reddit, and LinkedIn. Written plain and direct so they read like an actual engineer sharing a side project.

---

## 1. Hacker News (`Show HN`)

**Title:** `Show HN: TokenMire - Polymorphic edge tarpit for AI hacking agents`

**URL:** `https://github.com/jmckinley/tokenmire`

**Top Comment:**
> Hey HN, I put together TokenMire, a small MIT-licensed passive tarpit with zero runtime dependencies. It runs on Cloudflare Workers, Node/Express, or Docker and is aimed at slowing down autonomous offensive agents like ARTEX and its forks.
>
> Most static honeypots stop working pretty fast because their URLs, headers, and templates are hardcoded and easy to skip. A few things I tried to do differently here:
>
> - Per-deployment path and asset generation: decoy routes, fake domains, SQL table names, and login pages are derived from a private `TARPIT_SEED`, rotate on a 24h window, and bump an epoch after critical hits (with overlap so in-flight sessions don't suddenly 404).
> - Four stateless hop URL shapes (REST IDs, signed query cursors, nested org slugs, underscore routes) so follow-up links aren't trivial to filter with one regex, and any edge isolate can verify them without a DB.
> - Realistic fake payloads: decodable Base64URL JWTs, Base32 `AKIA` keys, valid bcrypt hashes, actual gzip streams for `.gz` paths, consistent pagination totals, and `405`/`400` responses for bad methods. No custom `X-*` tarpit headers.
> - Canary replay tracking: keeps an LRU of issued fake keys/JWTs and escalates to critical if an agent replays one later, even from a different IP. Also exports CEF, ECS, OCSF, STIX 2.1, NDJSON, CloudTrail canary watchlists, and a plain-text WAF IP list.
> - Optional LLM synthesis (off by default): if you want domain-specific decoys, you can wire up Gemini Flash-Lite, OpenAI, or local Ollama behind a cache and an hourly call cap.
>
> Strictly passive (no hack-back), MIT licensed, provided as-is. Code is here: https://github.com/jmckinley/tokenmire
>
> I'd love feedback from anyone doing blue-team or red-team work on what tells are still obvious or what edge adapters / state backends (Cloudflare KV, Durable Objects, Redis) would make it more useful.

---

## 2. Reddit (`r/netsec` / `r/blueteamsec`)

**Title:** `TokenMire: Open-source polymorphic tarpit and canary-replay detector for autonomous AI scanners (ARTEX, etc.)`

**Body:**
> I built an MIT-licensed passive tarpit called TokenMire (zero runtime deps, runs on Cloudflare Workers, Node/Express, or Docker) to slow down autonomous AI pentest agents like ARTEX and get cleaner signal in SIEMs.
>
> After auditing an initial prototype from an attacker's perspective, a bunch of obvious tells stood out: static paths, invalid base64 in fake JWTs, `.sql.gz` endpoints returning plain text, and custom `X-*` headers. To get past those:
>
> - Paths and fake asset names are generated per `TARPIT_SEED`, rotate every 24h, and refresh on a cooldown after critical hits (keeping the previous window/epoch valid for overlap).
> - Paginated follow-up links use 4 different stateless URL patterns so a single regex won't skip them.
> - Fake credentials match real formats (Base64URL JSON JWTs, Base32 `AKIA` keys, bcrypt hashes, real gzip streams).
> - Tracks issued fake keys/tokens in memory and flags a critical alert if a client replays one, even after rotating IPs. Also scores bursty parallel fan-out and logs Cloudflare JA4/ASN when available.
> - Ships with Slack/Discord/PagerDuty webhooks, a token-gated dashboard (returns 404 when unauthenticated), and pull/push feeds for CEF, ECS, OCSF, STIX 2.1, NDJSON, CloudTrail canary watchlists, and WAF IP blocklists.
>
> Repo: https://github.com/jmckinley/tokenmire  
> Container: `ghcr.io/jmckinley/tokenmire:latest`  
> Overview PDF: https://github.com/jmckinley/tokenmire/releases/latest/download/TokenMire-Deck.pdf
>
> Passive only, MIT licensed, as-is. Curious what red-teamers here would look for to spot it.

---

## 3. LinkedIn

> Automated offensive tools like ARTEX have made web recon much faster, chaining common misconfigurations without a human in the loop.
>
> I open-sourced a small MIT-licensed project called TokenMire for anyone who wants to experiment with passive deception against these agents: https://github.com/jmckinley/tokenmire
>
> Instead of static honeypot URLs that get added to a skip-list overnight, each deployment generates its own rotating decoy paths and synthetic assets (decodable fake JWTs, Base32 AWS keys, gzipped SQL dumps, paginated APIs) from a private seed. If an agent follows the links or replays a fake credential, TokenMire slows down the responses and alerts your team.
>
> It runs on Cloudflare Workers, Node/Express, or Docker with zero runtime dependencies, and outputs Slack/Discord/PagerDuty alerts plus CEF, ECS, OCSF, STIX 2.1, and WAF IP feeds. There's also an optional, budget-capped hook for Gemini, OpenAI, or local Ollama if you want custom decoys.
>
> Free, MIT licensed, provided as-is. Contributions, red-team critiques, and forks are welcome.
