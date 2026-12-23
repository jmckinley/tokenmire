# TokenMire Launch Posts

Copy-paste drafts for Hacker News, Reddit, LinkedIn, and X.

---

## 1. Hacker News (`Show HN`)

**Title:** `Show HN: TokenMire - Polymorphic edge tarpit for AI hacking agents`

**URL:** `https://github.com/jmckinley/tokenmire`

**First Comment:**

> Hey HN,
>
> I put together TokenMire, a small MIT-licensed passive tarpit with zero runtime dependencies. It runs on Cloudflare Workers (35 KB gzipped), Node/Express, or Docker.
>
> The idea came from watching autonomous offensive tools like ARTEX and its forks run recon. Unlike older scanners that hit a fixed wordlist and move on, these agents read responses, parse API specs, extract credentials from leaked configs, and follow links on their own. Every hop costs the attacker real LLM tokens and wall-clock time.
>
> Classic honeypots break down pretty quickly against that because the paths and templates are hardcoded. Once someone adds your paths to a skip-list, the honeypot is dead. So I tried a few different things here:
>
> - Everything is derived from a per-deployment seed (128-bit PRNG), rotates every 24 hours, and bumps an epoch after critical hits while keeping the old window alive so active sessions don't suddenly hit 404s.
> - Follow-up links use four different stateless URL shapes (REST IDs, signed query cursors, nested org paths, underscore routes) so a single regex won't filter them out, and any edge isolate can verify them without a database.
> - Payloads are built to pass automated parsers instead of failing basic checks: decodable Base64URL JWTs with valid signature lengths per alg, Base32 AWS AKIA keys, bcrypt hashes, real gzip streams for `.sql.gz` and `.json.gz`, OpenSSH/TLS PEMs, kubeconfigs, `terraform.tfstate`, `.git/config`, `.npmrc`, and fake admin recovery codes wired to decoy login forms. No custom `X-*` tarpit headers, and bad HTTP methods return 405/400.
> - It keeps an in-memory LRU of issued fake tokens and escalates to critical if an agent replays one later, even after rotating IPs. Exports CEF, ECS, OCSF v1.3, STIX 2.1, NDJSON, CloudTrail canary queries, and a plain-text WAF IP list, plus Slack/Discord/PagerDuty webhooks.
> - Optional LLM synthesis is off by default, but you can point it at Gemini Flash-Lite, OpenAI, or local Ollama behind a cache and hourly call cap if you want domain-specific decoys.
>
> Strictly passive (no hack-back), MIT licensed, provided as-is.
>
> Code: https://github.com/jmckinley/tokenmire
> Overview page: https://jmckinley.github.io/tokenmire/
>
> Mostly looking for critique from red-teamers and blue-teamers here. What tells would make you spot this immediately? Also curious which state backend people would actually use at the edge (Cloudflare KV, Durable Objects, or Redis).

---

## 2. Reddit (`r/netsec` / `r/blueteamsec`)

**Title:** `I built an open-source polymorphic tarpit to burn autonomous AI scanners' token budgets (ARTEX, etc.)`

**Body:**

> Over the past few months autonomous pentest agents like ARTEX have made web recon a lot noisier. They don't just spray static paths; they read what comes back, pull credentials out of configs or tfstate files, and chain requests without a human watching.
>
> I wanted to see what happens if you flip that behavior against them using a passive edge tarpit, so I built TokenMire and open-sourced it under MIT. Zero runtime dependencies, runs as a Cloudflare Worker (35 KB gzipped), Node/Express middleware, or Docker container.
>
> Early on I red-teamed my own prototype and found a bunch of dead giveaways: static URLs, broken Base64 in fake JWTs, `.sql.gz` files returning plain text, `.yaml` routes returning JSON, and inconsistent pagination counts. Fixing those shaped most of the design:
>
> - Decoy routes and fake assets are generated per deployment from a private seed, rotate every 24h, and refresh on a cooldown after a critical hit (with overlap so in-flight sessions stay hooked).
> - Breadcrumb links use 4 different stateless URL grammars so you can't skip them with one regex.
> - Content traps cover 7 categories: `.env`/YAML/TOML configs, fake admin portals, OpenAPI/GraphQL schemas, gzipped SQL/JSON dumps, debug endpoints, SSH/TLS PEMs, kubeconfigs, `terraform.tfstate`, `.git/config`, `.npmrc`, and seed admin passwords + MFA recovery codes.
> - Tracks issued fake keys and JWTs in an LRU and fires a critical alert if an agent replays one, even from a different IP. Also scores parallel worker bursts and captures Cloudflare JA4/ASN when behind CF.
> - Outputs Slack/Discord/PagerDuty alerts, a token-gated stealth dashboard (returns 404 when unauthenticated), and CEF, ECS, OCSF v1.3, STIX 2.1, NDJSON, CloudTrail canary watchlists, and WAF IP blocklists.
>
> Repo: https://github.com/jmckinley/tokenmire
> Docker: `ghcr.io/jmckinley/tokenmire:latest`
> Slide deck PDF: https://github.com/jmckinley/tokenmire/releases/latest/download/TokenMire-Deck.pdf
>
> Passive only, no hack-back, MIT licensed, as-is. If you do offensive work, I'd genuinely like to know what still gives this away so we can tighten it up.

---

## 3. LinkedIn

> Autonomous AI hacking tools like ARTEX changed the economics of web recon. Instead of dumb wordlist scans, they read responses, parse OpenAPI specs, hunt for `terraform.tfstate` or `.env` files, and chain follow-up requests on their own.
>
> The interesting flip side is that every response they parse costs them real LLM tokens and time.
>
> I spent the last few days building and open-sourcing TokenMire, a free MIT-licensed passive tarpit you can drop in front of a site on Cloudflare Workers (35 KB gzipped), Node/Express, or Docker with zero runtime dependencies: https://github.com/jmckinley/tokenmire
>
> Rather than serving static honeypot paths that get blocklisted in a day, each deployment generates its own rotating routes and synthetic traps from a private seed: decodable fake JWTs, Base32 AWS keys, SSH/TLS PEMs, kubeconfigs, `terraform.tfstate`, `.git/config`, gzipped SQL dumps, and decoy admin logins with fake MFA recovery codes.
>
> If an automated agent chases the links or replays one of those fake credentials (even from a new IP), TokenMire slows down the responses and pushes alerts to Slack, Discord, PagerDuty, or your SIEM (CEF, ECS, OCSF v1.3, STIX 2.1, and WAF IP lists).
>
> It's 100% passive, free, MIT licensed, and provided as-is. Overview deck is here if you want the quick walkthrough: https://github.com/jmckinley/tokenmire/releases/latest/download/TokenMire-Deck.pdf
>
> Would love feedback from security teams and red-teamers on what to improve next.

---

## 4. X / Twitter

**Option A (Single post):**

> Autonomous AI scanners like ARTEX read responses, parse configs, and chase links on their own. Every hop burns their LLM tokens.
>
> I open-sourced TokenMire (MIT, zero deps, 35 KB Cloudflare Worker / Node / Docker): a polymorphic passive tarpit that generates per-deployment decoy paths, valid-format fake JWTs/AWS/SSH/tfstate traps, slows down agents, and alerts your SIEM when a fake credential gets replayed.
>
> Code + 1-click deploy: https://github.com/jmckinley/tokenmire

**Option B (Short 3-post thread):**

> 1/ Autonomous hacking agents like ARTEX don't just spray static wordlists. They read `.env` and `terraform.tfstate` files, parse OpenAPI specs, and follow links automatically.
>
> That gives defenders a weird advantage: every fake file they parse burns their LLM tokens and stalls their run.
>
> So I built and open-sourced TokenMire (MIT, zero deps): https://github.com/jmckinley/tokenmire

> 2/ Static honeypots get skipped fast, so TokenMire generates per-deployment paths and synthetic traps from a private seed, rotates every 24h, and uses 4 stateless hop URL shapes.
>
> Fake assets pass automated parsers: decodable JWTs, Base32 AKIA keys, real gzipped SQL dumps, OpenSSH/TLS PEMs, kubeconfigs, `.git/config`, `.npmrc`, and decoy admin recovery codes.

> 3/ If an agent replays any issued fake key or JWT (even after rotating IPs), it fires a critical alert to Slack/Discord/PagerDuty and exports CEF, ECS, OCSF v1.3, STIX 2.1, CloudTrail watchlists, and a WAF IP blocklist.
>
> Runs on Cloudflare Workers (35 KB gzipped), Node/Express, or Docker. Passive only, MIT, as-is. Red-team critiques welcome.
