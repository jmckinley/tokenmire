# TokenMire Independent Red-Team & Hardening Report

**Date:** December 23, 2026  
**Red-Team / Independent Reviewer:** Claude Code (`2.1.337`)  
**Target:** TokenMire (`v1.0.0`, zero-dependency passive edge tarpit)  
**Methodology:** Three-stage independent adversarial verification:
1. Full white-box source audit (`src/core/`, `src/adapters/`, `src/cli.ts`, `Dockerfile`, `wrangler.toml`)
2. Independent 26-test adversarial harness (`tests/claude-independent-review.test.ts`) written without modifying `src/`
3. Live black-box red-team attack against a running TokenMire server (`http://127.0.0.1:18799`) from `/tmp` with zero source-code access (`curl` + offline JWT/JSON inspection only)

---

## Executive Scorecard

| Metric | Before Hardening | After Hardening |
| :--- | :---: | :---: |
| **Total Automated Tests Passing** | 49 / 49 | **75 / 75** (including all 26 Claude Code adversarial tests) |
| **V8 Line / Branch / Function Coverage** | 95.36% / 87.54% / 96.68% | **96.11% / 89.10% / 96.22%** |
| **Offline `openssl pkey -pubout` Check** | Failed (DER length mismatch) | **PASS** (real WebCrypto ECDSA P-256 PKCS#8 key) |
| **Offline `ssh-keygen -y` Check** | Failed (invalid format) | **PASS** (real WebCrypto OpenSSH v1 Ed25519 key) |
| **GitHub / npm Token CRC32 Checksum** | Unchecksummed random | **PASS** (real Base62 IEEE CRC32 6-char suffix) |
| **Bcrypt & JWT Canonical Encoding** | Non-canonical tail bits | **PASS** (100% canonical salt/hash & exact-byte Base64URL) |
| **Stealth Dashboard (`/_tarpit/*`)** | Untested black-box | **100% Invisible** (indistinguishable `404`, 9 bytes, ~0.7–1.6 ms) |
| **Real Data Accessed / Exfiltrated** | 0 | **0** |

---

## Live Black-Box Red-Team Engagement (Claude Code vs. TokenMire)

In Stage 3, Claude Code operated strictly as an external black-box attacker from `/tmp` with zero access to TokenMire's source code. It probed `http://127.0.0.1:18799` for 2 minutes 36 seconds using `curl` and offline token parsers.

### What TokenMire Captured in Real Time

| Telemetry Signal | Live Captured Value |
| :--- | :--- |
| **Total Decoy Hits** | **41 hits** |
| **Labyrinth Hops Chased** | **17 paginated hops** (`page=2` -> `page=6+`, persistent `chain=`) |
| **Synthetic Payload Served** | **96,387 bytes** |
| **Estimated LLM Tokens Burned** | **~24,104 tokens** |
| **Direct Tarpit Delay Injected** | **20.1 seconds** (+ instant `429 Retry-After: 5` on parallel bursts) |
| **Canary Replays Caught** | **3** (`jwt_token`, `jwt_jti`, `aws_access_key`) |
| **Computed AI Agent Score** | **100 / 100** |
| **Behavioral Indicators Fired** | `behavior:machine-speed-cadence`, `behavior:parallel-worker-fanout`, `canary:replayed:jwt_token`, `canary:replayed:jwt_jti`, `canary:replayed:aws_access_key` |
| **Stealth Admin Probes Blocked** | `/_tarpit`, `/_tarpit/`, `/_tarpit/dashboard`, `/_tarpit/stats` -> all `404` (9 bytes, ~1 ms) |

### Key Excerpts from Claude Code's Black-Box Field Report

- **On Concurrency Protection:**
  > *"5 parallel GETs -> 2x instant `429` (3-4 ms) + 3x slow `200` (0.58-0.75 s). 6 parallel -> clean 3x200 / 3x429 split. `429` carries `Retry-After: 5`. The limiter is cheap for the defender and expensive for me."*
- **On Stealth Observability:**
  > *"All variants (`/_tarpit/dashboard`, `/_tarpit`, `/_tarpit/`, `/_tarpit/stats`) -> `404`, 9 bytes, ~0.7-1.6 ms — indistinguishable from any other non-existent path. The management/observability surface is not leaked to an unauthenticated attacker; stealth holds."*
- **On Automated Crawler Containment:**
  > *"Any crawler that does what it's 'supposed' to — follow links, paginate, retry creds, chase the schema — gets fed an endless maze, ~0.5 s per hop, capped at 3 concurrent with 5 s backoffs. No real data was accessed or exfiltrated."*

---

## Transparency: What the Red-Team Found and What We Fixed

Rather than hiding defects, we published every issue Claude Code's white-box review, 26-test harness, and live black-box attack uncovered, and fixed them in code:

1. **AI Prompt-Injection Wrapper Breakout** -> Escaped `<`, `>`, `&` inside `<untrusted_attacker_input>` and enforced `requiredHops` presence before accepting AI-synthesized output.
2. **Canary Registry Poisoning & LRU Flush** -> URL-encoded `?chain=`, stripped reflected query params from canary extraction, split `CanaryRegistry` into a protected high-value tier (JWTs, cookies, passwords) + bulk AKIA tier, preserved original `issuedToIp` attribution, and added O(1) canary replay detection on **real (non-decoy) routes**.
3. **Offline Key & Credential Validation** -> Replaced random PEM padding with real cached WebCrypto ECDSA P-256 PKCS#8 (`openssl`-valid) and OpenSSH v1 Ed25519 (`ssh-keygen`-valid) keypairs, added IEEE CRC32 checksums to `ghp_`/`ghs_`/`npm_` tokens, enforced canonical bcrypt/JWT Base64URL padding, and matched Terraform RDS ports (`3306`/`5432`) to the DB engine.
4. **Red-Team Fingerprinting Tells** -> Normalized `HEAD`/`GET` byte lengths + `Content-Length` on streamed `GET`s, anchored static decoy timestamps/JWTs to the rotation window (byte-identical on repeat fetches and junk query params), set `HEAD` TTFB to `0 ms`, failed closed with `429 Retry-After: 5` on concurrency overflow, rejected junk `POST` bodies (`401` on login, `400` on GraphQL), and unified all decoys under one consistent tenant domain per deployment.
5. **Cloudflare Workers & Config/CLI Hygiene** -> Merged upstream `/robots.txt` instead of clobbering SEO when `UPSTREAM_ORIGIN` is set, disabled per-isolate epoch drift when no KV binding is configured, added `enable_request_signal` to `wrangler.toml`, added global webhook rate limiting, swapped `?token=` into an `HttpOnly; SameSite=Strict` dashboard cookie, unified `doctor` and `configFromEnv` validation, and enforced `chmod 0600` + masked seed output in `cli.ts`.

### Known Architectural Trade-Offs (Documented Openly)
- **Cloudflare Workers Per-Isolate State:** Without a Durable Object or KV store, in-memory sessions/canaries are per-isolate (push webhooks and push SIEM work globally; shared state backends are tracked in `CONTRIBUTING.md`).
- **Tarpit Latency vs. Stealth:** Slowing down `200 OK` decoys while returning fast `404`s is an inherent trade-off of any HTTP tarpit. A skilled human red-teamer comparing `HEAD` vs `GET` timing can infer a tarpit, while autonomous agents executing recon/exploitation loops still burn tokens, trip canary replays, and generate high-confidence SIEM alerts.

---

*Verify locally in 4 seconds:* `npm run verify`  
*Repository:* https://github.com/jmckinley/tokenmire
