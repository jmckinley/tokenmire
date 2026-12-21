# Security Policy & Legal Posture

## 100% Passive / Zero "Hack-Back" Guarantee

**TokenMire is strictly passive defensive deception software.** It is engineered to be safe for corporate legal, compliance, and CISO sign-off:

- **No Counter-Exploitation:** TokenMire never executes code on remote clients, never delivers exploit payloads, never performs active scans against inbound IPs, and never embeds offensive prompt-injection attacks aimed at compromising attacker infrastructure.
- **Inert Synthetic Assets Only:** All generated JWTs, AWS `AKIA` keys, bcrypt hashes, database strings, and records are 100% synthetic, non-functional decoys.
- **No Impact on Legitimate Traffic:** Decoy routes are cryptographically derived from your private `TARPIT_SEED` and are never linked from your real application. In Node.js/Express middleware mode, non-decoy routes are skipped before touching request body streams.
- **Built-In Resource Safety:** Bounded per-IP concurrency caps (`MAX_CONCURRENT_PER_IP`), 4 KB body-read limits on decoy POSTs, bounded LRU maps, and strict hourly AI call budgets (`AI_MAX_CALLS_PER_HOUR`) prevent self-inflicted DoS or runaway API bills.
- **Stealth Admin Surface:** The Live Dashboard and SIEM pull feeds are disabled (`404`) by default unless `DASHBOARD_TOKEN` is configured, and unauthenticated requests always receive a plain `404` with no `401`/`403` fingerprint.

---

## Reporting a Vulnerability

If you discover a security vulnerability in TokenMire (such as a bypass, SSRF, XSS, DoS vector, or fingerprint leak):

1. **Do not** open a public GitHub issue with exploit details.
2. Use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the Security tab) or email your maintainer security contact directly.
3. Include a minimal reproduction, affected file/line, and suggested mitigation.

We aim to acknowledge reports within **48 hours** and publish fixes promptly.
