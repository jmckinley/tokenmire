# Contributing to TokenMire

Thanks for helping improve **TokenMire**. It is free, MIT-licensed open source. Fork it, change it, and send improvements back.

---

## Core Design Principles

1. **Zero Runtime Dependencies in `src/core/`:** Keep the core engine plain TypeScript on standard Web APIs (`Request`, `Response`, `ReadableStream`, `fetch`, `CompressionStream`) so it runs identically on Node.js, Cloudflare Workers, Deno, Bun, and edge runtimes.
2. **Strictly Passive Deception Only:** No counter-exploitation, no "hacking back," no remote payload execution, and no offensive prompt-injection attacks.
3. **Anti-Fingerprinting First:** Never add static `X-*` tarpit headers, hardcoded trap URLs, or predictable boilerplate strings that offensive frameworks can blocklist.
4. **High Test Coverage:** Keep `npm run test:coverage` green (`>= 90%` line and function coverage).

---

## Local Development (Zero `npm install` Needed)

Requires **Node.js >= 22.18**:

```bash
# Run all tests with V8 coverage thresholds
npm run test:coverage

# Full harness (tests + coverage + CLI smoke tests)
npm run verify

# Preview polymorphic decoy paths for any seed
node src/cli.ts paths --seed "dev-seed-123" --org acme

# Run preflight config checks
npm run doctor
```

---

## Codebase Map (Where to Enhance)

| Area | File(s) | Ideas for Community Enhancements |
| :--- | :--- | :--- |
| **Decoy Paths & Hops** | `src/core/path-generator.ts`, `src/core/lure-paths.ts` | Add new URL templates, industry vocabularies, or additional stateless hop grammars |
| **Prized Fake Assets & Lures** | `src/core/asset-generator.ts`, `src/core/decoy-responses.ts`, `src/core/mcp-lure.ts`, `src/core/llm-lure.ts`, `src/core/s3-lure.ts`, `src/core/s3-listing.ts`, `src/core/k8s-lure.ts`, `src/core/k8s-discovery.ts`, `src/core/job-lure.ts`, `src/core/oidc-lure.ts` | Add Postman collections, additional cloud/CI lures, or realistic SaaS schemas |
| **Canaries, Crypto & Auth** | `src/core/hmac-canaries.ts`, `src/core/ai-canaries.ts`, `src/core/honey-credentials.ts`, `src/core/planted-canaries.ts`, `src/core/credential-gate.ts`, `src/core/crypto-keys.ts`, `src/core/md5.ts` | Add new provider canary formats or additional planted artifact templates |
| **Engine, Signals & MITRE** | `src/core/tarpit-engine.ts`, `src/core/signals.ts`, `src/core/client-ip.ts`, `src/core/mitre.ts` | Add HTTP/2 header-order heuristics, JA4H scoring, or ASN enrichment hooks |
| **SIEM, Dashboard & State** | `src/core/siem.ts`, `src/core/dashboard.ts`, `src/core/kv-canary-store.ts`, `src/core/state-sync.ts`, `src/core/state-persist.ts`, `src/core/event-normalize.ts` | Add CrowdSec bouncer format, TAXII 2.1 collection endpoints, or Redis/D1 state backends |
| **AI Decoy Synthesizer** | `src/core/ai-synthesizer.ts` | Add Anthropic Messages API adapter or structured JSON-schema constrained generation |
| **Runtime Adapters** | `src/adapters/cloudflare.ts`, `src/adapters/node.ts` | Add Vercel Edge Middleware, AWS Lambda@Edge, Fastly Compute, Deno Deploy, or Caddy plugins |

---

## Submitting a Pull Request

1. Fork the repo and create a feature branch (`git checkout -b feat/your-enhancement`).
2. Add or update unit/regression tests in `tests/`.
3. Check that `npm run verify` passes with 0 failures. If you touched `src/adapters/cloudflare.ts`, also run `npm run verify:workerd`.
4. Open a Pull Request describing *what* you enhanced and *why*.

All contributions are licensed under the project's [MIT License](./LICENSE) (provided AS-IS, no warranty, no liability).
