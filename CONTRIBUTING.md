# Contributing to TokenMire

Thank you for helping improve **TokenMire**! This project is released purely as free, MIT-licensed open source for defenders and researchers to fork, customize, and enhance.

---

## Core Design Principles

1. **Zero Runtime Dependencies in `src/core/`:** Keep the core engine pure TypeScript using standard Web APIs (`Request`, `Response`, `ReadableStream`, `fetch`, `CompressionStream`) so it runs identically on Node.js, Cloudflare Workers, Deno, Bun, and edge runtimes.
2. **Strictly Passive Deception Only:** No counter-exploitation, no "hacking back," no remote payload execution, and no offensive prompt-injection attacks.
3. **Anti-Fingerprinting First:** Never add static `X-*` tarpit headers, hardcoded trap URLs, or predictable boilerplate strings that offensive frameworks can easily blocklist.
4. **High Test Coverage:** Keep `npm run test:coverage` green (`>= 90%` line and function coverage).

---

## Local Development (Zero `npm install` Needed)

Requires **Node.js >= 22.18**:

```bash
# Run all tests with V8 coverage thresholds
npm run test:coverage

# Preview polymorphic decoy paths for any seed
node src/cli.ts paths --seed "dev-seed-123" --org acme

# Run preflight config checks
npm run doctor
```

---

## Codebase Map (Where to Enhance)

| Area | File(s) | Ideas for Community Enhancements |
| :--- | :--- | :--- |
| **Decoy Paths & Hops** | `src/core/path-generator.ts` | Add new URL templates, industry vocabularies, or additional stateless hop grammars |
| **Prized Fake Assets** | `src/core/asset-generator.ts`, `src/core/decoy-responses.ts` | Add Terraform `.tfstate`, Kubernetes manifests, Postman collections, or realistic SaaS schemas |
| **Signals & Scoring** | `src/core/signals.ts`, `src/core/tarpit-engine.ts` | Add HTTP/2 header-order heuristics, JA4H scoring, or ASN enrichment hooks |
| **SIEM & Threat Feeds** | `src/core/siem.ts`, `src/core/dashboard.ts` | Add CrowdSec bouncer format, TAXII 2.1 collection endpoints, or Syslog/RFC 5424 output |
| **AI Decoy Synthesizer** | `src/core/ai-synthesizer.ts` | Add Anthropic Messages API adapter or structured JSON-schema constrained generation |
| **Runtime Adapters** | `src/adapters/` | Add Vercel Edge Middleware, AWS Lambda@Edge, Fastly Compute, Deno Deploy, or Caddy/Nginx plugins |
| **State Backends** | `src/core/alerting.ts`, `src/core/signals.ts` | Add optional Cloudflare KV / Durable Objects or Redis adapters for multi-region session & canary sharing |

---

## Submitting a Pull Request

1. Fork the repo and create a feature branch (`git checkout -b feat/your-enhancement`).
2. Add or update unit/regression tests in `tests/`.
3. Verify `npm run test:coverage` passes with 0 failures.
4. Open a Pull Request describing *what* you enhanced and *why*.

All contributions are licensed under the project's [MIT License](./LICENSE) (provided AS-IS, no warranty, no liability).
