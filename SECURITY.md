# Security Policy & Disclaimer

> **IMPORTANT DISCLAIMER — NO WARRANTY, NO LIABILITY, NO LEGAL ADVICE:**
> TokenMire is provided strictly **"AS IS"** under the [MIT License](./LICENSE) with **no warranties or guarantees of any kind**. Nothing in this document or repository constitutes legal, regulatory, or professional security advice. You deploy and operate this software **entirely at your own risk** and are solely responsible for verifying authorization, compliance with applicable laws and provider terms, and operational impact in your environment.

---

## Passive Design Overview (Intended Behavior, Not a Warranty)

TokenMire is *intended* to operate as a passive defensive deception utility:

- **No Active Counter-Exploitation:** The codebase is designed not to execute code on remote clients, deliver exploit payloads, scan inbound IPs, or embed offensive prompt-injection payloads.
- **Synthetic Data Only:** Generated JWTs, AWS-formatted keys, hashes, database strings, and records are intended to be synthetic, non-functional decoys.
- **Decoy OIDC Issuer:** The OIDC lure publishes a JWKS, and decoy admin logins return ES256 tokens that verify against it (audience `<org>-admin-console`, 1 hour lifetime). The signing key is derived from `TARPIT_SEED` and the rotation window; only its public half (`kty`, `crv`, `x`, `y`, `kid`, `alg`, `use`) is ever served. **Never configure a real relying party, API gateway, or service to trust a TokenMire issuer or JWKS**: anyone who submits a decoy login receives a validly signed token for it.
- **Operator Responsibility:** You are solely responsible for reviewing the source code, testing in staging, configuring rate limits/caps (`MAX_CONCURRENT_PER_IP`, `AI_MAX_CALLS_PER_HOUR`), protecting your secrets (`TARPIT_SEED`, `DASHBOARD_TOKEN`, `AI_API_KEY`), and monitoring third-party cloud or AI API usage costs.

---

## Reporting a Vulnerability (Best-Effort, No SLA)

If you discover a potential security issue in TokenMire:

1. **Do not** open a public GitHub issue with exploit details.
2. Use GitHub's **Private Vulnerability Reporting** under the Security tab.
3. Include a minimal reproduction and affected file/line.

Reports are reviewed on a **strictly voluntary, best-effort basis** with no guaranteed response time, SLA, or obligation to issue patches or updates.
