# EnvDoctor — Zero-Upload `.env` & `docker-compose.yml` Secret Scanner, Drift Differ & Safe AI-Share Redactor

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Live Browser Workbench](https://img.shields.io/badge/Live_Workbench-Zero_Upload_Pages-059669.svg)](https://zoupeng-ai.github.io/envdoctor/)
[![Zero Dependencies](https://img.shields.io/badge/Runtime_Dependencies-0-7c3aed.svg)](./package.json)

**EnvDoctor** audits `.env` and `docker-compose.yml` files for **20+ live secret patterns & dangerous production flags**, diffs configuration drift across 2–3 environments, and generates **safe `.env.example` / AI-shareable redacted snippets** — **100% locally offline with zero network uploads and zero npm dependencies**.

> **Try Live (100% Client-Side, Zero Upload):** https://zoupeng-ai.github.io/envdoctor/

---

## Key Capabilities

1. **20+ Secret & Dangerous Production Misconfig Rules (`src/analyzer.mjs`)**:
   - **Live Secret Leaks**: AWS (`AKIA`/`ASIA`), OpenAI (`sk-...`), Anthropic (`sk-ant-...`), GitHub (`ghp_`/`gho_`/`github_pat_`), Stripe (`sk_live_`/`rk_live_`), Slack (`xox[baprs]-`), Google (`AIza...`), SendGrid (`SG.`), PEM Private Keys, hardcoded JWTs, DB DSNs with embedded passwords (`postgres://user:pass@`), plus Shannon-entropy detection on unknown secret keys.
   - **Production Misconfigs**: `NODE_TLS_REJECT_UNAUTHORIZED=0`, `DEBUG=true`, `CORS_ORIGIN=*`, weak `JWT_SECRET`/`POSTGRES_PASSWORD`, `NEXT_PUBLIC_*`/`VITE_*` secrets exposed to client JS, `POSTGRES_HOST_AUTH_METHOD=trust`, Redis/Postgres bound to `0.0.0.0`, and duplicate keys silently shadowing earlier definitions.
2. **Multi-Env Drift Diff (`diffEnvs`)**:
   - Compare `.env.example` vs `.env.staging` vs `.env.production` to catch missing required keys, undocumented extra keys, empty values, and structural type mismatches (`port` vs `string`, `boolean` vs `url`).
3. **Safe `.env.example` & AI-Share Redactor (`generateSafeExample`)**:
   - Scrubs every secret value and DB password deterministically while keeping exact schema & type hints (`<openai-api-key>`, `<postgres-dsn>`, `<port:5432>`, `<bool>`, `<url>`) — safe to commit or paste into Claude, ChatGPT, or GitHub Issues.

---

## Quick Start (Zero-Dependency Node.js CLI)

Requires Node.js `>= 20` (no `npm install` needed):

```bash
# Run synthetic demo audit
node bin/envdoctor.mjs demo

# CI / pre-commit gate (exits code 2 on High or Critical findings)
node bin/envdoctor.mjs audit .env --fail-on high --json

# Compare 2 or 3 env files for missing keys & type drift
node bin/envdoctor.mjs diff .env.example .env.staging .env.production

# Generate a safe .env.example / AI-share snippet
node bin/envdoctor.mjs redact .env --out .env.example

# Run automated tests
npm test
```

---

## Privacy Guarantee

- **Browser Workbench (`docs/index.html`)**: 100% client-side in-memory parsing. Contains **zero** `fetch()`, `XMLHttpRequest`, analytics trackers, or external CDNs.
- **CLI (`bin/envdoctor.mjs`)**: Local filesystem only (`node:fs`), zero outbound network requests.

## Related Open-Source DevTools
- [**AgentGuard**](https://zoupeng-ai.github.io/agentguard/) · [**MigrateSafe**](https://zoupeng-ai.github.io/migratesafe/) · [**MCPCheck**](https://zoupeng-ai.github.io/mcpcheck/) · [**RuleSync**](https://zoupeng-ai.github.io/rulesync/) · [**All Tools Hub**](https://zoupeng-ai.github.io/)

## License

MIT © 2026 `zoupeng-ai`
