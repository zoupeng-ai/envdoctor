# EnvDoctor — Developer & DevSecOps Launch Kit

- **Live Zero-Upload Workbench:** https://zoupeng-ai.github.io/envdoctor/
- **Open-Source Repo (MIT):** https://github.com/zoupeng-ai/envdoctor
- **Related Tools:** [AgentGuard](https://zoupeng-ai.github.io/agentguard/) · [MigrateSafe](https://zoupeng-ai.github.io/migratesafe/) · [RuleSync](https://zoupeng-ai.github.io/rulesync/) · [All Tools Hub](https://zoupeng-ai.github.io/)

---

## 1. Core Positioning
Developers accidentally paste live `.env` keys into Claude/ChatGPT or GitHub Issues every day, and ship missing staging-vs-prod env vars or `NODE_TLS_REJECT_UNAUTHORIZED=0` flags to production. **EnvDoctor** catches 20+ secret & misconfig hazards, diffs 2–3 env files for drift, and generates safe `.env.example` / AI-shareable redacted configs — **100% locally offline with zero runtime dependencies and zero network uploads**.

## 2. Ready-to-Post Copy

### Show HN / Reddit (`r/devops`, `r/selfhosted`, `r/node`)
> **Title:** Show HN: EnvDoctor – Zero-upload offline `.env` & `docker-compose.yml` secret scanner, drift differ & AI-share redactor
>
> Before pasting a `.env` or `docker-compose.yml` into an LLM or opening a PR, run it through **EnvDoctor** (MIT, zero npm dependencies, zero external CDNs):
> - **20+ Secret & Misconfig Rules:** catches AWS/OpenAI/Anthropic/GitHub/Stripe/Slack/Google/PEM/JWT/DB DSN passwords, high-entropy unknown secrets, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `CORS_ORIGIN=*`, `NEXT_PUBLIC_*` client secret leaks, `POSTGRES_HOST_AUTH_METHOD=trust`, and `0.0.0.0` exposed Redis/Postgres ports.
> - **Multi-Env Drift Diff:** compares `.env.example`, `.env.staging`, and `.env.production` for missing keys, empty values, and type mismatches.
> - **Safe AI-Share Redactor:** strips every secret while preserving exact schema and type hints (`<openai-api-key>`, `<postgres-dsn>`, `<port:5432>`).
> - **Pre-commit / CI CLI Gate:** `node bin/envdoctor.mjs audit .env --fail-on high` exits code `2` on High/Critical findings.
>
> Try offline in browser (zero uploads, verify in DevTools Network tab): https://zoupeng-ai.github.io/envdoctor/

### V2EX / 掘金 (Chinese DevSecOps)
> **标题：** 开源了一个零依赖纯离线 `.env` / `docker-compose.yml` 体检与 AI 提问一键脱敏工具 EnvDoctor
>
> 平时给 AI 或同事发 `.env` 排错时总怕漏删某个 API Key 或数据库密码，上线前也常遇到 Staging/Prod 环境变量漏配。**EnvDoctor**（MIT 开源、0 依赖、纯本地零上传）一次解决三件事：
> 1. **20+ 密钥泄露与生产高危配置扫描**（OpenAI/Anthropic/AWS/GitHub/Stripe/DB 密码/高熵密钥、`NODE_TLS_REJECT_UNAUTHORIZED=0`、`NEXT_PUBLIC_` 暴露密钥、`0.0.0.0` 暴露 Redis/Postgres、重复 Key 静默覆盖）；
> 2. **多环境配置漂移比对**（缺 Key、空值、类型不一致一目了然）；
> 3. **一键安全脱敏生成 `.env.example`**，保留完整结构与类型提示，安全发给 Claude / ChatGPT。
>
> 浏览器零上传直接体验：https://zoupeng-ai.github.io/envdoctor/
