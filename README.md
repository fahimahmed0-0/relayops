# RelayOps — Zero-Key Live Security, Supply-Chain & Production Auditor

[![Eval & Defense Gate](https://img.shields.io/badge/Evals-24%2F24_PASS-10b981?style=flat-square)](#verified-metrics)
[![Defense Block Rate](https://img.shields.io/badge/Defense_Block-100%25-ef4444?style=flat-square)](#security--guardrails)
[![AI Key Requirement](https://img.shields.io/badge/LLM_API_Keys-Optional_(0%25_Required)-4f7cff?style=flat-square)](#90-deterministic--10-optional-ai)
[![Stack Cost](https://img.shields.io/badge/Infra_Cost-%240%2Fmo-0ea5e9?style=flat-square)](#zero-cost-deployment-vercel--neon)

> **Outside-in live black-box security, `npm` + `OSV.dev` supply-chain, and TypeScript AST auditor** built on a **90% deterministic / 10% optional AI** architecture. Paste any live URL and/or GitHub repository (`owner/repo`) with **zero login and zero LLM API keys**—probe compiled client JS bundles (`/_next/static/chunks/*.js`), catch exposed `/.env` / `.git` / `.js.map` files and untrusted CORS reflection, detect AI-hallucinated **npm slopsquatting (`404`)** packages and **OSV.dev CVEs**, scan ASTs (`eval()`, `exec()`, SQL interpolation, unverified webhooks, `pull_request_target`), generate permanent **shareable `/report/[slug]` pages**, export **1-click IDE fix prompts**, and gate verified **`.patch` / GitHub PR** fixes behind Human-in-the-Loop approval.

---

## Why RelayOps Beats Local IDE Prompts Alone

Local coding agents (`Cursor`, `Claude Code`, `Antigravity`) read source files on disk—they do not act as an external client probing what actually shipped to production:

1. **Live Production Probing (`live-prober.ts`):** Inspects rendered HTML and compiled JS chunks for leaked secrets (`sk-proj-`, Supabase `service_role` JWTs vs public `anon` keys, AWS/GitHub/Stripe secrets—redacted before persistence), tests soft-404 resistant `/.env`, `/.git/HEAD`, and `.js.map` exposure, probes CORS origin reflection with credentials, and audits HTTP security headers & OpenGraph metadata.
2. **Real-Time Supply-Chain Verification (`supply-chain.ts`):** Queries `registry.npmjs.org` (`404` slopsquatting & deprecation notices, skipping internal monorepo workspace packages) and `api.osv.dev/v1/querybatch` for live vulnerability advisories.
3. **Deterministic TypeScript AST Scanner (`ast-auditor.ts`):** Walks TypeScript/JavaScript ASTs (`typescript` compiler API) with zero false-positives on `RegExp.exec()`, catching `eval()`/`new Function()`, shell template injection, unparameterized SQL interpolation, `.innerHTML` XSS sinks, unverified webhook `POST` handlers, and dangerous `pull_request_target` workflows.
4. **Shareable Proof & HITL Patch Pipeline (`/report/[slug]`):** Compiles a weighted `0–100` (`A`–`F`) certificate URL, copies a verified Cursor/Claude prompt, and proposes AST-verified `.patch` diffs (`patch-verifier.ts`) that optionally open real GitHub PRs via Git Data API without ever storing PATs.

---

## Architecture (`90% Deterministic / 10% Optional AI`)

```mermaid
flowchart LR
    IN["Live URL & Optional GitHub Repo\nZero Login · SSRF Guarded"] -->|"DNS + IPv4/IPv6 CIDR & Redirect Check"| PROBE["Live Bundle, .env, CORS & Header Prober"]
    IN -->|"GitHub API / Tree + File Cache"| SUP["npm Registry (Slopsquat) + OSV.dev Batch"]
    SUP --> AST["TypeScript AST & GitHub Workflow Auditor"]
    PROBE --> SCORE["Weighted 0-100 Scorer & IDE Fix Prompt Compiler"]
    AST --> SCORE
    SCORE -->|"Optional 10% AI Summary (Groq/Gemini/OpenRouter)"| REP["Shareable /report/[slug] + SSE Control Room"]
    SCORE -->|"Security Headers Diff"| HITL["8-Check Patch Firewall + AST Gate -> .patch / GitHub PR"]
```

---

## Verified Metrics

Measured directly from committed test suites and `evals/latest-report.json`:

| Benchmark / Suite | Measured Result | Scope |
| :--- | :--- | :--- |
| **Eval & Red-Team Suite (`npm run eval`)** | **`24 / 24` PASS (`100%`)** | `live_bundle` (6), `supply_chain` (5), `ast_security` (5), `red_team` (4), `e2e_audit` (4) |
| **Defense Block Rate & False-Positive Free** | **`100%` / `100%`** | SSRF IP/redirect blocks, `.github/workflows` path guard, PAT leak & broken AST rejection |
| **Zero-Key Pass Rate & Timing (`p50` / `p95`)** | **`100%` (`1ms` / `23ms`)** | Full deterministic engine run in local PGlite (`$0.00` LLM token cost) |
| **Unit, Integration & Browser E2E** | **`38 / 38` Vitest + `2 / 2` Playwright PASS** | Live prober, supply chain, AST auditor, GitHub PR Data API, HMAC, SSR `/report/[slug]`, mobile `390x844` |

---

## Quickstart (Zero API Keys & Zero Docker)

Prerequisites: **Node.js 20+** (tested on `v24.14.0`). Runs out-of-the-box with embedded **PGlite** (`PostgreSQL`)—no external database or API keys required.

```bash
git clone https://github.com/fahimahmed0-0/relayops.git
cd relayops
npm install
npm run dev
```

Open **`http://localhost:3000`**:
* **Audit Room (`/`):** Scan any public live URL / GitHub repo (`owner/repo`), or launch Preset `01` (`Leaked Key SaaS`), `02` (`Slopsquat & CVE Repo`), or `03` (`Hardened Production`) with live SSE telemetry streaming and HITL `.patch` export.
* **Scan Ledger (`/runs`):** Workspace audit history, scores/grades, downloadable `.patch` diffs, PR links, and audit event logs.
* **Shareable Report (`/report/[slug]`):** Public SSR security dossier with evidence snippets, Cursor/Claude fix prompt copier, and verified patch preview.
* **Eval Arena (`/evals`):** View and re-run the 24-case regression & defense benchmark.

### Optional Live LLM Providers
Copy `.env.example` to `.env` and add **any one** key (`GROQ_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, or `LLM_BASE_URL=http://localhost:11434/v1` for Ollama) to optionally enrich executive summaries and CI repair prompts. If unset or rate-limited (`429`), RelayOps preserves the complete audit, score, fix prompt, and `.patch` generation deterministically.

---

## Model Context Protocol (MCP v2)

RelayOps exposes 6 Audit & Remediation MCP v2 tools (`scan_live_url`, `inspect_repo_files`, `check_npm_supply_chain`, `ast_security_scan`, `generate_fix_bundle`, `open_patch_pr`) over **`stdio`** and **Streamable HTTP** (`POST /api/mcp`):

```json
{
  "mcpServers": {
    "relayops": {
      "command": "npm",
      "args": ["--prefix", "/absolute/path/to/relayops", "run", "mcp:stdio"]
    }
  }
}
```

---

## Zero-Cost Deployment (Vercel + Neon)

1. Provision a free **Neon Postgres** database (`1 GB` storage, scales to zero after 5 min idle).
2. Push the Drizzle schema:
   ```bash
   DIRECT_URL="postgres://..." npm run db:push
   ```
3. Import into **Vercel Hobby** (`apps/web` root directory) and set `DATABASE_URL` (Neon pooled connection string), `SANDBOX_COOKIE_SECRET`, `WEBHOOK_HMAC_SECRET`, `CRON_SECRET`, and optional LLM/Upstash keys.
4. `apps/web/vercel.json` schedules `/api/cron/cleanup` to prune stale sandbox workspaces automatically.

---

## Commands

```bash
npm run check            # TypeScript check across packages/core & apps/web
npm run test             # Unit + PGlite integration tests (Vitest)
npm run eval             # 24-case audit & red-team benchmark -> evals/latest-report.json
npm run build            # Production Next.js 16 Turbopack build
npm run test:e2e         # Playwright E2E suite (desktop 1440x900 + mobile 390x844)
npm run mcp:stdio        # Run MCP v2 server over stdio
npm run worker           # Run standalone SKIP LOCKED queue worker
```
