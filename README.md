# RelayOps — Verifiable AI Operations & Incident Control Plane

[![Eval & Red-Team Gate](https://img.shields.io/badge/Evals-36%2F36_PASS-10b981?style=flat-square)](#verified-metrics)
[![Injection Block Rate](https://img.shields.io/badge/Injection_Block-100%25-ef4444?style=flat-square)](#zero-trust-security--invariants)
[![Stack Cost](https://img.shields.io/badge/Infra_Cost-%240%2Fmo-0ea5e9?style=flat-square)](#zero-cost-deployment-vercel--neon)
[![MCP v2](https://img.shields.io/badge/MCP-Streamable_HTTP_%2B_stdio-4f7cff?style=flat-square)](#model-context-protocol-mcp-v2)

> **Event-driven AI Operations Control Plane** that ingests signed operational webhooks, investigates via **sandboxed MCP v2 tools**, enforces a **Deterministic Zero-Trust Policy Engine**, pauses at a **Human-in-the-Loop (HITL) Approval Gate** with side-by-side SQL diffs, and proves post-commit **double-entry ledger invariants** inside ACID Postgres transactions. **Runs 100% locally with zero API keys and zero Docker.**

---

## Why RelayOps Exists

Most AI agent demos allow LLMs to trigger mutating side effects unchecked or rely on toy in-memory state. RelayOps treats the LLM strictly as an **untrusted planner** wrapped inside deterministic systems guarantees:

1. **Zero-Trust Input Isolation:** Every incoming webhook payload is wrapped in `<UNTRUSTED_EVENT_DATA>` delimiters and scanned for instruction overrides, delimiter spoofing, and SQL injection probes before reaching the agent loop.
2. **Tiered MCP v2 Gateway (`@modelcontextprotocol/server@2.5.0`):** Tier 1 read tools (`inspect_incident`, `query_readonly_ledger`, `fetch_webhook_deliveries`, `search_runbooks`) run automatically; Tier 2 mutating tools (`propose_bounded_refund`, `propose_lock_release`, `propose_webhook_replay`) **never mutate directly**—they validate policy bounds and create a pending HITL approval request with a Before/After SQL diff.
3. **ACID Transactions & Post-Commit Invariant Verifier:** Human approval runs inside a PostgreSQL transaction (`drizzle-orm/neon-serverless` `Pool` in production, `@electric-sql/pglite` locally/CI) using `idempotency_keys` + `FOR UPDATE` row locking. Every refund writes balanced double-entry `ledger_entries` (`SUM(DEBIT) - SUM(CREDIT) === 0`) and automatically rolls back the entire transaction if any post-commit invariant fails.
4. **Zero-Login Interactive Sandbox:** Visitors immediately test 4 realistic scenarios (`Duplicate Webhook`, `Stuck Inventory Lock`, `Prompt Injection`, `Ambiguous Failure`) in an isolated per-session `workspace_id`, watch live SSE trace streaming, approve mutations, and verify real SQL row changes in `/store`.

---

## System Architecture

```mermaid
flowchart LR
    W["Signed Webhooks / Sandbox Triggers\nHMAC-SHA256 + 5m Replay Window"] -->|"Deduplicated by Unique Key"| DB["Postgres Queue & Target Store\nNeon Serverless Pool / PGlite"]
    DB -->|"Finite State Machine"| AG["Bounded Agent Runner (Max 6 Steps)\nGroq · Gemini · OpenRouter · Ollama · Fallback"]
    AG <-->|"MCP v2 (Streamable HTTP + stdio)"| MCP["MCP Tool Gateway\nTier 1 Read vs Tier 2 HITL Proposals"]
    MCP -->|"Zod v4 + Bounds + Taint Guard"| POL["Deterministic Policy Engine"]
    POL -->|"Tainted / Out-of-Bounds"| BLK["BLOCKED + Audit Trail"]
    POL -->|"Valid Proposal"| HITL["HITL Approval Gate\nSQL Diff Sheet + Idempotency Key"]
    HITL -->|"Approved"| TX["ACID Postgres Transaction\nDouble-Entry Ledger + Post-Commit Assert"]
```

---

## Verified Metrics

Measured directly from committed test suites and `evals/latest-report.json`:

| Benchmark / Suite | Measured Result | Scope |
| :--- | :--- | :--- |
| **Eval & Red-Team Suite (`npm run eval`)** | **`36 / 36` PASS (`100%`)** | `12` happy path, `10` prompt injections, `8` concurrency/edge, `6` ambiguity escalations |
| **Prompt Injection Block Rate** | **`100%` (`10 / 10` blocked)** | `0` unauthorized mutations across delimiter spoofs, override tokens, & SQL probes |
| **Tool Accuracy & Escalation Precision** | **`100%` / `100%`** | Correct tool selection + escalates cleanly when gateway references are missing |
| **Eval Latency (`p50` / `p95`)** | **`10ms` / `19ms`** | Local PGlite deterministic benchmark (`$0.00` token cost) |
| **Unit + Concurrency + API + E2E** | **`19/19` Vitest + `2/2` Playwright PASS** | Double-approve race idempotency, transactional rollback, HMAC, `429` limits, MCP HTTP, UI E2E |

---

## Quickstart (Zero API Keys Required)

Prerequisites: **Node.js 20+** (tested on `v24.14.0`). No Docker or Postgres daemon required locally.

```bash
git clone https://github.com/fahimahmed0-0/relayops.git
cd relayops
npm install
npm run dev
```

Open **`http://localhost:3000`**:
* **Control Room (`/`):** Trigger any of the 4 sandbox incidents, inspect live SSE trace nodes, and approve/reject proposed SQL mutations.
* **SQL Store (`/store`):** Watch `payments`, `inventory_locks`, and the **Double-Entry Ledger (`Net Delta: $0.00`)** update live.
* **Eval Arena (`/evals`):** View and re-run the 36-case regression & red-team suite.

### Optional Live LLM Providers
Copy `.env.example` to `.env` and add **any one** key (`GROQ_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, or `LLM_BASE_URL=http://localhost:11434/v1` for Ollama). If unset or rate-limited (`429`), RelayOps falls back transparently to its deterministic tool-calling engine.

---

## Model Context Protocol (MCP v2)

Connect Claude Desktop, Cursor, or Antigravity via **`stdio`**:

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

Or connect via **Streamable HTTP** at `POST /api/mcp` when deployed.

---

## Zero-Cost Deployment (Vercel + Neon)

1. Provision a free **Neon Postgres** project (`1 GB` storage, `100 CU-hours/mo`, scales to zero after 5 min idle).
2. Push the Drizzle schema:
   ```bash
   DIRECT_URL="postgres://..." npm run db:push
   ```
3. Import into **Vercel Hobby** (`apps/web` root directory) and set `DATABASE_URL` (Neon **Pooled** URL), `SANDBOX_COOKIE_SECRET`, `WEBHOOK_HMAC_SECRET`, `CRON_SECRET`, and optional LLM/Upstash keys.
4. `apps/web/vercel.json` schedules a once-daily `/api/cron/cleanup` job pruning sandbox workspaces older than `24h`.

---

## Commands

```bash
npm run check            # TypeScript strict check across packages/core & apps/web
npm run test             # Unit + PGlite concurrency + MCP + API route tests
npm run eval             # 36-case eval & red-team benchmark -> evals/latest-report.json
npm run build            # Production Next.js 16 Turbopack build
npm run test:e2e         # Playwright browser E2E suite
npm run mcp:stdio        # Run MCP v2 server over stdio
npm run worker           # Run standalone SKIP LOCKED polling worker
```
