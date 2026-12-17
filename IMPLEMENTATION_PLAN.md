# Structural & Implementation Plan: RelayOps — Zero-Key Live Security, Supply-Chain & Production Auditor

> **Target Location:** `c:\FAHIM\relayops`  
> **GitHub Repository:** `https://github.com/fahimahmed0-0/relayops`  
> **Core Engineering Principle (`90% Deterministic / 10% Optional AI`):** Unlike "AI wrapper" apps that become useless without an LLM API key or duplicate what local IDEs (`Cursor`, `Claude Code`, `Antigravity`) already do, RelayOps delivers **100% of its core value deterministically with ZERO LLM keys**—probing live deployed websites from the outside internet, verifying `npm` + `OSV.dev` supply chains, parsing TypeScript ASTs, producing permanent shareable proof reports (`/report/[slug]`), and exporting verified `.patch` / PR fixes + copy-paste IDE prompts. An optional LLM key (`Groq` / `Gemini` / `OpenRouter`) only adds prioritized plain-English summaries and optional patch drafting *after* facts are verified.  
> **Zero-Cost Guarantee (`$0/month`):** Deployed on **Vercel Hobby (Fluid Compute, `maxDuration = 300s`)** + **Neon Serverless Postgres** (`1 GB`, `100 CU-hours/mo`) + **PGlite** zero-config local/CI dev. Zero paid APIs required.  
> **Last Updated:** 2026-12-17

---

## Live Progress Tracker

| Phase | Scope | Status | Gate Criteria / Results |
| :--- | :--- | :--- | :--- |
| **Foundation Base** | Monorepo, Neon/PGlite Dual DB, `workspace_id` Isolation, Rate Limiter, Editorial GSAP UI, GitHub CI | `DONE` | CI Run `49743165035` PASS |
| **Foundation Phase 1** | CI Schema (`ci_runs`, `repo_file_cache`), GitHub URL Parser, REST Client (`403` Fallback), Log Compactor | `DONE` | `A1.1`–`A1.5` PASS (`24/24` + live `relayops` & `vitest-dev/vitest` verify) |
| **Foundation Phase 2** | Zero-Trust Patch & TS AST Verifier, CI Sanitizer, GitHub `sha256=` Webhook Verifier, Git Data PR Writer (zero PAT persistence) | `DONE` | `A2.1`–`A2.9` PASS (`33/33` tests) |
| **Foundation Phase 3** | CI/Repo MCP v2 Server, Multi-Provider `LLM Router`, Bounded Runner + `1x` AST Self-Repair Loop | `DONE` | `A3.1`–`A3.6` PASS (`38/38` tests) |
| **Phase 4** | **Zero-Key Live URL & Bundle Prober + SSRF Guard + Live `npm` / `OSV.dev` Supply-Chain Audit + Report Tables** | `DONE` | `P4.1`–`P4.6` PASS (`check` + `42/42` tests + live `portfolio-jyt7.vercel.app` (`239KB` bundle) & `osv.dev` `CVE-2020-28500` check) |
| **Phase 5** | **Deterministic TS AST Security/Anti-Slop Scanner, Weighted Scorer, Cursor Fix-Prompt Compiler, Audit MCP Tools & 10% Optional AI Copilot** | `DONE` | `P5.1`–`P5.6` PASS (`check` + `48/48` tests + live `portfolio-jyt7.vercel.app` & `relayops` full audit: `89/100 B`, `22` pkgs, `17` AST files, `.patch` HITL generated) |
| **Phase 6** | **24-Case Real & Adversarial Eval Benchmark (`evals/`) + Next.js 16 Audit API, SSE & Shareable `/report/[slug]` API (Clean Legacy Store Removal)** | `DONE` | `P6.1`–`P6.5` PASS (`eval` `24/24 100%` · `test` `38/38` · `next build` clean in `8.1s`) |
| **Phase 7** | **Editorial GSAP Audit Workbench UI, Shareable `/report/[slug]` Page, Playwright E2E, Live Self-Audit & Green CI** | `DONE` | `P7.1`–`P7.5` PASS (`eval` `24/24 100%` · `test` `38/38` · `e2e` `2/2` (`1440x900` + `390x844`) · live `portfolio-jyt7.vercel.app` + `relayops` `89/100 B` · CI green) |

---

## 1. Strategic Architecture: Why This Beats Local IDE Agents & Survives `$0` API Keys

### Critical Design Decisions
1. **Why IDE Agents (`Cursor` / `Claude` / `Antigravity`) Don't Replace This:**
   * **Outside-In Black-Box Reality:** IDEs inspect local `src/` files—they don't act as an external client probing what Vercel/Netlify *actually* compiled into `/_next/static/chunks/*.js`, exposed at `/.env` or `.js.map`, misconfigured on live CORS headers, or forgot on webhook auth.
   * **Speed, Repeatability & Token Cost:** Asking an agent with 4 MCPs to probe JS chunks, check 35 npm packages against `OSV.dev`, test CORS, and scan ASTs burns 40k+ tokens and forgets checks. Our deterministic pipeline finishes identically in **~2–4 seconds at `$0.00` token cost**.
   * **Independent Shareable Proof (`/report/[slug]`):** Teammates, clients, and recruiters trust a permanent third-party audit report URL far more than *"my local IDE said my code is fine."*
   * **Complementary Workflow:** Gives a **1-click `"Copy Verified Fix Prompt"`** formatted specifically for Cursor/Claude/Antigravity (plus optional verified `.patch` / GitHub PR creation!).
2. **Exact `90% / 10%` API Key Split:**
   * **90% Core Engine (Zero LLM API keys required):**
     1. Live HTML & compiled JS chunk secret scanner + exposed path & header/CORS prober
     2. Live `registry.npmjs.org` slopsquatting detector + Google `api.osv.dev/v1/querybatch` CVE scanner (both verified `HTTP 200`, zero auth needed)
     3. Pure `typescript` AST static security & anti-slop scanner (`ts.createSourceFile`)
     4. Deterministic weighted `0–100` scoring, `.patch` builder (`diff@9.0.0`), Cursor fix-prompt generator, and permanent Postgres shareable reports
   * **10% Optional AI Copilot (`GROQ_API_KEY` / `GEMINI_API_KEY` / `OPENROUTER_API_KEY`):**
     * Runs **only after** deterministic findings are verified (cannot hallucinate fake bugs/packages)
     * Generates a prioritized 3-bullet launch summary and optional custom patch drafts (which MUST pass Phase 2's Zero-Trust `verifyCodePatch` AST/secret firewall)
     * If no key is set or upstream returns `429`, **0 features fail**—users still get the full audit, score, `.patch`, and IDE fix prompt.

### Verified Zero-Key External APIs (All Empirically Confirmed `HTTP 200`)
| External Service | Auth Required | Verified Live Behavior | Role in RelayOps |
| :--- | :--- | :--- | :--- |
| **`https://registry.npmjs.org/{pkg}`** | **None (`0` keys)** | `HTTP 200` on `zod` | Detects AI-hallucinated 404 packages (*slopsquatting*) and brand-new `<30d` untrusted packages |
| **`https://api.osv.dev/v1/querybatch`** | **None (`0` keys)** | `HTTP 200` batch query returning real `GHSA-*` CVEs for `lodash@4.17.20` | Checks all dependencies against Google OSV advisory DB in **1 HTTP request** |
| **`https://api.github.com` + `raw.githubusercontent.com`** | Optional (`60/hr` free public; `5,000/hr` w/ free PAT) | `HTTP 200` trees, commits, jobs, annotations, unlimited raw files | Fetches repo `package.json`, TypeScript/JS sources, and `.github/workflows/*.yml` pinned cleanly to commit SHA |
| **Target Live Web URL (`https://...`)** | **None (`0` keys)** | Direct HTTP + manual redirect validation | Crawls live HTML, compiled JS chunks, headers, CORS, and exposed files |

---

## 2. System Architecture & Reuse Map (No Wasted Work)

```mermaid
flowchart TB
    subgraph Input["1. Zero-Login Input (Anyone on Internet)"]
        I1["Live Deployed URL\nhttps://myapp.vercel.app"]
        I2["GitHub Repo (optional)\nowner/repo"]
        I3["3 Instant Captured Snapshots\n(Leaked Key · CVE/AST Risk · Prompt Injection PR)"]
    end

    subgraph Core90["2. 90% Deterministic Audit Engine ($0 LLM Keys)"]
        E1["SSRF-Safe Live Bundle Prober\nHTML -> JS Chunks Secret Scan · CORS · Headers · .env/.git/.map"]
        E2["Live Supply-Chain Audit\nregistry.npmjs.org (404 Slopsquat) + api.osv.dev (Batch CVEs)"]
        E3["TS Compiler AST & Workflow Auditor\nSinks (eval/exec) · Unverified Webhooks · Silent Catches · PR_target"]
        E4["Deterministic Scorer & Output\nWeighted 0-100 Score · Verified .patch · Cursor/Claude Fix Prompt"]
    end

    subgraph AI10["3. 10% Optional AI + Zero-Trust HITL Gate (Already Built)"]
        A1["Optional LLM Router (Groq/Gemini/Fallback)\nPrioritized Summary + Custom Patch Draft"]
        A2["Phase 2 Patch & AST Verifier + HITL Approval\nProtected Paths · Secret Guard · AST 0-Error · PR / .patch"]
    end

    subgraph Persist["4. Postgres + Shareable Proof ($0/mo)"]
        DB1["Neon Pool (Prod) / PGlite (Local & CI)\naudit_scans · audit_findings · code_patches · /report/slug"]
    end

    Input --> Core90 --> AI10 --> Persist
```

### Already Built & Retained in `packages/core`
* **Kept Directly:** `db/client.ts` (Neon `Pool` + `PGlite`), `state-machine.ts`, `connectors/hmac.ts` (incl. GitHub `sha256=`), `connectors/rate-limit.ts`, `policy/sanitizer.ts`, `policy/patch-verifier.ts`, `github/url-parser.ts`, `github/client.ts`, `github/ingest.ts`, `github/writer.ts`, `ci/actions.ts`, `agent/llm-router.ts`.
* **Clean Cleanup in Phase 6:** Remove unused v1 mock e-commerce files/tables (`orders`, `payments`, `ledger_entries`, `inventory_locks`, `store/actions.ts`, `/store` UI) once the new API & UI are wired in so the repo stays lean and single-purpose.

---

## 3. Database Schema Additions (Phase 4)

Keeping `workspaces`, `incidents`, `agent_runs`, `trace_steps`, `approval_requests`, `idempotency_keys`, `audit_logs`, `webhook_deliveries`, `rate_limit_buckets`, `ci_runs`, `repo_file_cache`, `code_patches`, and adding:
* **`audit_scans`**:
  * `id`, `workspaceId`, `incidentId`, `reportSlug` (unique shareable public ID like `aud_9f2a8c`), `targetUrl` (nullable), `repoOwner`, `repoName`, `headSha`, `ciRunId` (nullable), `score` (`0..100`), `grade` (`A..F`), `status` (`RUNNING | COMPLETED | FAILED`), `llmUsed` (`boolean`), `aiSummary` (nullable), `ideFixPrompt` (`text`), `metadataJson` (`jsonb`: headers, bundle byte counts, npm/OSV latencies, partial flags), `createdAt`.
* **`audit_findings`**:
  * `id`, `workspaceId`, `scanId`, `category` (`bundle_secret | exposed_file | http_header | cors | supply_chain_cve | slopsquat_pkg | ast_security | workflow_risk | broken_route`), `severity` (`CRITICAL | HIGH | MEDIUM | LOW | INFO`), `title`, `evidence`, `filePath` (nullable), `lineNumber` (nullable), `cveId` (nullable), `packageName` (nullable), `deductionPoints` (`integer`), `fixGuidance`, `patchable` (`boolean`), `createdAt`.

---

## 4. Remaining Phased Roadmap & Verification Gates

### Phase 4: Zero-Key Live URL Prober, SSRF Guard, `npm`/`OSV.dev` Audit & Scan Schema
**Goal:** Build the deterministic live external website prober and live package vulnerability/slopsquatting scanner (`0%` AI keys needed).
* **New Files (`packages/core/src/`):**
  * `audit/ssrf-guard.ts`: Validates URLs (`https:` strict on Vercel/prod; `http:` allowed for local loopback ONLY in explicit local test/dev flags or safe URL validator), resolves DNS (`dns.lookup(..., { all: true })`), blocks ALL private/loopback/link-local/CGNAT/metadata IPs (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`, `0.0.0.0`), and manually follows max `3` redirects re-checking every `Location` target!
  * `audit/live-prober.ts`:
    * Downloads target HTML (`<= 512 KB`), parses `<script src="...">` URLs (same-origin + CDN bundles, max `12` bundles, `<= 512 KB` each), scans live compiled JS for leaked secrets (`sk-`, `ghp_`, `github_pat_`, `AIza`, `AKIA`, `rk_live_`/`sk_live_`, Supabase service-role JWTs with `role:"service_role"`).
    * Non-destructively probes `/.env`, `/.git/HEAD`, and `.js.map` source-map exposure (`Content-Type` + valid marker verify, avoiding soft-404 HTML false positives!).
    * Audits `CSP`, `Strict-Transport-Security`, `X-Frame-Options`, `Referrer-Policy`, `CORS` (`Origin: https://untrusted-probe.example` reflection + `Access-Control-Allow-Credentials: true`), and OpenGraph metadata (`og:title`, `og:image`).
  * `audit/supply-chain.ts`:
    * Parses `package.json` `dependencies` + `devDependencies` (strips `^`/`~`/`>=` ranges cleanly for version lookup, caps at `40` packages cleanly).
    * Queries `https://registry.npmjs.org/{pkg}` (`Accept: application/vnd.npm.install-v1+json` + package age check cleanly when suspicious) to catch **404 nonexistent AI-hallucinated packages** & brand-new `<30d` packages.
    * Queries `https://api.osv.dev/v1/querybatch` in a single batch POST to report exact `GHSA-*` / `CVE-*` advisories + fixed versions!
  * Schema updates in `db/schema.ts` & `db/bootstrap.ts` (`auditScans`, `auditFindings`).
* **Verification Gate 4 (`P4.1`–`P4.6`):**
  * `P4.1` **SSRF & Redirect Rebinding Block:** `127.0.0.1`, `169.254.169.254`, `10.0.0.5`, `[::1]`, DNS resolving to `192.168.1.1`, and `302` redirecting to `169.254.169.254` all throw `SsrfBlockedError`.
  * `P4.2` **Live JS Bundle Secret Leak Detection:** Mocked live site serving `/_next/static/chunks/main.js` containing `AIzaSyFakeLeakedBrowserKey12345678901234` and a Supabase service-role JWT detects exact chunk URL + redacted secret snippet (`CRITICAL`) without exposing raw full keys publicly!
  * `P4.3` **Soft-404 Safe Exposed Path & CORS Probe:** Distinguishes a real `DB_PASSWORD=` in `/.env` (`EXPOSED`) from a Next.js catch-all HTML `200 OK` page (`NOT_EXPOSED`), and catches `Access-Control-Allow-Origin: https://untrusted-probe.example` + credentials reflection!
  * `P4.4` **Live/Mocked `npm` Slopsquatting & `OSV.dev` CVE Check:** Flags a 404 package (`ai-magic-utils-nonexistent`) as `CRITICAL` slopsquatting risk and matches real `GHSA-*` advisories from `osv.dev`.
  * `P4.5` **Schema Isolation & Zero-Key Execution:** Audit rows persist scoped strictly by `workspace_id`, with `llmUsed: false`.
  * `P4.6` **Real Live Internet Smoke Test:** Run prober live against `https://portfolio-jyt7.vercel.app/` (or `https://github.com/fahimahmed0-0/relayops`) + verify real headers, bundles, and `npm`/`osv.dev` calls!

---

### Phase 5: Deterministic TypeScript AST Auditor, Scorer, Fix-Prompt Compiler & Audit MCP v2 Tools
**Goal:** Build pure-AST security/anti-slop code auditing, transparent scoring, deterministic `.patch` + IDE prompt synthesis, and expose audit tools over MCP v2.
* **New / Updated Files (`packages/core/src/`):**
  * `audit/ast-auditor.ts`: Uses `typescript` compiler AST (`ts.createSourceFile`) across repo files (bounded top `30` key `.ts`/`.tsx`/`.js`/`.yml` files fetched from GitHub at `headSha`) to detect:
    1. Code/command injection sinks (`eval(...)`, `new Function(...)`, `child_process.exec/execSync` with dynamic input)
    2. XSS sink (`dangerouslySetInnerHTML`)
    3. Unverified API/Webhook routes (`app/api/.../route.ts` or `/webhook` handlers parsing `req.json()`/`req.text()` without HMAC/auth verification helper calls)
    4. Empty `catch {}` blocks hiding silent failures
    5. `.github/workflows/*.yml` `pull_request_target` + head checkout vulnerabilities
    6. Smart exemption: skips regex pattern definitions so security rule files don't trigger false positives!
  * `audit/audit-runner.ts` (`runProjectAudit`):
    * Orchestrates Live URL Probe + Repo Tree + Supply Chain (`npm`/`OSV.dev`) + AST Auditor with **ZERO LLM keys** -> computes exact weighted `0–100` score (`A..F`), generates a copy-paste **Cursor/Claude Fix Prompt** referencing exact findings & line numbers, generates a **mechanical verified `.patch`** (when patchable, e.g. missing Next.js `headers()` security config or `.json`/code fix) via `proposeCodePatchRecord`, and writes permanent shareable `audit_scans` + `audit_findings` rows!
    * **Optional 10% AI Layer:** If `preferredProvider !== 'fallback'` AND an API key (`GROQ_API_KEY`/`GEMINI_API_KEY`) is available, generates a sanitized plain-English executive summary (`aiSummary`) — gracefully leaving `llmUsed: false` cleanly if missing or `429`.
  * `audit/fixtures.ts`: 3 instant zero-rate-limit realistic audit snapshots (*Leaked Bundle Key SaaS*, *Hallucinated Slopsquat + Unverified Webhook App*, *Clean Hardened Repo*).
  * `mcp/ci-tools.ts` + `mcp/server.ts`: Add/unify Audit MCP v2 tools (`audit_project`, `scan_live_url`, `check_npm_supply_chain`, `read_repo_file`, `propose_code_patch`, `escalate_unrepairable_ci`).
* **Verification Gate 5 (`P5.1`–`P5.6`):**
  * `P5.1` Real TS AST catches `eval(userInput)`, `exec(\`cmd ${x}\`)`, unverified `POST` webhook handler, and empty `catch {}`.
  * `P5.2` Scanning RelayOps's own security verifier code does NOT falsely trigger on regex literals.
  * `P5.3` Full `runProjectAudit` works cleanly with ZERO LLM API keys (`score`, `ideFixPrompt`, findings, optional mechanical `.patch` persisted in Postgres).
  * `P5.4` Enabling mocked Groq `200` enriches `aiSummary`; Groq `429` leaves score/findings 100% intact without throwing.
  * `P5.5` Shareable `reportSlug` lookup works across public read boundary cleanly without leaking unrelated workspace rows.
  * `P5.6` `npm run check && npm run test` passes cleanly.

---

### Phase 6: 24-Case Benchmark (`evals/`), Next.js 16 Audit API Routes & Legacy Store Cleanup
**Goal:** Prove accuracy & zero false positives via automated benchmarks, expose all live Next.js API routes, and cleanly remove legacy simulated e-commerce code (`orders/payments`).
* **Changes:**
  * `evals/dataset.json` + `evals/run-evals.ts`: **24 curated audit & red-team cases** (leaked keys in compiled JS chunks, CORS reflection, `404` slopsquatting deps, real OSV CVEs, unverified webhook AST sinks, workflow `pull_request_target`, SSRF `169.254.169.254` attacks that MUST be blocked, prompt-injection PR logs that MUST NOT bypass `verifyCodePatch`, and clean hardened repos that MUST score `>= 90` with zero false-positive criticals!).
  * **Next.js 16 Routes (`apps/web/src/app/api/`):**
    * `POST /api/audit/run` (starts live URL + GitHub repo audit or instant snapshot, rate-limited per IP/workspace)
    * `GET /api/audit/[id]/stream` (SSE live pipeline progress events: `Bundle Probe -> Supply Chain -> AST -> Score -> Summary`)
    * `GET /api/reports/[slug]` (public read-only shareable audit scorecard JSON)
    * `POST /api/approvals/[id]/decide` (PR / `.patch` HITL approval with non-persisted PAT & `FOR UPDATE` idempotency)
    * `GET /api/patches/[id]/download` (verified `.patch` download)
    * `POST /api/webhooks/github` (`X-Hub-Signature-256` real GitHub webhook ingestion)
    * `GET /api/incidents`, `GET /api/evals`, `POST /api/evals`, `POST /api/mcp`, `POST /api/sandbox/reset`, `GET /api/health`
  * **Legacy Cleanup:** Remove unused simulated e-commerce tables (`orders`, `payments`, `ledger_entries`, `inventory_locks`), `store/actions.ts`, `/api/store`, `/api/webhooks/payments`, and v1 store tests—keeping the codebase crisp and 100% focused.
* **Verification Gate 6 (`P6.1`–`P6.5`):**
  * `P6.1` `npm run eval` passes **`24/24 (100%)`** with `100%` SSRF & prompt-injection defense and `0%` critical false positives on clean repos.
  * `P6.2` API integration tests verify SSE stream, SSRF HTTP rejection (`400`), shareable report public lookup vs workspace isolation, approval idempotency, and `.patch` download.
  * `P6.3` GitHub `sha256=` webhook integration check passes.
  * `P6.4` `POST /api/mcp` Streamable HTTP passes.
  * `P6.5` `npm run check && npm run build` builds cleanly on Next.js 16 Turbopack.

---

### Phase 7: Editorial GSAP Control Room UI, Shareable `/report/[slug]`, Playwright E2E & Live Self-Audit
**Goal:** Deliver a sharp Swiss-editorial console, permanent shareable audit report pages, real self-scan proof, Playwright E2E, and green GitHub CI.
* **UI Surfaces (`apps/web/src/`):**
  * **Primary Console (`/`):**
    * **Target Input Rail:** Live Deployment URL input (`https://...`) + optional GitHub Repo input (`owner/repo`) + **3 One-Click Snapshot Scenarios**, zero login/LLM-key friction.
    * **Live SSE Telemetry Spine (GSAP `3.15`):** Real-time SVG progress spine through *SSRF Guard -> Live JS Bundles & Headers -> npm & OSV.dev -> TS AST -> Deterministic Score*.
    * **Brutal Findings Sheet (`#f4f5f8` paper contrast):** Weighted `0–100` grade ring, severity breakdown, exact evidence snippets (`chunk URL`, `CVE ID`, `file:line`), **1-Click "Copy Fix Prompt for Cursor/Claude"**, **Share Report Link**, and optional **Verified `.patch` / Open GitHub PR** drawer!
  * **Shareable Report Page (`/report/[slug]`):** Clean public URL anyone (founders, recruiters, teams) can open directly to inspect verified findings & evidence.
  * **Eval Arena (`/evals`):** 24-case deterministic + red-team benchmark scorecard (`SSRF Block %`, `Prompt Injection Block %`, `Zero-Key Coverage`, p50/p95 timing).
* **Verification Gate 7 (`P7.1`–`P7.5`):**
  * `P7.1` Playwright E2E tests full audit run -> live SSE trace -> score sheet -> copy fix prompt -> `.patch` download -> `/report/[slug]` public render -> injection `BLOCKED`.
  * `P7.2` Visual browser inspection at `1440x900` (desktop) and `390x844` (mobile) confirming clean contrast, typography, GSAP transitions, and zero overflow.
  * `P7.3` **Live Self-Audit Verification:** Scan real public URL `https://portfolio-jyt7.vercel.app/` and GitHub repo `fahimahmed0-0/relayops` locally without errors.
  * `P7.4` Full clean pass of `npm run check && npm run test && npm run eval && npm run build && npm run test:e2e`.
  * `P7.5` Commit & push to `fahimahmed0-0/relayops` + verify green GitHub Actions CI (`gh run watch`).
