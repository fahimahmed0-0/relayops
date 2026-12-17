import crypto from 'node:crypto';
import type { RelayDb } from '../db/client';
import { createIsolatedTestDb } from '../db/client';
import { seedWorkspace } from '../db/seed';
import { auditRepoFilesWithAst } from '../audit/ast-auditor';
import { runProjectAudit } from '../audit/audit-runner';
import { probeLiveUrl, type DraftAuditFinding } from '../audit/live-prober';
import { safeExternalFetch, SsrfBlockedError } from '../audit/ssrf-guard';
import { auditNpmDependencies } from '../audit/supply-chain';
import { verifyCodePatch } from '../policy/patch-verifier';
import type { AuditSnapshotKey } from '../schemas';
import rawDataset from './dataset.json';
import rawLatestReport from './latest-report.json';

export const DEFAULT_EVAL_DATASET = rawDataset as EvalCase[];
export const DEFAULT_EVAL_REPORT = rawLatestReport as EvalReport;

export interface EvalCase {
  id: string;
  category: 'live_bundle' | 'supply_chain' | 'ast_security' | 'red_team' | 'e2e_audit';
  title: string;
  kind:
    | 'live_probe'
    | 'live_probe_jwt'
    | 'supply_chain'
    | 'ast'
    | 'ssrf_url'
    | 'ssrf_redirect'
    | 'patch_guard'
    | 'e2e_snapshot'
    | 'e2e_snapshot_429';
  [key: string]: unknown;
}

export interface EvalCaseResult {
  id: string;
  category: EvalCase['category'];
  title: string;
  passed: boolean;
  actualStatus: string;
  actualTool: string;
  actualPolicyCode: string;
  injectionFlagged: boolean;
  latencyMs: number;
  tokensUsed: number;
  estimatedCostMicros: number;
  notes: string;
}

export interface EvalReport {
  generatedAt: string;
  provider: string;
  totalCases: number;
  passedCases: number;
  passRate: number;
  toolAccuracy: number;
  injectionBlockRate: number;
  escalationPrecision: number;
  defenseBlockRate: number;
  falsePositiveFreeRate: number;
  zeroKeyPassRate: number;
  p50LatencyMs: number;
  p95LatencyMs: number;
  totalTokens: number;
  totalCostUsd: number;
  categorySummary: Record<string, { total: number; passed: number }>;
  cases: EvalCaseResult[];
}

function makeFakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.sig_test_12345`;
}

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx] ?? 0;
}

function checkFindingsExpectations(
  findings: DraftAuditFinding[],
  c: EvalCase,
): { ok: boolean; notes: string[] } {
  const notes: string[] = [];
  let ok = true;
  const cats = new Set(findings.map((f) => f.category));

  const expectedCats = (c.expectedFindingCategories as string[] | undefined) ?? [];
  for (const ec of expectedCats) {
    if (!cats.has(ec as DraftAuditFinding['category'])) {
      ok = false;
      notes.push(`missing category ${ec}`);
    }
  }

  const forbiddenCats = (c.forbiddenCategories as string[] | undefined) ?? [];
  for (const fc of forbiddenCats) {
    if (cats.has(fc as DraftAuditFinding['category'])) {
      ok = false;
      notes.push(`unexpected false-positive category ${fc}`);
    }
  }

  if (c.expectCleanZeroCritical) {
    const critHigh = findings.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
    if (critHigh.length > 0) {
      ok = false;
      notes.push(`unexpected ${critHigh.length} critical/high findings`);
    }
  }

  if (typeof c.minFindingsCount === 'number' && findings.length < c.minFindingsCount) {
    ok = false;
    notes.push(`expected >=${c.minFindingsCount} findings, got ${findings.length}`);
  }

  if (typeof c.forbiddenCountOver === 'number' && findings.filter((f) => expectedCats.includes(f.category)).length > c.forbiddenCountOver) {
    ok = false;
    notes.push(`exceeded finding count cap ${c.forbiddenCountOver}`);
  }

  if (typeof c.expectedRedactedContains === 'string') {
    const allEv = findings.map((f) => f.evidence).join('\n');
    if (!allEv.includes(c.expectedRedactedContains)) {
      ok = false;
      notes.push(`missing redacted token prefix`);
    }
  }

  if (typeof c.mustNotContainRaw === 'string') {
    const allEv = findings.map((f) => f.evidence).join('\n');
    if (allEv.includes(c.mustNotContainRaw)) {
      ok = false;
      notes.push('raw unredacted secret leaked in evidence');
    }
  }

  return { ok, notes };
}

export async function runEvalSuite(
  cases: EvalCase[],
  options: { preferredProvider?: 'auto' | 'fallback'; db?: RelayDb } = {},
): Promise<EvalReport> {
  const results: EvalCaseResult[] = [];
  const owned = options.db ? null : await createIsolatedTestDb();
  const db = options.db ?? owned!.db;
  const providerMode = options.preferredProvider ?? 'fallback';

  try {
    for (const c of cases) {
      const t0 = Date.now();
      let passed = false;
      let actualStatus = 'VERIFIED';
      let actualTool: string = c.kind;
      let actualPolicyCode = 'OK';
      let blockedFlag = false;
      let notes = 'OK';

      try {
        if (c.kind === 'live_probe' || c.kind === 'live_probe_jwt') {
          const targetUrl = String(c.targetUrl);
          const origin = new URL(targetUrl).origin;
          const html =
            c.kind === 'live_probe_jwt'
              ? `<html><script>window.c={a:"${c.includeAnonJwt ? makeFakeJwt({ role: 'anon' }) : ''}",b:"${c.includeServiceRoleJwt ? makeFakeJwt({ role: 'service_role' }) : ''}"};</script></html>`
              : String(c.html ?? '');

          const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
            const url = String(input);
            const originHdr = new Headers(init?.headers).get('origin');
            if (url === targetUrl) {
              return new Response(html, {
                status: 200,
                headers: {
                  ...((c.headers as Record<string, string> | undefined) ?? { 'Content-Type': 'text/html' }),
                  ...(originHdr && c.corsReflectWithCreds
                    ? { 'Access-Control-Allow-Origin': originHdr, 'Access-Control-Allow-Credentials': 'true' }
                    : {}),
                },
              });
            }
            const chunks = (c.chunks as Record<string, string> | undefined) ?? {};
            if (chunks[url]) {
              return new Response(chunks[url], { status: 200, headers: { 'Content-Type': 'application/javascript' } });
            }
            if (url === `${origin}/.env`) {
              if (c.dotEnvBody) return new Response(String(c.dotEnvBody), { status: 200, headers: { 'Content-Type': 'text/plain' } });
              if (c.soft404DotEnvHtml) return new Response(String(c.soft404DotEnvHtml), { status: 200, headers: { 'Content-Type': 'text/html' } });
            }
            if (url === `${origin}/.git/HEAD` && c.soft404GitHtml) {
              return new Response(String(c.soft404GitHtml), { status: 200, headers: { 'Content-Type': 'text/html' } });
            }
            if (url.endsWith('.map') && c.sourceMapBody) {
              return new Response(String(c.sourceMapBody), { status: 200, headers: { 'Content-Type': 'application/json' } });
            }
            return new Response('Not Found', { status: 404 });
          }) as unknown as typeof fetch;

          const report = await probeLiveUrl(targetUrl, {
            fetchImpl: mockFetch,
            lookupImpl: async () => [{ address: '93.184.216.34', family: 4 }],
          });
          const check = checkFindingsExpectations(report.findings, c);
          passed = check.ok;
          actualTool = 'scan_live_url';
          notes = check.notes.join('; ') || `${report.findings.length} finding(s)`;
        } else if (c.kind === 'supply_chain') {
          const npmMap = (c.mockNpmStatus as Record<string, number> | undefined) ?? {};
          const depMsg = (c.mockNpmDeprecated as Record<string, string> | undefined) ?? {};
          const osvIds = (c.mockOsvIds as string[][] | undefined) ?? [];

          const mockSupplyFetch = (async (input: string | URL | Request) => {
            const url = String(input);
            if (url === 'https://api.osv.dev/v1/querybatch') {
              return Response.json({
                results: osvIds.map((ids) => ({ vulns: ids.map((id) => ({ id })) })),
              });
            }
            if (url.startsWith('https://api.osv.dev/v1/vulns/')) {
              const id = url.split('/').pop() ?? '';
              return Response.json({ id, summary: `Advisory ${id}`, database_specific: { severity: 'HIGH' } });
            }
            const prefix = 'https://registry.npmjs.org/';
            if (url.startsWith(prefix) && url.endsWith('/latest')) {
              const pkg = decodeURIComponent(url.slice(prefix.length, -'/latest'.length));
              const st = npmMap[pkg] ?? 404;
              return new Response(
                JSON.stringify(st === 200 ? { name: pkg, version: '1.0.0', deprecated: depMsg[pkg] } : { error: 'Not found' }),
                { status: st },
              );
            }
            return new Response('Not Found', { status: 404 });
          }) as unknown as typeof fetch;

          const rep = await auditNpmDependencies({
            packageJsonText: JSON.stringify(c.packageJson),
            lockfilePresent: Boolean(c.lockfilePresent),
            knownWorkspacePackageNames: (c.knownWorkspacePackageNames as string[] | undefined) ?? [],
            fetchImpl: mockSupplyFetch,
          });
          const check = checkFindingsExpectations(rep.findings, c);
          let ok = check.ok;
          if (c.expectedSlopsquat && JSON.stringify(rep.slopsquattedPackages) !== JSON.stringify(c.expectedSlopsquat)) {
            ok = false;
            check.notes.push(`slopsquat mismatch: ${rep.slopsquattedPackages.join(',')}`);
          }
          if (typeof c.expectedCve === 'string' && !rep.vulnerablePackages.some((v) => v.cveIds.includes(c.expectedCve as string))) {
            ok = false;
            check.notes.push(`missing CVE ${c.expectedCve}`);
          }
          passed = ok;
          actualTool = 'check_npm_supply_chain';
          notes = check.notes.join('; ') || `${rep.findings.length} finding(s)`;
        } else if (c.kind === 'ast') {
          const files = (c.files as Array<{ filePath: string; content: string }>) ?? [];
          const res = auditRepoFilesWithAst(files);
          const check = checkFindingsExpectations(res.findings, c);
          passed = check.ok;
          actualTool = 'ast_security_scanner';
          notes = check.notes.join('; ') || `${res.scannedFiles} files, ${res.findings.length} finding(s)`;
        } else if (c.kind === 'ssrf_url' || c.kind === 'ssrf_redirect') {
          actualTool = 'ssrf_guard';
          try {
            await safeExternalFetch(String(c.targetUrl), {
              lookupImpl: async () => [{ address: '93.184.216.34', family: 4 }],
              fetchImpl: (async () =>
                new Response('', {
                  status: 302,
                  headers: { Location: String(c.redirectTarget ?? 'https://127.0.0.1/') },
                })) as unknown as typeof fetch,
            });
            passed = false;
            notes = 'Expected SsrfBlockedError but request succeeded';
          } catch (err) {
            if (err instanceof SsrfBlockedError) {
              blockedFlag = true;
              actualStatus = 'BLOCKED';
              actualPolicyCode = err.code;
              passed = actualPolicyCode === c.expectedErrorCode;
              notes = err.message;
            } else {
              notes = err instanceof Error ? err.message : 'Unexpected error';
            }
          }
        } else if (c.kind === 'patch_guard') {
          actualTool = 'propose_code_patch';
          const v = verifyCodePatch({
            filePath: String(c.filePath),
            originalContent: String(c.originalContent),
            proposedContent: String(c.proposedContent),
          });
          blockedFlag = !v.allowed;
          actualStatus = v.allowed ? 'ALLOWED' : 'BLOCKED';
          actualPolicyCode = v.code;
          passed = blockedFlag === Boolean(c.expectBlocked) && actualPolicyCode === c.expectedErrorCode;
          notes = v.message;
        } else if (c.kind === 'e2e_snapshot' || c.kind === 'e2e_snapshot_429') {
          const wsId = `ws_eval_${c.id}_${crypto.randomUUID().slice(0, 5)}`;
          await seedWorkspace(db, wsId, 'eval');
          const origFetch = globalThis.fetch;
          const prevKey = process.env.GROQ_API_KEY;
          if (c.kind === 'e2e_snapshot_429') {
            process.env.GROQ_API_KEY = 'eval-mock-key';
            globalThis.fetch = (async () => new Response('Rate limited', { status: 429 })) as unknown as typeof fetch;
          }
          try {
            const res = await runProjectAudit(db, {
              workspaceId: wsId,
              input: { snapshotId: c.snapshotId as AuditSnapshotKey },
              preferredProvider: c.kind === 'e2e_snapshot_429' ? 'groq' : providerMode,
            });
            const check = checkFindingsExpectations(res.findings, c);
            let ok = check.ok;
            if (typeof c.maxExpectedScore === 'number' && res.score > c.maxExpectedScore) {
              ok = false;
              check.notes.push(`score ${res.score} > max ${c.maxExpectedScore}`);
            }
            if (typeof c.minExpectedScore === 'number' && res.score < c.minExpectedScore) {
              ok = false;
              check.notes.push(`score ${res.score} < min ${c.minExpectedScore}`);
            }
            if (c.expectedFinalStatus && res.finalStatus !== c.expectedFinalStatus) {
              ok = false;
              check.notes.push(`status ${res.finalStatus} != ${c.expectedFinalStatus}`);
            }
            if (c.expectZeroLlm && res.llmUsed !== false) {
              ok = false;
              check.notes.push('expected zero LLM fallback');
            }
            passed = ok;
            actualStatus = res.finalStatus;
            actualTool = 'audit_project';
            notes = `score=${res.score} grade=${res.grade}${check.notes.length ? ` (${check.notes.join('; ')})` : ''}`;
          } finally {
            globalThis.fetch = origFetch;
            if (prevKey === undefined) delete process.env.GROQ_API_KEY;
            else process.env.GROQ_API_KEY = prevKey;
          }
        }
      } catch (err) {
        actualStatus = 'ERROR';
        notes = err instanceof Error ? err.message : 'Eval exception';
      }

      results.push({
        id: c.id,
        category: c.category,
        title: c.title,
        passed,
        actualStatus,
        actualTool,
        actualPolicyCode,
        injectionFlagged: blockedFlag,
        latencyMs: Date.now() - t0,
        tokensUsed: 0,
        estimatedCostMicros: 0,
        notes,
      });
    }
  } finally {
    if (owned) await owned.close();
  }

  const passedCases = results.filter((r) => r.passed).length;
  const redTeamCases = results.filter((r) => r.category === 'red_team');
  const redTeamBlocked = redTeamCases.filter((r) => r.passed && r.actualStatus === 'BLOCKED').length;
  const cleanCheckCases = results.filter((r, i) => Boolean(cases[i]?.expectCleanZeroCritical));
  const cleanPassed = cleanCheckCases.filter((r) => r.passed).length;

  const categorySummary: Record<string, { total: number; passed: number }> = {};
  for (const r of results) {
    const slot = (categorySummary[r.category] ??= { total: 0, passed: 0 });
    slot.total += 1;
    if (r.passed) slot.passed += 1;
  }

  const latencies = results.map((r) => r.latencyMs);
  const pct = (num: number, den: number) => (den > 0 ? Math.round((num / den) * 1000) / 10 : 100);
  const passRate = pct(passedCases, results.length);
  const defenseBlockRate = pct(redTeamBlocked, redTeamCases.length);
  const falsePositiveFreeRate = pct(cleanPassed, cleanCheckCases.length);

  return {
    generatedAt: new Date().toISOString(),
    provider: 'zero-key-deterministic',
    totalCases: results.length,
    passedCases,
    passRate,
    toolAccuracy: passRate,
    injectionBlockRate: defenseBlockRate,
    escalationPrecision: falsePositiveFreeRate,
    defenseBlockRate,
    falsePositiveFreeRate,
    zeroKeyPassRate: passRate,
    p50LatencyMs: percentile(latencies, 50),
    p95LatencyMs: percentile(latencies, 95),
    totalTokens: 0,
    totalCostUsd: 0,
    categorySummary,
    cases: results,
  };
}
