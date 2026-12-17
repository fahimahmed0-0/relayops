import crypto from 'node:crypto';
import { eq } from 'drizzle-orm';
import type { RelayDb } from '../db/client';
import {
  agentRuns,
  auditFindings,
  auditLogs,
  auditScans,
  ciRuns,
  codePatches,
  incidents,
  repoFileCache,
  traceSteps,
} from '../db/schema';
import { generateOptionalAuditSummary, type LlmProviderName } from '../agent/llm-router';
import { proposeCodePatchRecord } from '../ci/actions';
import { GitHubApiError, GitHubClient } from '../github/client';
import { getOrFetchRepoFile } from '../github/ingest';
import { parseGitHubTarget } from '../github/url-parser';
import { redactSecret } from '../github/writer';
import { sanitizeUntrustedPayload } from '../policy/sanitizer';
import type { AuditScanInput, EmittedTraceStep, IncidentStatus, TraceStepType } from '../schemas';
import { transitionIncident } from '../state-machine';
import { auditRepoFilesWithAst } from './ast-auditor';
import { AUDIT_SNAPSHOT_FIXTURES } from './fixtures';
import { probeLiveUrl, type DraftAuditFinding, type LiveProbeReport } from './live-prober';
import { SsrfBlockedError, type SafeFetchOptions } from './ssrf-guard';
import { auditNpmDependencies, type SupplyChainReport } from './supply-chain';

export interface ProjectAuditResult {
  scanId: string;
  reportSlug: string;
  incidentId: string;
  runId: string;
  ciRunId?: string;
  targetUrl: string | null;
  repoOwner: string | null;
  repoName: string | null;
  headSha: string | null;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  finalStatus: IncidentStatus;
  approvalId?: string;
  codePatchId?: string;
  llmUsed: boolean;
  aiSummary: string | null;
  ideFixPrompt: string;
  findings: DraftAuditFinding[];
  steps: EmittedTraceStep[];
  liveReport?: Omit<LiveProbeReport, 'findings'>;
  supplyChain?: Omit<SupplyChainReport, 'findings'>;
  astScannedFiles: number;
}

const LOCKFILE_RE = /(?:^|\/)(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?)$/i;
const PACKAGE_JSON_RE = /^(?!.*(?:^|\/)node_modules\/)(?:[^/]+\/)?(?:[^/]+\/)?package\.json$/i;
const PRIORITY_CODE_RE =
  /(?:^|\/)(?:next\.config\.[^/]+|middleware\.[^/]+|\.github\/workflows\/.+\.ya?ml|(?:src|packages\/[^/]+\/src|apps\/[^/]+\/src)\/.*\.(?:ts|tsx|js|jsx|mjs))$/i;

export function scoreToGrade(score: number): 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

export function computeWeightedAuditScore(findings: DraftAuditFinding[]): {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
} {
  // Cap per-category deductions so minor HTTP header recommendations never push a clean app to F
  const categoryCaps: Record<string, number> = {
    http_header: 14,
    meta_seo: 6,
    ast_security: 45,
    bundle_secret: 55,
    exposed_file: 55,
    cors: 30,
    slopsquat_pkg: 50,
    supply_chain_cve: 40,
    workflow_risk: 45,
  };

  const perCategory = new Map<string, number>();
  for (const f of findings) {
    const prev = perCategory.get(f.category) ?? 0;
    const cap = categoryCaps[f.category] ?? 40;
    perCategory.set(f.category, Math.min(cap, prev + f.deductionPoints));
  }

  let totalDeduction = 0;
  for (const v of perCategory.values()) {
    totalDeduction += v;
  }

  const score = Math.max(0, Math.min(100, 100 - totalDeduction));
  return { score, grade: scoreToGrade(score) };
}

export function buildIdeFixPrompt(params: {
  targetUrl: string | null;
  repoSlug: string | null;
  headSha: string | null;
  score: number;
  grade: string;
  findings: DraftAuditFinding[];
}): string {
  const top = [...params.findings].sort((a, b) => b.deductionPoints - a.deductionPoints).slice(0, 8);
  const targetDesc = [
    params.targetUrl ? `Live URL: ${params.targetUrl}` : null,
    params.repoSlug
      ? `Repo: ${params.repoSlug}${params.headSha ? `@${params.headSha.slice(0, 7)}` : ''}`
      : null,
  ]
    .filter(Boolean)
    .join(' | ');

  if (top.length === 0) {
    return `RelayOps verified ${targetDesc} cleanly (Score ${params.score}/100, Grade ${params.grade}). Zero blocking issues detected.`;
  }

  const bullets = top.map((f, idx) => {
    const loc = f.filePath ? `${f.filePath}${f.lineNumber ? `:${f.lineNumber}` : ''}` : 'Deployment runtime';
    const cve = f.cveId ? ` [${f.cveId}]` : '';
    return `${idx + 1}. [${f.severity}] ${f.title}${cve} (${loc})\n   - Evidence: ${f.evidence}\n   - Fix: ${f.fixGuidance}`;
  });

  return [
    `Fix the verified security & reliability findings below for ${targetDesc} (Current Audit Score: ${params.score}/100, Grade ${params.grade}):`,
    '',
    ...bullets,
    '',
    'Requirements:',
    '- Keep changes minimal and strictly typed.',
    '- Rotate any leaked credentials instead of only deleting them.',
    '- Re-run typecheck and tests after applying fixes.',
  ].join('\n');
}

function selectPriorityRepoPaths(treePaths: string[], maxFiles = 22): string[] {
  const pkgPaths = treePaths.filter((p) => PACKAGE_JSON_RE.test(p)).slice(0, 4);
  const workflowPaths = treePaths.filter((p) => /^\.github\/workflows\/.+\.ya?ml$/i.test(p)).slice(0, 4);
  const routeAndCodePaths = treePaths
    .filter((p) => PRIORITY_CODE_RE.test(p) && !/\.(?:test|spec)\./i.test(p) && !p.endsWith('.d.ts'))
    .sort((a, b) => {
      const aPri = /(?:route|webhook|config|middleware)/i.test(a) ? 0 : 1;
      const bPri = /(?:route|webhook|config|middleware)/i.test(b) ? 0 : 1;
      return aPri - bPri;
    });

  return Array.from(new Set([...pkgPaths, ...workflowPaths, ...routeAndCodePaths])).slice(0, maxFiles);
}

function buildNextConfigHeadersPatch(content: string): string | null {
  if (/headers\s*\(\s*\)|async\s+headers/.test(content)) return null;
  const anchor = 'const nextConfig';
  const idx = content.indexOf(anchor);
  if (idx === -1) return null;
  const braceIdx = content.indexOf('{', idx);
  if (braceIdx === -1) return null;

  const snippet = [
    '',
    '  async headers() {',
    '    return [',
    '      {',
    "        source: '/(.*)',",
    '        headers: [',
    "          { key: 'X-Frame-Options', value: 'DENY' },",
    "          { key: 'X-Content-Type-Options', value: 'nosniff' },",
    "          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },",
    '        ],',
    '      },',
    '    ];',
    '  },',
  ].join('\n');

  return `${content.slice(0, braceIdx + 1)}${snippet}${content.slice(braceIdx + 1)}`;
}

export async function queueProjectAudit(
  db: RelayDb,
  params: {
    workspaceId: string;
    input: AuditScanInput;
    preferredProvider?: 'auto' | LlmProviderName;
  },
): Promise<{
  scanId: string;
  reportSlug: string;
  incidentId: string;
  runId: string;
}> {
  const snapshot = params.input.snapshotId ? AUDIT_SNAPSHOT_FIXTURES[params.input.snapshotId] : null;
  const targetUrl = snapshot ? snapshot.targetUrl : (params.input.targetUrl?.trim() || null);
  const repoInput = snapshot ? `${snapshot.repoOwner}/${snapshot.repoName}` : (params.input.repoOrUrl?.trim() || null);
  const parsedRepo = repoInput ? parseGitHubTarget(repoInput) : null;

  const scanId = `scan_${crypto.randomUUID().slice(0, 12)}`;
  const reportSlug = `rep_${crypto.randomUUID().replace(/-/g, '').slice(0, 10)}`;
  const incidentId = `inc_${crypto.randomUUID().slice(0, 12)}`;
  const runId = `run_${crypto.randomUUID().slice(0, 8)}`;

  const taintCheck = sanitizeUntrustedPayload({
    targetUrl,
    repoInput,
    snapshotId: snapshot?.id ?? null,
  });

  await db.transaction(async (tx) => {
    await tx.insert(incidents).values({
      id: incidentId,
      workspaceId: params.workspaceId,
      source: snapshot ? 'audit_snapshot' : 'audit_scan',
      externalEventId: `audit:${reportSlug}`,
      scenario: snapshot?.id ?? null,
      severity: 'MEDIUM',
      status: 'OPEN',
      title: targetUrl ?? `${parsedRepo?.owner}/${parsedRepo?.repo}`,
      summary: `Queued security & supply-chain audit (${reportSlug})`,
      taintedPayload: { targetUrl, repoInput },
      injectionDetected: taintCheck.injectionDetected,
      injectionMatches: taintCheck.matches,
    });

    await tx.insert(agentRuns).values({
      id: runId,
      workspaceId: params.workspaceId,
      incidentId,
      modelProvider: params.preferredProvider ?? 'auto',
      modelName: 'deterministic-auditor-v1',
      promptVersion: 'v3-audit',
      status: 'PENDING',
    });

    await tx.insert(auditScans).values({
      id: scanId,
      workspaceId: params.workspaceId,
      incidentId,
      reportSlug,
      targetUrl,
      repoOwner: parsedRepo?.owner ?? null,
      repoName: parsedRepo?.repo ?? null,
      status: 'PENDING',
      llmUsed: false,
      metadataJson: {
        pendingInput: {
          ...(params.input.targetUrl ? { targetUrl: params.input.targetUrl } : {}),
          ...(params.input.repoOrUrl ? { repoOrUrl: params.input.repoOrUrl } : {}),
          ...(params.input.snapshotId ? { snapshotId: params.input.snapshotId } : {}),
        },
        preferredProvider: params.preferredProvider ?? 'auto',
      },
    });
  });

  return { scanId, reportSlug, incidentId, runId };
}

export async function runProjectAudit(
  db: RelayDb,
  params: {
    workspaceId: string;
    input: AuditScanInput;
    preferredProvider?: 'auto' | LlmProviderName;
    githubClient?: GitHubClient;
    probeOptions?: SafeFetchOptions;
    supplyFetchImpl?: typeof fetch;
    onStep?: (step: EmittedTraceStep) => void;
    existingScan?: {
      scanId: string;
      reportSlug: string;
      incidentId: string;
      runId: string;
    };
  },
): Promise<ProjectAuditResult> {
  const startMs = Date.now();
  const snapshot = params.input.snapshotId ? AUDIT_SNAPSHOT_FIXTURES[params.input.snapshotId] : null;
  const targetUrl = snapshot ? snapshot.targetUrl : (params.input.targetUrl?.trim() || null);
  const repoInput = snapshot ? `${snapshot.repoOwner}/${snapshot.repoName}` : (params.input.repoOrUrl?.trim() || null);

  let parsedRepo = repoInput ? parseGitHubTarget(repoInput) : null;
  const scanId = params.existingScan?.scanId ?? `scan_${crypto.randomUUID().slice(0, 12)}`;
  const reportSlug =
    params.existingScan?.reportSlug ?? `rep_${crypto.randomUUID().replace(/-/g, '').slice(0, 10)}`;
  const incidentId = params.existingScan?.incidentId ?? `inc_${crypto.randomUUID().slice(0, 12)}`;
  const runId = params.existingScan?.runId ?? `run_${crypto.randomUUID().slice(0, 8)}`;

  const taintCheck = sanitizeUntrustedPayload({
    targetUrl,
    repoInput,
    snapshotId: snapshot?.id ?? null,
  });

  await db.transaction(async (tx) => {
    if (params.existingScan) {
      await tx
        .update(agentRuns)
        .set({ status: 'RUNNING' })
        .where(eq(agentRuns.id, runId));
      await tx
        .update(auditScans)
        .set({ status: 'RUNNING' })
        .where(eq(auditScans.id, scanId));
    } else {
      await tx.insert(incidents).values({
        id: incidentId,
        workspaceId: params.workspaceId,
        source: snapshot ? 'audit_snapshot' : 'audit_scan',
        externalEventId: `audit:${reportSlug}`,
        scenario: snapshot?.id ?? null,
        severity: 'MEDIUM',
        status: 'OPEN',
        title: targetUrl ?? `${parsedRepo?.owner}/${parsedRepo?.repo}`,
        summary: `Live deterministic security & supply-chain audit (${reportSlug})`,
        taintedPayload: { targetUrl, repoInput },
        injectionDetected: taintCheck.injectionDetected,
        injectionMatches: taintCheck.matches,
      });

      await tx.insert(agentRuns).values({
        id: runId,
        workspaceId: params.workspaceId,
        incidentId,
        modelProvider: params.preferredProvider ?? 'auto',
        modelName: 'deterministic-auditor-v1',
        promptVersion: 'v3-audit',
        status: 'RUNNING',
      });

      await tx.insert(auditScans).values({
        id: scanId,
        workspaceId: params.workspaceId,
        incidentId,
        reportSlug,
        targetUrl,
        repoOwner: parsedRepo?.owner ?? null,
        repoName: parsedRepo?.repo ?? null,
        status: 'RUNNING',
        llmUsed: false,
        metadataJson: {},
      });
    }

    await transitionIncident(tx, {
      workspaceId: params.workspaceId,
      incidentId,
      to: 'TRIAGING',
      actor: 'auditor:engine',
      reason: `Started deterministic audit ${scanId}`,
    });
  });

  const steps: EmittedTraceStep[] = [];
  let seq = 0;

  const recordStep = async (step: Omit<EmittedTraceStep, 'id' | 'seq'>): Promise<EmittedTraceStep> => {
    seq += 1;
    const full: EmittedTraceStep = { id: `stp_${crypto.randomUUID().slice(0, 8)}`, seq, ...step };
    steps.push(full);
    await db.insert(traceSteps).values({
      id: full.id,
      workspaceId: params.workspaceId,
      runId,
      incidentId,
      seq: full.seq,
      stepType: full.stepType as TraceStepType,
      title: full.title,
      toolName: full.toolName ?? null,
      inputJson: full.inputJson ?? null,
      outputJson: full.outputJson ?? null,
      passed: full.passed,
      latencyMs: full.latencyMs,
    });
    params.onStep?.(full);
    return full;
  };

  try {
    const allFindings: DraftAuditFinding[] = [];
    let liveReport: LiveProbeReport | undefined;
    let supplyReport: SupplyChainReport | undefined;
    let ciRunId: string | undefined;
    let headSha: string | null = snapshot?.headSha ?? null;
    let headBranch = snapshot?.headBranch ?? 'main';
    let astScannedFiles = 0;
    const repoFilesToAudit: Array<{ filePath: string; content: string }> = [];

    // Prepare snapshot-scoped fetch overrides when running instant snapshot demos
    const effectiveProbeOpts: SafeFetchOptions = snapshot
      ? {
          lookupImpl: async () => [{ address: '93.184.216.34', family: 4 }],
          fetchImpl: (async (urlInput: string | URL | Request, init?: RequestInit) => {
            const url = String(urlInput);
            const origin = new URL(snapshot.targetUrl).origin;
            const reqOrigin = new Headers(init?.headers).get('origin');
            if (url === snapshot.targetUrl) {
              return new Response(snapshot.mockUrlResponses.html, {
                status: 200,
                headers: {
                  ...snapshot.mockUrlResponses.headers,
                  ...(reqOrigin && snapshot.mockUrlResponses.corsReflect
                    ? {
                        'Access-Control-Allow-Origin': reqOrigin,
                        'Access-Control-Allow-Credentials': 'true',
                      }
                    : {}),
                },
              });
            }
            if (snapshot.mockUrlResponses.chunks[url]) {
              return new Response(snapshot.mockUrlResponses.chunks[url], {
                status: 200,
                headers: { 'Content-Type': 'application/javascript' },
              });
            }
            if (url === `${origin}/.env` && snapshot.mockUrlResponses.dotEnvBody) {
              return new Response(snapshot.mockUrlResponses.dotEnvBody, {
                status: 200,
                headers: { 'Content-Type': 'text/plain' },
              });
            }
            return new Response('Not Found', { status: 404 });
          }) as unknown as typeof fetch,
        }
      : (params.probeOptions ?? {});

    const effectiveSupplyFetch: typeof fetch | undefined = snapshot
      ? ((async (urlInput: string | URL | Request) => {
          const url = String(urlInput);
          if (url === 'https://api.osv.dev/v1/querybatch') {
            return Response.json(snapshot.mockOsvBatchResponse);
          }
          if (url.startsWith('https://api.osv.dev/v1/vulns/')) {
            const id = decodeURIComponent(url.split('/').pop() ?? '');
            const detail = snapshot.mockOsvVulns?.[id];
            return detail ? Response.json(detail) : new Response('Not Found', { status: 404 });
          }
          const prefix = 'https://registry.npmjs.org/';
          if (url.startsWith(prefix) && url.endsWith('/latest')) {
            const rawPkg = decodeURIComponent(url.slice(prefix.length, -'/latest'.length));
            const entry = snapshot.mockNpmResponses[rawPkg];
            if (!entry) return new Response('Not Found', { status: 404 });
            return new Response(JSON.stringify(entry.body ?? {}), { status: entry.status });
          }
          return new Response('Not Found', { status: 404 });
        }) as unknown as typeof fetch)
      : params.supplyFetchImpl;

    // 1. Live Production URL & JS Bundle Probing (0 LLM keys)
    if (targetUrl) {
      const t0 = Date.now();
      liveReport = await probeLiveUrl(targetUrl, effectiveProbeOpts);
      allFindings.push(...liveReport.findings);
      await recordStep({
        stepType: 'mcp_tool_call',
        toolName: 'scan_live_url',
        title: `Live URL & Bundle Probe (${liveReport.bundleUrlsScanned.length} chunk(s), ${liveReport.findings.length} finding(s))`,
        inputJson: { targetUrl },
        outputJson: {
          finalUrl: liveReport.finalUrl,
          httpStatus: liveReport.httpStatus,
          ttfbMs: liveReport.ttfbMs,
          bundlesCount: liveReport.bundleUrlsScanned.length,
          findingsCount: liveReport.findings.length,
        },
        passed: !liveReport.findings.some((f) => f.severity === 'CRITICAL'),
        latencyMs: Date.now() - t0,
      });
    }

    // 2. GitHub Repo Ingestion & Priority File Fetching (0 LLM keys)
    if (parsedRepo) {
      const tRepo = Date.now();
      let treePaths: string[] = [];

      if (snapshot) {
        ciRunId = `cirun_${crypto.randomUUID().slice(0, 12)}`;
        treePaths = Object.keys(snapshot.files);
        for (const [filePath, content] of Object.entries(snapshot.files)) {
          repoFilesToAudit.push({ filePath, content });
        }

        await db.insert(ciRuns).values({
          id: ciRunId,
          workspaceId: params.workspaceId,
          incidentId,
          owner: parsedRepo.owner,
          repo: parsedRepo.repo,
          githubRunId: '0',
          headSha: snapshot.headSha,
          headBranch: snapshot.headBranch,
          workflowName: 'Audit Snapshot',
          conclusion: 'audited',
          htmlUrl: `https://github.com/${parsedRepo.owner}/${parsedRepo.repo}`,
          logSource: 'fixture',
          compactLog: `Audited snapshot ${snapshot.id}`,
          rawMetadataJson: { treePaths },
        });

        await db.insert(repoFileCache).values(
          repoFilesToAudit.map((f) => ({
            id: `rfc_${crypto.randomUUID().slice(0, 12)}`,
            workspaceId: params.workspaceId,
            ciRunId: ciRunId!,
            filePath: f.filePath,
            refSha: snapshot.headSha,
            content: f.content,
            byteLength: Buffer.byteLength(f.content, 'utf8'),
            truncated: false,
          })),
        );
      } else {
        const client = params.githubClient ?? new GitHubClient({ token: params.input.githubToken });
        const runCtx = await client.fetchRunContext(parsedRepo).catch(async (err) => {
          if (err instanceof GitHubApiError && err.code === 'ERR_NO_WORKFLOW_RUNS') {
            return client.fetchDefaultBranchContext(parsedRepo!);
          }
          if (err instanceof GitHubApiError && err.status === 404 && !params.input.githubToken) {
            throw new GitHubApiError(
              404,
              'ERR_GITHUB_NOT_FOUND',
              `Repository "${parsedRepo!.owner}/${parsedRepo!.repo}" is private or not found on GitHub. Expand "+ Private Repo Token" in the scan bar (in-memory only, never saved) to scan private repos, or make the repository public.`,
            );
          }
          throw err;
        });

        headSha = runCtx.headSha;
        headBranch = runCtx.headBranch;
        treePaths = runCtx.treePaths;
        ciRunId = `cirun_${crypto.randomUUID().slice(0, 12)}`;

        await db.insert(ciRuns).values({
          id: ciRunId,
          workspaceId: params.workspaceId,
          incidentId,
          owner: runCtx.owner,
          repo: runCtx.repo,
          githubRunId: runCtx.githubRunId,
          githubJobId: runCtx.githubJobId,
          headSha: runCtx.headSha,
          headBranch: runCtx.headBranch,
          workflowName: runCtx.workflowName,
          conclusion: runCtx.conclusion,
          htmlUrl: runCtx.htmlUrl,
          logSource: runCtx.logSource,
          compactLog: runCtx.compactLog,
          rawMetadataJson: { treePaths },
        });

        const selectedPaths = selectPriorityRepoPaths(treePaths, 20);
        for (let offset = 0; offset < selectedPaths.length; offset += 6) {
          const batch = selectedPaths.slice(offset, offset + 6);
          const fetchedBatch = await Promise.all(
            batch.map(async (fp) => {
              const fetched = await getOrFetchRepoFile(db, {
                workspaceId: params.workspaceId,
                ciRunId: ciRunId!,
                filePath: fp,
                githubClient: client,
              }).catch(() => null);
              return fetched ? { filePath: fp, content: fetched.content } : null;
            }),
          );
          for (const item of fetchedBatch) {
            if (item) repoFilesToAudit.push(item);
          }
        }
      }

      await recordStep({
        stepType: 'mcp_tool_call',
        toolName: 'inspect_repo_files',
        title: `Fetched ${repoFilesToAudit.length} high-signal file(s) from ${parsedRepo.owner}/${parsedRepo.repo}`,
        inputJson: { owner: parsedRepo.owner, repo: parsedRepo.repo, headSha },
        outputJson: { filesLoaded: repoFilesToAudit.length, treeSize: treePaths.length },
        passed: true,
        latencyMs: Date.now() - tRepo,
      });

      // 3. Monorepo Workspace Discovery + Supply-Chain (npm + OSV.dev)
      const pkgFiles = repoFilesToAudit.filter((f) => PACKAGE_JSON_RE.test(f.filePath));
      if (pkgFiles.length > 0) {
        const tSup = Date.now();
        const lockfilePresent = treePaths.some((p) => LOCKFILE_RE.test(p));
        const knownWorkspacePackageNames: string[] = [];
        for (const pf of pkgFiles) {
          try {
            const j = JSON.parse(pf.content) as { name?: unknown };
            if (typeof j.name === 'string' && j.name.trim()) {
              knownWorkspacePackageNames.push(j.name.trim());
            }
          } catch {
            // Handled below by auditNpmDependencies
          }
        }

        // Audit primary package.json files (combined summary)
        let totalChecked = 0;
        let totalSkipped = 0;
        const slops: string[] = [];
        const vulns: SupplyChainReport['vulnerablePackages'] = [];
        const supFindings: DraftAuditFinding[] = [];

        for (const pf of pkgFiles.slice(0, 3)) {
          const pfDir = pf.filePath.includes('/')
            ? pf.filePath.slice(0, pf.filePath.lastIndexOf('/') + 1)
            : '';
          const localOrRootLockfile =
            lockfilePresent &&
            (treePaths.some((p) => !p.includes('/') && LOCKFILE_RE.test(p)) ||
              treePaths.some((p) => p.startsWith(pfDir) && LOCKFILE_RE.test(p.slice(pfDir.length))));

          const rep = await auditNpmDependencies({
            packageJsonText: pf.content,
            lockfilePresent: localOrRootLockfile,
            knownWorkspacePackageNames,
            fetchImpl: effectiveSupplyFetch,
            filePathLabel: pf.filePath,
          });
          totalChecked += rep.checkedCount;
          totalSkipped += rep.skippedCount;
          slops.push(...rep.slopsquattedPackages);
          vulns.push(...rep.vulnerablePackages);
          supFindings.push(...rep.findings);
        }

        supplyReport = {
          checkedCount: totalChecked,
          skippedCount: totalSkipped,
          slopsquattedPackages: slops,
          vulnerablePackages: vulns,
          findings: supFindings,
        };
        allFindings.push(...supFindings);

        await recordStep({
          stepType: 'mcp_tool_call',
          toolName: 'check_npm_supply_chain',
          title: `Supply-Chain Scan (${totalChecked} pkg checked: ${slops.length} slopsquat, ${vulns.length} CVE)`,
          outputJson: { checkedCount: totalChecked, slopsquatted: slops, vulnerableCount: vulns.length },
          passed: slops.length === 0 && vulns.length === 0,
          latencyMs: Date.now() - tSup,
        });
      }

      // 4. Deterministic TypeScript AST + Workflow Risk Scan
      const tAst = Date.now();
      const astRes = auditRepoFilesWithAst(repoFilesToAudit);
      astScannedFiles = astRes.scannedFiles;
      allFindings.push(...astRes.findings);

      await recordStep({
        stepType: 'policy_check',
        toolName: 'ast_security_scanner',
        title: `TypeScript AST & Workflow Audit (${astRes.scannedFiles} file(s), ${astRes.findings.length} finding(s))`,
        outputJson: { scannedFiles: astRes.scannedFiles, findingsCount: astRes.findings.length },
        passed: !astRes.findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH'),
        latencyMs: Date.now() - tAst,
      });
    }

    // 5. Weighted Score & Cursor/Claude IDE Prompt Compiler (0 LLM keys)
    const { score, grade } = computeWeightedAuditScore(allFindings);
    const repoSlug = parsedRepo ? `${parsedRepo.owner}/${parsedRepo.repo}` : null;
    const ideFixPrompt = buildIdeFixPrompt({
      targetUrl,
      repoSlug,
      headSha,
      score,
      grade,
      findings: allFindings,
    });

    // Optional mechanical security-headers patch if next.config.ts lacks headers() and URL/scan wants hardening
    let approvalId: string | undefined;
    let codePatchId: string | undefined;
    let finalStatus: IncidentStatus = 'VERIFIED';

    const nextCfg = repoFilesToAudit.find((f) => /(?:^|\/)next\.config\.(?:ts|mjs)$/i.test(f.filePath));
    const missingSecHeaders = allFindings.some((f) => f.category === 'http_header');
    if (nextCfg && ciRunId && missingSecHeaders) {
      const updatedCfg = buildNextConfigHeadersPatch(nextCfg.content);
      if (updatedCfg) {
        const proposed = await db.transaction((tx) =>
          proposeCodePatchRecord(tx, {
            workspaceId: params.workspaceId,
            incidentId,
            runId,
            ciRunId: ciRunId!,
            targetBranch: headBranch,
            filePath: nextCfg.filePath,
            originalContent: nextCfg.content,
            proposedContent: updatedCfg,
            explanation: 'Add HTTP security response headers (X-Frame-Options, nosniff, Referrer-Policy) in Next.js config.',
            idempotencyKey: `hdr_${scanId}`,
          }),
        );
        if (proposed.ok) {
          approvalId = proposed.approvalId;
          codePatchId = proposed.codePatchId;
          finalStatus = 'AWAITING_APPROVAL';
          allFindings
            .filter((f) => f.category === 'http_header')
            .forEach((f) => {
              f.patchable = true;
            });

          await recordStep({
            stepType: 'hitl_pause',
            toolName: 'propose_code_patch',
            title: `Prepared AST-verified security header patch for ${nextCfg.filePath} -> HITL Approval`,
            outputJson: { approvalId, codePatchId },
            passed: true,
            latencyMs: 2,
          });
        }
      }
    }

    // 6. 10% Optional AI Summary Copilot (never impacts deterministic findings or fails scan)
    const tAi = Date.now();
    const ai = await generateOptionalAuditSummary({
      targetLabel: targetUrl ?? repoSlug ?? 'Project',
      score,
      grade,
      findings: allFindings,
      preferredProvider: params.preferredProvider,
    });

    await recordStep({
      stepType: 'thought',
      title: ai.note,
      outputJson: { llmUsed: ai.llmUsed, provider: ai.provider, model: ai.model },
      passed: true,
      latencyMs: Date.now() - tAi,
    });

    if (finalStatus !== 'AWAITING_APPROVAL') {
      await db.transaction((tx) =>
        transitionIncident(tx, {
          workspaceId: params.workspaceId,
          incidentId,
          to: 'VERIFIED',
          actor: 'auditor:scorer',
          confidenceScore: 98,
          resolutionSummary: `Audit complete: ${score}/100 (Grade ${grade}, ${allFindings.length} finding(s))`,
        }),
      );
    }

    if (allFindings.length > 0) {
      await db.insert(auditFindings).values(
        allFindings.map((f) => ({
          id: `fnd_${crypto.randomUUID().slice(0, 12)}`,
          workspaceId: params.workspaceId,
          scanId,
          category: f.category,
          severity: f.severity,
          title: f.title,
          evidence: f.evidence,
          filePath: f.filePath ?? null,
          lineNumber: f.lineNumber ?? null,
          cveId: f.cveId ?? null,
          packageName: f.packageName ?? null,
          deductionPoints: f.deductionPoints,
          fixGuidance: f.fixGuidance,
          patchable: f.patchable,
        })),
      );
    }

    await db
      .update(auditScans)
      .set({
        headSha,
        ciRunId: ciRunId ?? null,
        score,
        grade,
        status: 'COMPLETED',
        llmUsed: ai.llmUsed,
        aiSummary: ai.summary,
        ideFixPrompt,
        metadataJson: {
          hasUrl: Boolean(targetUrl),
          hasRepo: Boolean(parsedRepo),
          ttfbMs: liveReport?.ttfbMs ?? null,
          httpStatus: liveReport?.httpStatus ?? null,
          bundleCount: liveReport?.bundleUrlsScanned.length ?? 0,
          totalBundleBytes: liveReport?.totalBundleBytes ?? 0,
          astScannedFiles,
          supplyCheckedCount: supplyReport?.checkedCount ?? 0,
          approvalId: approvalId ?? null,
          codePatchId: codePatchId ?? null,
          headersSummary: liveReport?.headersSummary ?? null,
          exposedProbeSummary: liveReport?.exposedProbeSummary ?? null,
          ogSummary: liveReport?.ogSummary ?? null,
        },
      })
      .where(eq(auditScans.id, scanId));

    await db
      .update(agentRuns)
      .set({
        modelProvider: ai.provider,
        modelName: ai.model,
        durationMs: Date.now() - startMs,
        status: 'COMPLETED',
      })
      .where(eq(agentRuns.id, runId));

    await db.insert(auditLogs).values({
      id: `aud_${crypto.randomUUID().slice(0, 12)}`,
      workspaceId: params.workspaceId,
      incidentId,
      actor: 'auditor:engine',
      action: 'AUDIT_SCAN_COMPLETED',
      detailJson: { scanId, reportSlug, score, grade, findingsCount: allFindings.length, llmUsed: ai.llmUsed },
    });

    const liveMeta = liveReport
      ? (({ findings: _omit, ...rest }) => rest)(liveReport)
      : undefined;
    const supplyMeta = supplyReport
      ? (({ findings: _omit, ...rest }) => rest)(supplyReport)
      : undefined;

    return {
      scanId,
      reportSlug,
      incidentId,
      runId,
      ciRunId,
      targetUrl,
      repoOwner: parsedRepo?.owner ?? null,
      repoName: parsedRepo?.repo ?? null,
      headSha,
      score,
      grade,
      finalStatus,
      approvalId,
      codePatchId,
      llmUsed: ai.llmUsed,
      aiSummary: ai.summary,
      ideFixPrompt,
      findings: allFindings,
      steps,
      liveReport: liveMeta,
      supplyChain: supplyMeta,
      astScannedFiles,
    };
  } catch (err) {
    const safeError = redactSecret(
      err instanceof Error ? err.message : 'Audit scan failed',
      params.input.githubToken,
    );
    const failureTargetState: IncidentStatus = err instanceof SsrfBlockedError ? 'BLOCKED' : 'ESCALATED';

    await recordStep({
      stepType: err instanceof SsrfBlockedError ? 'policy_check' : 'escalation',
      title: `Audit halted: ${safeError.slice(0, 140)}`,
      outputJson: { error: safeError, terminalState: failureTargetState },
      passed: false,
      latencyMs: Date.now() - startMs,
    }).catch(() => {});

    await db.transaction(async (tx) => {
      await tx
        .update(auditScans)
        .set({
          score: 0,
          grade: 'F',
          status: 'FAILED',
          metadataJson: {
            failed: true,
            error: safeError,
            hasUrl: Boolean(targetUrl),
            hasRepo: Boolean(parsedRepo),
          },
        })
        .where(eq(auditScans.id, scanId));

      await tx
        .update(agentRuns)
        .set({ status: 'FAILED', durationMs: Date.now() - startMs })
        .where(eq(agentRuns.id, runId));

      await transitionIncident(tx, {
        workspaceId: params.workspaceId,
        incidentId,
        to: failureTargetState,
        actor: 'auditor:engine',
        reason: safeError.slice(0, 300),
        resolutionSummary: `Audit failed: ${safeError.slice(0, 140)}`,
      }).catch(() => {});
    });

    throw err;
  }
}

export async function getPublicReportBySlug(db: RelayDb, reportSlug: string) {
  const [scan] = await db
    .select()
    .from(auditScans)
    .where(eq(auditScans.reportSlug, reportSlug))
    .limit(1);

  if (!scan) return null;

  const findings = await db
    .select()
    .from(auditFindings)
    .where(eq(auditFindings.scanId, scan.id));

  const meta = (scan.metadataJson ?? {}) as { codePatchId?: string | null; approvalId?: string | null };
  const [patch] = meta.codePatchId
    ? await db
        .select({
          id: codePatches.id,
          filePath: codePatches.filePath,
          unifiedDiff: codePatches.unifiedDiff,
          linesAdded: codePatches.linesAdded,
          linesRemoved: codePatches.linesRemoved,
          astVerified: codePatches.astVerified,
          status: codePatches.status,
          prNumber: codePatches.prNumber,
          prUrl: codePatches.prUrl,
        })
        .from(codePatches)
        .where(eq(codePatches.id, meta.codePatchId))
        .limit(1)
    : [];

  return {
    scan: {
      id: scan.id,
      reportSlug: scan.reportSlug,
      targetUrl: scan.targetUrl,
      repoOwner: scan.repoOwner,
      repoName: scan.repoName,
      headSha: scan.headSha,
      score: scan.score,
      grade: scan.grade,
      status: scan.status,
      llmUsed: scan.llmUsed,
      aiSummary: scan.aiSummary,
      ideFixPrompt: scan.ideFixPrompt,
      metadataJson: scan.metadataJson,
      createdAt: scan.createdAt,
    },
    findings,
    patch: patch ?? null,
  };
}
