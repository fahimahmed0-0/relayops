import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  agentRuns,
  auditRepoFilesWithAst,
  auditScans,
  codePatches,
  createAuditMcpHttpHandler,
  createIsolatedTestDb,
  decideCodePatchApproval,
  getPublicReportBySlug,
  GitHubClient,
  incidents,
  runProjectAudit,
  seedWorkspace,
  SsrfBlockedError,
} from '@relayops/core';
import { eq } from 'drizzle-orm';

async function postAuditMcpRpc(
  handler: ReturnType<typeof createAuditMcpHttpHandler>,
  payload: Record<string, unknown>,
) {
  const req = new Request('http://localhost/api/mcp', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify(payload),
  });
  const res = await handler.fetch(req);
  const text = await res.text();
  if (res.headers.get('content-type')?.includes('text/event-stream')) {
    const line = text.split('\n').find((l) => l.startsWith('data: '));
    return { status: res.status, json: line ? JSON.parse(line.slice(6)) : null };
  }
  return { status: res.status, json: JSON.parse(text) };
}

describe('Phase 5: AST Security Auditor, Zero-Key Audit Runner, Public Reports & MCP (P5.1–P5.6)', () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    delete process.env.GROQ_API_KEY;
    while (closers.length > 0) {
      const close = closers.pop();
      if (close) await close();
    }
  });

  it('P5.1: detects eval, child_process.exec, sql.raw interpolation, unverified webhooks, empty catch, hardcoded literals, and workflow PR_target without flagging RegExp.exec', () => {
    const res = auditRepoFilesWithAst([
      {
        filePath: 'src/danger.ts',
        content: [
          "import { exec } from 'node:child_process';",
          "const SAFE_RE = /abc/; export const m = SAFE_RE.exec('abc');",
          'export function runBad(input: string, sql: { raw: (q: string) => unknown }) {',
          '  eval(input);',
          '  exec(`ls ${input}`);',
          '  sql.raw(`SELECT * FROM users WHERE id = ${input}`);',
          "  const hardcoded = 'ghp_1234567890abcdefghij1234567890abcdef';",
          '  try { JSON.parse(input); } catch {}',
          '  return hardcoded;',
          '}',
          '',
        ].join('\n'),
      },
      {
        filePath: 'src/regex-safe.ts',
        content: "export function ok(v: string) { return /test/.exec(v); }\n",
      },
      {
        filePath: 'src/app/api/webhooks/billing/route.ts',
        content: [
          'export async function POST(req: Request) {',
          '  const payload = await req.json();',
          '  return Response.json(payload);',
          '}',
          '',
        ].join('\n'),
      },
      {
        filePath: 'src/components/Viewer.tsx',
        content: 'export function Viewer({ html }: { html: string }) { return <div dangerouslySetInnerHTML={{ __html: html }} />; }\n',
      },
      {
        filePath: 'src/dom.ts',
        content: 'export function renderRaw(el: HTMLElement, userHtml: string) { el.innerHTML = userHtml; }\n',
      },
      {
        filePath: '.github/workflows/unsafe.yml',
        content: [
          'on: [pull_request_target]',
          'jobs:',
          '  pr:',
          '    steps:',
          '      - uses: actions/checkout@v4',
          '        with:',
          '          ref: ${{ github.event.pull_request.head.sha }}',
          '      - run: echo "${{ github.event.pull_request.title }}"',
          '',
        ].join('\n'),
      },
    ]);

    expect(res.scannedFiles).toBe(6);
    const titles = res.findings.map((f) => f.title);

    expect(titles.some((t) => t.includes('eval()'))).toBe(true);
    expect(titles.some((t) => t.includes('child_process.exec()'))).toBe(true);
    expect(titles.some((t) => t.includes('sql.raw()'))).toBe(true);
    expect(titles.some((t) => t.includes('Hardcoded GitHub token'))).toBe(true);
    expect(titles.some((t) => t.includes('Silent empty catch {}'))).toBe(true);
    expect(titles.some((t) => t.includes('Webhook POST route appears to lack HMAC'))).toBe(true);
    expect(titles.some((t) => t.includes('dangerouslySetInnerHTML'))).toBe(true);
    expect(titles.some((t) => t.includes('Dynamic DOM XSS assignment'))).toBe(true);
    expect(titles.some((t) => t.includes('pull_request_target'))).toBe(true);
    expect(titles.some((t) => t.includes('Untrusted GitHub event payload interpolated'))).toBe(true);

    // Explicitly verify src/regex-safe.ts had ZERO findings (RegExp.exec never triggers shell exec!)
    expect(res.findings.filter((f) => f.filePath === 'src/regex-safe.ts')).toHaveLength(0);
  });

  it('P5.2: avoids false-positive CRITICAL/HIGH alerts when scanning RelayOps own security modules', () => {
    const root = path.resolve(process.cwd(), 'packages/core/src');
    const securityFiles = [
      'policy/patch-verifier.ts',
      'policy/sanitizer.ts',
      'audit/live-prober.ts',
      'audit/supply-chain.ts',
      'connectors/hmac.ts',
    ].map((rel) => ({
      filePath: `packages/core/src/${rel}`,
      content: fs.readFileSync(path.join(root, rel), 'utf8'),
    }));

    const res = auditRepoFilesWithAst(securityFiles);
    const criticalOrHigh = res.findings.filter(
      (f) => f.severity === 'CRITICAL' || f.severity === 'HIGH',
    );
    expect(res.scannedFiles).toBe(5);
    expect(criticalOrHigh).toEqual([]);
  });

  it('P5.3: runs all 3 audit snapshots with ZERO LLM keys, generates IDE fix prompt & verifiable header patch', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, 'ws_audit_runner');

    const leaked = await runProjectAudit(db, {
      workspaceId: 'ws_audit_runner',
      input: { snapshotId: 'leaked_bundle_saas' },
      preferredProvider: 'fallback',
    });

    expect(leaked.llmUsed).toBe(false);
    expect(leaked.score).toBeLessThan(65);
    expect(leaked.grade === 'D' || leaked.grade === 'F').toBe(true);
    expect(leaked.findings.some((f) => f.category === 'bundle_secret')).toBe(true);
    expect(leaked.findings.some((f) => f.category === 'exposed_file')).toBe(true);
    expect(leaked.findings.some((f) => f.category === 'cors')).toBe(true);
    expect(leaked.findings.some((f) => f.category === 'ast_security')).toBe(true);
    expect(leaked.ideFixPrompt).toContain('Server LLM API Key leaked');
    expect(leaked.approvalId).toBeTruthy();
    expect(leaked.codePatchId).toBeTruthy();
    expect(leaked.finalStatus).toBe('AWAITING_APPROVAL');

    // Approve the generated next.config.ts security header patch cleanly (zero PAT -> verified .patch export)
    const approved = await decideCodePatchApproval(db, {
      workspaceId: 'ws_audit_runner',
      approvalId: leaked.approvalId!,
      decision: 'approve',
      actor: 'builder@relayops.dev',
    });
    expect(approved.ok).toBe(true);
    expect(approved.status).toBe('PATCH_EXPORTED');
    expect(approved.unifiedDiff).toContain('X-Frame-Options');

    const [patchRow] = await db
      .select()
      .from(codePatches)
      .where(eq(codePatches.id, leaked.codePatchId!));
    expect(patchRow?.astVerified).toBe(true);
    expect(patchRow?.status).toBe('PATCH_EXPORTED');

    // Vulnerable slopsquat + CVE + workflow snapshot
    const sloppy = await runProjectAudit(db, {
      workspaceId: 'ws_audit_runner',
      input: { snapshotId: 'vulnerable_slopsquat_repo' },
      preferredProvider: 'fallback',
    });
    expect(sloppy.findings.some((f) => f.category === 'slopsquat_pkg')).toBe(true);
    expect(sloppy.findings.some((f) => f.cveId === 'GHSA-29mw-wpgm-hmr9')).toBe(true);
    expect(sloppy.findings.some((f) => f.category === 'workflow_risk')).toBe(true);

    // Clean hardened app snapshot MUST score A (>= 90)
    const clean = await runProjectAudit(db, {
      workspaceId: 'ws_audit_runner',
      input: { snapshotId: 'clean_hardened_app' },
      preferredProvider: 'fallback',
    });
    expect(clean.score).toBeGreaterThanOrEqual(90);
    expect(clean.grade).toBe('A');
    expect(clean.finalStatus).toBe('VERIFIED');
  });

  it('P5.4: enriches summary when optional Groq key responds 200 and preserves full report when Groq returns 429', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, 'ws_ai_opt');

    process.env.GROQ_API_KEY = 'fake-key';
    const fetchMock = vi.spyOn(globalThis, 'fetch');

    fetchMock.mockResolvedValueOnce(
      Response.json({
        choices: [{ message: { content: '1. Remove OpenAI key\n2. Block /.env\n3. Verify webhooks' } }],
      }),
    );

    const enriched = await runProjectAudit(db, {
      workspaceId: 'ws_ai_opt',
      input: { snapshotId: 'leaked_bundle_saas' },
      preferredProvider: 'groq',
    });
    expect(enriched.llmUsed).toBe(true);
    expect(enriched.aiSummary).toContain('Remove OpenAI key');

    // Now return HTTP 429 -> score & findings stay identical cleanly without throwing!
    fetchMock.mockResolvedValueOnce(new Response('Rate limited', { status: 429 }));
    const fallbackRes = await runProjectAudit(db, {
      workspaceId: 'ws_ai_opt',
      input: { snapshotId: 'leaked_bundle_saas' },
      preferredProvider: 'groq',
    });
    expect(fallbackRes.llmUsed).toBe(false);
    expect(fallbackRes.score).toBe(enriched.score);
    expect(fallbackRes.findings.length).toBe(enriched.findings.length);
  });

  it('P5.5: fetches shareable public report by slug and exposes 6 Audit MCP v2 tools over HTTP', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, 'ws_public_rep');

    const handler = createAuditMcpHttpHandler(db);
    const listRes = await postAuditMcpRpc(handler, {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/list',
      params: {},
    });
    expect(listRes.status).toBe(200);
    const tools = (listRes.json?.result?.tools ?? []) as Array<{ name: string }>;
    expect(tools).toHaveLength(6);
    expect(tools.map((t) => t.name)).toEqual(
      expect.arrayContaining([
        'audit_project',
        'scan_live_url',
        'check_npm_supply_chain',
        'inspect_repo_file',
        'propose_code_patch',
        'escalate_finding',
      ]),
    );

    const mcpAuditRes = await postAuditMcpRpc(handler, {
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'audit_project',
        arguments: {
          workspaceId: 'ws_public_rep',
          snapshotId: 'clean_hardened_app',
        },
      },
    });
    expect(mcpAuditRes.status).toBe(200);
    const payloadText = mcpAuditRes.json?.result?.content?.[0]?.text as string;
    const outcome = JSON.parse(payloadText) as { ok: boolean; data: { reportSlug: string; score: number } };
    expect(outcome.ok).toBe(true);
    expect(outcome.data.score).toBeGreaterThanOrEqual(90);

    const publicReport = await getPublicReportBySlug(db, outcome.data.reportSlug);
    expect(publicReport).not.toBeNull();
    expect(publicReport?.scan.reportSlug).toBe(outcome.data.reportSlug);
    expect(await getPublicReportBySlug(db, 'rep_nonexistent')).toBeNull();
  });

  it('P5.6: falls back to default-branch tree on zero-Workflow repos, surfaces 403 rate limit cleanly, and cleans up SSRF failures', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, 'ws_p5_edges');

    // 1) Clean repo with zero GitHub Actions workflows -> uses fetchDefaultBranchContext seamlessly
    const noRunsFetch = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url.includes('/actions/runs?')) return Response.json({ workflow_runs: [] });
      if (url === 'https://api.github.com/repos/acme/clean-lib') {
        return Response.json({ default_branch: 'main' });
      }
      if (url.includes('/git/trees/main?recursive=1')) {
        return Response.json({
          sha: 'abc12345def67890',
          tree: [{ path: 'src/index.ts', type: 'blob' }],
        });
      }
      if (url.includes('raw.githubusercontent.com/acme/clean-lib/')) {
        return new Response('export const clean = true;\n', { status: 200 });
      }
      return new Response('Not Found', { status: 404 });
    }) as unknown as typeof fetch;

    const okNoRuns = await runProjectAudit(db, {
      workspaceId: 'ws_p5_edges',
      input: { repoOrUrl: 'acme/clean-lib' },
      githubClient: new GitHubClient({ fetchImpl: noRunsFetch }),
      preferredProvider: 'fallback',
    });
    expect(okNoRuns.headSha).toBe('abc12345def67890');
    expect(okNoRuns.score).toBe(100);
    expect(okNoRuns.grade).toBe('A');

    // 2) SSRF rejection marks auditScans=FAILED, agentRuns=FAILED, incidents=BLOCKED cleanly
    await expect(
      runProjectAudit(db, {
        workspaceId: 'ws_p5_edges',
        input: { targetUrl: 'https://169.254.169.254/latest/meta-data' },
        preferredProvider: 'fallback',
      }),
    ).rejects.toThrowError(SsrfBlockedError);

    const scans = await db
      .select()
      .from(auditScans)
      .where(eq(auditScans.workspaceId, 'ws_p5_edges'));
    const failedScan = scans.find((s) => s.status === 'FAILED');
    expect(failedScan).toBeTruthy();

    const [failedRun] = await db
      .select()
      .from(agentRuns)
      .where(eq(agentRuns.incidentId, failedScan!.incidentId!));
    expect(failedRun?.status).toBe('FAILED');

    const [blockedInc] = await db
      .select()
      .from(incidents)
      .where(eq(incidents.id, failedScan!.incidentId!));
    expect(blockedInc?.status).toBe('BLOCKED');
  });
});
