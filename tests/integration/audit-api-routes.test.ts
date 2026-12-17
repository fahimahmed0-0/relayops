import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createIsolatedTestDb } from '@relayops/core';
import { GET as streamAudit } from '../../apps/web/src/app/api/audit/[id]/stream/route';
import { POST as runAuditRoute } from '../../apps/web/src/app/api/audit/run/route';
import { POST as decideApprovalRoute } from '../../apps/web/src/app/api/approvals/[id]/decide/route';
import { GET as getEvalsRoute } from '../../apps/web/src/app/api/evals/route';
import { GET as getHealthRoute } from '../../apps/web/src/app/api/health/route';
import { GET as getIncidentsRoute } from '../../apps/web/src/app/api/incidents/route';
import { POST as mcpPostRoute } from '../../apps/web/src/app/api/mcp/route';
import { GET as downloadPatchRoute } from '../../apps/web/src/app/api/patches/[id]/download/route';
import { GET as getPublicReportRoute } from '../../apps/web/src/app/api/reports/[slug]/route';
import { POST as resetSandboxRoute } from '../../apps/web/src/app/api/sandbox/reset/route';
import { POST as githubWebhookRoute } from '../../apps/web/src/app/api/webhooks/github/route';

async function closeGlobalTestDb() {
  const g = globalThis as { __relayopsConn?: { close: () => Promise<void> } };
  if (g.__relayopsConn) {
    await g.__relayopsConn.close();
    g.__relayopsConn = undefined;
  }
}

describe('Phase 6 Integration: Next.js 16 Audit, Report, SSE, .patch, Webhook & MCP Routes (P6.2–P6.4)', () => {
  beforeAll(async () => {
    const g = globalThis as { __relayopsConn?: unknown };
    const iso = await createIsolatedTestDb();
    g.__relayopsConn = {
      db: iso.db,
      engine: iso.engine,
      ready: Promise.resolve(),
      close: iso.close,
    };
  });

  afterAll(async () => {
    await closeGlobalTestDb();
  });

  it('P6.2: rejects SSRF at POST /api/audit/run, streams live SSE scan, serves shareable /api/reports/[slug], downloads .patch, and handles idempotent approve', async () => {
    // 1. SSRF rejection returns HTTP 400 cleanly
    const ssrfRes = await runAuditRoute(
      new Request('http://localhost/api/audit/run', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-relayops-workspace': 'ws_api_p6',
          'x-forwarded-for': '10.1.1.1',
        },
        body: JSON.stringify({ targetUrl: 'https://169.254.169.254/latest/meta-data' }),
      }),
    );
    expect(ssrfRes.status).toBe(400);
    const ssrfJson = (await ssrfRes.json()) as { code?: string };
    expect(ssrfJson.code).toBe('ERR_SSRF_BLOCKED');

    // 2. Queued async audit -> SSE live stream execution
    const asyncRes = await runAuditRoute(
      new Request('http://localhost/api/audit/run', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-relayops-workspace': 'ws_api_p6',
          'x-forwarded-for': '10.1.1.2',
        },
        body: JSON.stringify({ snapshotId: 'leaked_bundle_saas', async: true }),
      }),
    );
    expect(asyncRes.status).toBe(202);
    const queued = (await asyncRes.json()) as {
      scanId: string;
      reportSlug: string;
      streamUrl: string;
    };
    expect(queued.scanId).toMatch(/^scan_/);

    const sseRes = await streamAudit(
      new Request(`http://localhost${queued.streamUrl}`, {
        headers: { 'x-relayops-workspace': 'ws_api_p6' },
      }),
      { params: Promise.resolve({ id: queued.scanId }) },
    );
    expect(sseRes.status).toBe(200);
    expect(sseRes.headers.get('content-type')).toContain('text/event-stream');
    const sseBody = await sseRes.text();
    expect(sseBody).toContain('event: status');
    expect(sseBody).toContain('event: step');
    expect(sseBody).toContain('event: done');

    // Parse done payload to grab approvalId & codePatchId
    const doneMatch = /event: done\ndata: (.+)\n/.exec(sseBody);
    const doneJson = JSON.parse(doneMatch![1]!) as {
      score: number;
      approvalId: string;
      codePatchId: string;
    };
    expect(doneJson.score).toBeLessThan(65);
    expect(doneJson.approvalId).toBeTruthy();
    expect(doneJson.codePatchId).toBeTruthy();

    // 3. Public shareable report endpoint returns scan + findings + redacted evidence
    const repRes = await getPublicReportRoute(
      new Request(`http://localhost/api/reports/${queued.reportSlug}`),
      { params: Promise.resolve({ slug: queued.reportSlug }) },
    );
    expect(repRes.status).toBe(200);
    const repJson = (await repRes.json()) as {
      scan: { reportSlug: string; llmUsed: boolean };
      findings: Array<{ category: string }>;
      patch: { id: string } | null;
    };
    expect(repJson.scan.reportSlug).toBe(queued.reportSlug);
    expect(repJson.scan.llmUsed).toBe(false);
    expect(repJson.findings.some((f) => f.category === 'bundle_secret')).toBe(true);
    expect(repJson.patch?.id).toBe(doneJson.codePatchId);

    // 4. Downloadable .patch enforces workspace scoping
    const crossWsPatch = await downloadPatchRoute(
      new Request(`http://localhost/api/patches/${doneJson.codePatchId}/download`, {
        headers: { 'x-relayops-workspace': 'ws_other_stranger' },
      }),
      { params: Promise.resolve({ id: doneJson.codePatchId }) },
    );
    expect(crossWsPatch.status).toBe(404);

    const patchRes = await downloadPatchRoute(
      new Request(`http://localhost/api/patches/${doneJson.codePatchId}/download`, {
        headers: { 'x-relayops-workspace': 'ws_api_p6' },
      }),
      { params: Promise.resolve({ id: doneJson.codePatchId }) },
    );
    expect(patchRes.status).toBe(200);
    expect(patchRes.headers.get('content-type')).toContain('text/x-diff');
    const diffText = await patchRes.text();
    expect(diffText).toContain('X-Frame-Options');

    // 5. Concurrent HTTP approval idempotency -> exports verified patch once
    const makeApprove = () =>
      decideApprovalRoute(
        new Request(`http://localhost/api/approvals/${doneJson.approvalId}/decide`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-relayops-workspace': 'ws_api_p6',
          },
          body: JSON.stringify({
            decision: 'approve',
            idempotencyKey: 'http_idem_p6',
            exportOnly: true,
          }),
        }),
        { params: Promise.resolve({ id: doneJson.approvalId }) },
      );

    const [a1, a2] = await Promise.all([makeApprove(), makeApprove()]);
    const [j1, j2] = await Promise.all([a1.json(), a2.json()]) as Array<{
      ok: boolean;
      status: string;
      idempotentReplay: boolean;
    }>;
    expect(j1.ok && j2.ok).toBe(true);
    expect([j1.idempotentReplay, j2.idempotentReplay].sort()).toEqual([false, true]);
    expect(j1.status).toBe('PATCH_EXPORTED');
  });

  it('P6.3 & P6.4: verifies GitHub webhook HMAC 401/200, exposes 6 Audit MCP tools, and serves health/evals/reset', async () => {
    // 1. Invalid webhook HMAC rejected cleanly
    const badWh = await githubWebhookRoute(
      new Request('http://localhost/api/webhooks/github', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-hub-signature-256': 'sha256=' + '0'.repeat(64),
          'x-github-delivery': 'del-bad-1',
          'x-github-event': 'workflow_run',
          'x-relayops-workspace': 'ws_api_p6',
        },
        body: JSON.stringify({ action: 'completed' }),
      }),
    );
    expect(badWh.status).toBe(401);

    // 2. MCP HTTP tools/list exposes all 6 Audit MCP v2 tools
    const mcpRes = await mcpPostRoute(
      new Request('http://localhost/api/mcp', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      }),
    );
    expect(mcpRes.status).toBe(200);
    const mcpText = await mcpRes.text();
    const mcpPayload = mcpRes.headers.get('content-type')?.includes('text/event-stream')
      ? JSON.parse(mcpText.split('\n').find((l) => l.startsWith('data: '))!.slice(6))
      : JSON.parse(mcpText);
    const toolNames = (mcpPayload.result.tools as Array<{ name: string }>).map((t) => t.name);
    expect(toolNames).toHaveLength(6);
    expect(toolNames).toEqual(
      expect.arrayContaining(['audit_project', 'scan_live_url', 'check_npm_supply_chain']),
    );

    // 3. Incidents, Evals, Health & Reset endpoints respond cleanly
    const incRes = await getIncidentsRoute(
      new Request('http://localhost/api/incidents', {
        headers: { 'x-relayops-workspace': 'ws_api_p6' },
      }),
    );
    expect(incRes.status).toBe(200);
    const incJson = (await incRes.json()) as { scans: unknown[]; patches: unknown[] };
    expect(incJson.scans.length).toBeGreaterThanOrEqual(1);

    const evalRes = await getEvalsRoute();
    expect(evalRes.status).toBe(200);
    const evalJson = (await evalRes.json()) as { totalCases: number; passRate: number };
    expect(evalJson.totalCases).toBe(24);
    expect(evalJson.passRate).toBe(100);

    const healthRes = await getHealthRoute();
    expect(healthRes.status).toBe(200);

    const resetRes = await resetSandboxRoute(
      new Request('http://localhost/api/sandbox/reset', {
        method: 'POST',
        headers: { 'x-relayops-workspace': 'ws_api_p6' },
      }),
    );
    expect(resetRes.status).toBe(200);
  });
});
