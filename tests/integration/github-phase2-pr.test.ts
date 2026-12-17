import { afterEach, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';
import {
  agentRuns,
  approvalRequests,
  auditLogs,
  ciRuns,
  codePatches,
  createIsolatedTestDb,
  decideCodePatchApproval,
  GitHubClient,
  GitHubWebhookAuthError,
  idempotencyKeys,
  ingestCiRun,
  ingestGitHubWebhook,
  proposeCodePatchRecord,
  seedWorkspace,
  signGitHubWebhookPayload,
  transitionIncident,
} from '@relayops/core';

describe('Option A Phase 2 Integration (PGlite): HITL Approval Idempotency, PR Creation, PAT Privacy & Webhooks (A2.7–A2.8)', () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const close = closers.pop();
      if (close) await close();
    }
  });

  it('A2.7 & A2.8: creates GitHub PR via Git Data API cleanly once under concurrent approve, never persists PAT, and rolls back on write failure', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, 'ws_pr_test');

    const ingested = await ingestCiRun(db, {
      workspaceId: 'ws_pr_test',
      input: { snapshotId: 'ts_missing_guard' },
    });

    await db.insert(agentRuns).values({
      id: 'run_phase2_1',
      workspaceId: 'ws_pr_test',
      incidentId: ingested.incidentId,
      modelProvider: 'fallback',
      modelName: 'deterministic',
      status: 'COMPLETED',
    });

    await db.transaction(async (tx) => {
      await transitionIncident(tx, {
        workspaceId: 'ws_pr_test',
        incidentId: ingested.incidentId,
        to: 'TRIAGING',
        actor: 'agent:test',
      });
    });

    const originalCode = [
      'export interface UserProfile {',
      '  email: string;',
      '  displayName?: string;',
      '}',
      '',
      'export function formatUserHandle(user: UserProfile): string {',
      '  if (user.displayName && user.displayName.trim().length > 0) {',
      '    return user.displayName.trim();',
      '  }',
      "  const localPart = user.email.split('@')[0];",
      '  return localPart.trim().toLowerCase();',
      '}',
      '',
    ].join('\n');

    const fixedCode = originalCode.replace(
      "  const localPart = user.email.split('@')[0];",
      "  const localPart = user.email.split('@')[0] ?? '';",
    );

    const proposed = await db.transaction((tx) =>
      proposeCodePatchRecord(tx, {
        workspaceId: 'ws_pr_test',
        incidentId: ingested.incidentId,
        runId: 'run_phase2_1',
        ciRunId: ingested.ciRunId,
        targetBranch: 'feat/profile-badge',
        filePath: 'src/lib/format-user.ts',
        originalContent: originalCode,
        proposedContent: fixedCode,
        explanation: 'Add nullish coalescing guard for array split element.',
        idempotencyKey: 'idem_patch_1',
      }),
    );

    expect(proposed.ok).toBe(true);
    expect(proposed.terminalState).toBe('AWAITING_APPROVAL');
    expect(proposed.approvalId).toBeTruthy();

    const secretPat = 'github_pat_FAKE_DO_NOT_PERSIST_IN_POSTGRES_9999';
    const apiCalls: Array<{ method: string; url: string }> = [];

    const mockGitHubFetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? 'GET';
      apiCalls.push({ method, url });

      if (url.includes('/git/ref/heads/')) {
        return Response.json({ object: { sha: 'base_commit_sha_111' } });
      }
      if (url.includes('/git/commits/base_commit_sha_111')) {
        return Response.json({ tree: { sha: 'base_tree_sha_222' } });
      }
      if (method === 'POST' && url.endsWith('/git/blobs')) {
        return Response.json({ sha: 'blob_sha_333' }, { status: 201 });
      }
      if (method === 'POST' && url.endsWith('/git/trees')) {
        return Response.json({ sha: 'tree_sha_444' }, { status: 201 });
      }
      if (method === 'POST' && url.endsWith('/git/commits')) {
        return Response.json({ sha: 'commit_sha_555' }, { status: 201 });
      }
      if (method === 'POST' && url.endsWith('/git/refs')) {
        return Response.json({ ref: 'refs/heads/relayops/fix' }, { status: 201 });
      }
      if (method === 'POST' && url.endsWith('/pulls')) {
        return Response.json(
          { number: 42, html_url: 'https://github.com/fahimahmed0-0/relayops-demo-api/pull/42' },
          { status: 201 },
        );
      }
      return new Response('Not found', { status: 404 });
    }) as unknown as typeof fetch;

    // Concurrent double-approve with same idempotencyKey
    const [first, second] = await Promise.all([
      decideCodePatchApproval(db, {
        workspaceId: 'ws_pr_test',
        approvalId: proposed.approvalId!,
        decision: 'approve',
        actor: 'fahim@relayops.dev',
        idempotencyKey: 'double_click_key_1',
        githubToken: secretPat,
        githubFetchImpl: mockGitHubFetch,
      }),
      decideCodePatchApproval(db, {
        workspaceId: 'ws_pr_test',
        approvalId: proposed.approvalId!,
        decision: 'approve',
        actor: 'fahim@relayops.dev',
        idempotencyKey: 'double_click_key_1',
        githubToken: secretPat,
        githubFetchImpl: mockGitHubFetch,
      }),
    ]);

    const prCreatedResults = [first, second].filter((r) => !r.idempotentReplay);
    const replayResults = [first, second].filter((r) => r.idempotentReplay);
    expect(prCreatedResults).toHaveLength(1);
    expect(replayResults).toHaveLength(1);
    expect(prCreatedResults[0]?.status).toBe('PR_OPENED');
    expect(prCreatedResults[0]?.prNumber).toBe(42);
    expect(prCreatedResults[0]?.prUrl).toBe('https://github.com/fahimahmed0-0/relayops-demo-api/pull/42');

    // Git Data API called exactly once per step in order
    expect(apiCalls.filter((c) => c.method === 'POST' && c.url.endsWith('/pulls'))).toHaveLength(1);
    expect(apiCalls[0]?.url).toContain('/git/ref/heads/feat/profile-badge');
    expect(apiCalls.map((c) => `${c.method} ${c.url.split('/').slice(-2).join('/')}`)).toEqual([
      'GET feat/profile-badge',
      'GET commits/base_commit_sha_111',
      'POST git/blobs',
      'POST git/trees',
      'POST git/commits',
      'POST git/refs',
      'POST relayops-demo-api/pulls',
    ]);

    // Verify transient PAT is NEVER stored in any Postgres table
    const [patchesDump, approvalsDump, auditDump, idemDump] = await Promise.all([
      db.select().from(codePatches).where(eq(codePatches.workspaceId, 'ws_pr_test')),
      db.select().from(approvalRequests).where(eq(approvalRequests.workspaceId, 'ws_pr_test')),
      db.select().from(auditLogs).where(eq(auditLogs.workspaceId, 'ws_pr_test')),
      db.select().from(idempotencyKeys).where(eq(idempotencyKeys.workspaceId, 'ws_pr_test')),
    ]);

    const allSerialized = JSON.stringify({ patchesDump, approvalsDump, auditDump, idemDump });
    expect(allSerialized).not.toContain(secretPat);
    expect(patchesDump[0]?.status).toBe('PR_OPENED');
    expect(patchesDump[0]?.prNumber).toBe(42);
  });

  it('rolls back PR write failure without leaking PAT and ingests signed GitHub workflow_run webhooks cleanly', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, 'ws_wh_test');

    // 1) GitHub workflow_run webhook authentication + dedupe
    const webhookBody = JSON.stringify({
      action: 'completed',
      workflow_run: {
        id: 88001,
        conclusion: 'failure',
        html_url: 'https://github.com/acme/web/actions/runs/88001',
      },
      repository: { full_name: 'acme/web' },
    });
    const secret = 'wh_secret_abc';
    const validSig = signGitHubWebhookPayload(secret, webhookBody);

    await expect(
      ingestGitHubWebhook(db, {
        workspaceId: 'ws_wh_test',
        deliveryId: 'deliv-1',
        eventName: 'workflow_run',
        signatureHeader: 'sha256=' + '0'.repeat(64),
        rawBody: webhookBody,
        secret,
      }),
    ).rejects.toThrowError(GitHubWebhookAuthError);

    const mockGhFetch = (async (input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/actions/runs/88001/jobs')) {
        return Response.json({
          jobs: [
            {
              id: 88002,
              name: 'build',
              status: 'completed',
              conclusion: 'failure',
              html_url: 'https://github.com/acme/web/actions/runs/88001/job/88002',
              steps: [{ name: 'build', status: 'completed', conclusion: 'failure', number: 1 }],
            },
          ],
        });
      }
      if (url.includes('/actions/runs/88001')) {
        return Response.json({
          id: 88001,
          name: 'Build',
          head_branch: 'main',
          head_sha: 'abc12345',
          status: 'completed',
          conclusion: 'failure',
          html_url: 'https://github.com/acme/web/actions/runs/88001',
          event: 'push',
        });
      }
      if (url.includes('/check-runs/88002/annotations')) {
        return Response.json([{ path: 'src/app.ts', start_line: 3, end_line: 3, annotation_level: 'failure', message: 'SyntaxError' }]);
      }
      return Response.json({}, { status: 404 });
    }) as unknown as typeof fetch;

    const client = new GitHubClient({ fetchImpl: mockGhFetch });
    const wh1 = await ingestGitHubWebhook(db, {
      workspaceId: 'ws_wh_test',
      deliveryId: 'deliv-1',
      eventName: 'workflow_run',
      signatureHeader: validSig,
      rawBody: webhookBody,
      secret,
      githubClient: client,
    });
    expect(wh1.accepted).toBe(true);
    expect(wh1.deduplicated).toBe(false);
    expect(wh1.incidentId).toBeTruthy();

    const wh2 = await ingestGitHubWebhook(db, {
      workspaceId: 'ws_wh_test',
      deliveryId: 'deliv-1',
      eventName: 'workflow_run',
      signatureHeader: validSig,
      rawBody: webhookBody,
      secret,
      githubClient: client,
    });
    expect(wh2.deduplicated).toBe(true);
    expect(wh2.incidentId).toBe(wh1.incidentId);

    // 2) Write rollback + secret redaction when GitHub returns 403 and echoes error body
    const runs = await db.select().from(ciRuns).where(eq(ciRuns.workspaceId, 'ws_wh_test'));
    const ciRunId = runs[0]!.id;
    await db.insert(agentRuns).values({
      id: 'run_rb',
      workspaceId: 'ws_wh_test',
      incidentId: wh1.incidentId!,
      modelProvider: 'fallback',
      modelName: 'deterministic',
      status: 'COMPLETED',
    });
    await db.transaction((tx) =>
      transitionIncident(tx, {
        workspaceId: 'ws_wh_test',
        incidentId: wh1.incidentId!,
        to: 'TRIAGING',
        actor: 'agent:test',
      }),
    );

    const proposed = await db.transaction((tx) =>
      proposeCodePatchRecord(tx, {
        workspaceId: 'ws_wh_test',
        incidentId: wh1.incidentId!,
        runId: 'run_rb',
        ciRunId,
        targetBranch: 'main',
        filePath: 'src/app.ts',
        originalContent: 'export const x = 1;\n',
        proposedContent: 'export const x = 2;\n',
        explanation: 'Fix value',
      }),
    );

    const secretToken = 'ghp_SUPER_SECRET_LEAK_TEST_12345';
    const failFetch = (async () =>
      new Response(`Bad credentials for ${secretToken}`, { status: 403 })) as unknown as typeof fetch;

    const rolledBack = await decideCodePatchApproval(db, {
      workspaceId: 'ws_wh_test',
      approvalId: proposed.approvalId!,
      decision: 'approve',
      actor: 'operator@relayops.dev',
      githubToken: secretToken,
      githubFetchImpl: failFetch,
    });

    expect(rolledBack.ok).toBe(false);
    expect(rolledBack.status).toBe('ROLLED_BACK');
    expect(rolledBack.message).not.toContain(secretToken);
    expect(rolledBack.message).toContain('[REDACTED_TOKEN]');
  });
});
