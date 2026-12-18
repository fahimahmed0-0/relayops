import { NextResponse } from 'next/server';
import { asc, desc, eq } from 'drizzle-orm';
import {
  agentRuns,
  approvalRequests,
  auditFindings,
  auditLogs,
  auditScans,
  codePatches,
  getDb,
  incidents,
  resolveConfiguredProvider,
  traceSteps,
} from '@relayops/core';
import { getOrCreateWorkspace, workspaceCookieHeader } from '@/lib/workspace';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  try {
    const { workspaceId, cookieValue, isNew } = await getOrCreateWorkspace(
      req.headers.get('x-relayops-workspace'),
    );
    const { db, engine } = await getDb();

    const [wsIncidents, wsRuns, wsSteps, wsApprovals, wsAudit, wsScans, wsFindings, wsPatches] =
      await Promise.all([
        db
          .select()
          .from(incidents)
          .where(eq(incidents.workspaceId, workspaceId))
          .orderBy(desc(incidents.createdAt)),
        db
          .select()
          .from(agentRuns)
          .where(eq(agentRuns.workspaceId, workspaceId))
          .orderBy(desc(agentRuns.createdAt)),
        db
          .select()
          .from(traceSteps)
          .where(eq(traceSteps.workspaceId, workspaceId))
          .orderBy(asc(traceSteps.seq)),
        db
          .select()
          .from(approvalRequests)
          .where(eq(approvalRequests.workspaceId, workspaceId))
          .orderBy(desc(approvalRequests.createdAt)),
        db
          .select()
          .from(auditLogs)
          .where(eq(auditLogs.workspaceId, workspaceId))
          .orderBy(desc(auditLogs.createdAt))
          .limit(50),
        db
          .select()
          .from(auditScans)
          .where(eq(auditScans.workspaceId, workspaceId))
          .orderBy(desc(auditScans.createdAt))
          .limit(30),
        db
          .select()
          .from(auditFindings)
          .where(eq(auditFindings.workspaceId, workspaceId))
          .orderBy(desc(auditFindings.createdAt))
          .limit(120),
        db
          .select({
            id: codePatches.id,
            incidentId: codePatches.incidentId,
            ciRunId: codePatches.ciRunId,
            targetBranch: codePatches.targetBranch,
            filePath: codePatches.filePath,
            unifiedDiff: codePatches.unifiedDiff,
            linesAdded: codePatches.linesAdded,
            linesRemoved: codePatches.linesRemoved,
            astVerified: codePatches.astVerified,
            status: codePatches.status,
            prNumber: codePatches.prNumber,
            prUrl: codePatches.prUrl,
            prBranch: codePatches.prBranch,
            createdAt: codePatches.createdAt,
          })
          .from(codePatches)
          .where(eq(codePatches.workspaceId, workspaceId))
          .orderBy(desc(codePatches.createdAt))
          .limit(30),
      ]);

    const llm = resolveConfiguredProvider('auto');
    const res = NextResponse.json({
      workspaceId,
      engine,
      llmProvider: llm.provider,
      llmModel: llm.model,
      incidents: wsIncidents,
      runs: wsRuns,
      steps: wsSteps,
      approvals: wsApprovals,
      auditLogs: wsAudit,
      scans: wsScans,
      findings: wsFindings,
      patches: wsPatches,
    });

    if (isNew && !req.headers.get('x-relayops-workspace')) {
      res.headers.set('Set-Cookie', workspaceCookieHeader(cookieValue));
    }
    return res;
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Database initialization failed';
    return NextResponse.json(
      { error: message, code: 'ERR_DB_UNAVAILABLE' },
      { status: message.includes('DATABASE_URL') ? 503 : 500 },
    );
  }
}
