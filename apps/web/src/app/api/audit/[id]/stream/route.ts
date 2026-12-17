import { and, asc, eq } from 'drizzle-orm';
import {
  agentRuns,
  auditScans,
  dispatchOperationalAlert,
  getDb,
  GitHubApiError,
  runProjectAudit,
  SsrfBlockedError,
  traceSteps,
  type AuditScanInput,
  type LlmProviderName,
} from '@relayops/core';
import { runAfterResponse } from '@/lib/after';
import { getOrCreateWorkspace } from '@/lib/workspace';

export const dynamic = 'force-dynamic';
export const maxDuration = 300;

export async function GET(
  req: Request,
  context: { params: Promise<{ id: string }> },
) {
  const { id: scanId } = await context.params;
  const { workspaceId } = await getOrCreateWorkspace(req.headers.get('x-relayops-workspace'));
  const { db } = await getDb();

  const [scan] = await db
    .select()
    .from(auditScans)
    .where(and(eq(auditScans.id, scanId), eq(auditScans.workspaceId, workspaceId)))
    .limit(1);

  if (!scan) {
    return new Response(JSON.stringify({ error: 'Audit scan not found' }), {
      status: 404,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  const encoder = new TextEncoder();
  const url = new URL(req.url);
  const providerOverride = url.searchParams.get('provider') as ('auto' | LlmProviderName) | null;
  const transientToken = req.headers.get('x-github-token')?.trim() || undefined;

  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      const send = (event: string, data: unknown) => {
        controller.enqueue(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
      };

      try {
        if (scan.status !== 'PENDING') {
          const existingSteps = scan.incidentId
            ? await db
                .select()
                .from(traceSteps)
                .where(
                  and(
                    eq(traceSteps.incidentId, scan.incidentId),
                    eq(traceSteps.workspaceId, workspaceId),
                  ),
                )
                .orderBy(asc(traceSteps.seq))
            : [];

          for (const step of existingSteps) {
            send('step', step);
          }

          send('done', {
            scanId: scan.id,
            reportSlug: scan.reportSlug,
            score: scan.score,
            grade: scan.grade,
            status: scan.status,
            llmUsed: scan.llmUsed,
            replayed: true,
          });
          controller.close();
          return;
        }

        const meta = (scan.metadataJson ?? {}) as {
          pendingInput?: AuditScanInput;
          preferredProvider?: 'auto' | LlmProviderName;
        };

        const [runRow] = scan.incidentId
          ? await db
              .select({ id: agentRuns.id })
              .from(agentRuns)
              .where(eq(agentRuns.incidentId, scan.incidentId))
              .limit(1)
          : [];

        if (!meta.pendingInput || !scan.incidentId || !runRow) {
          send('error', { message: 'Queued audit metadata incomplete.' });
          controller.close();
          return;
        }

        send('status', { scanId: scan.id, status: 'RUNNING' });

        const result = await runProjectAudit(db, {
          workspaceId,
          input: {
            ...meta.pendingInput,
            ...(transientToken ? { githubToken: transientToken } : {}),
          },
          preferredProvider: providerOverride ?? meta.preferredProvider ?? 'auto',
          existingScan: {
            scanId: scan.id,
            reportSlug: scan.reportSlug,
            incidentId: scan.incidentId,
            runId: runRow.id,
          },
          onStep: (step) => {
            send('step', step);
          },
        });

        send('done', {
          scanId: result.scanId,
          reportSlug: result.reportSlug,
          incidentId: result.incidentId,
          score: result.score,
          grade: result.grade,
          finalStatus: result.finalStatus,
          approvalId: result.approvalId ?? null,
          codePatchId: result.codePatchId ?? null,
          llmUsed: result.llmUsed,
          findingsCount: result.findings.length,
        });

        runAfterResponse(async () => {
          await dispatchOperationalAlert({
            incidentId: result.incidentId,
            status: result.finalStatus,
            title: `Audit ${result.reportSlug} -> Grade ${result.grade} (${result.score}/100)`,
            summary: `${result.findings.length} finding(s) detected.`,
          });
        });
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Audit stream error';
        const code =
          err instanceof SsrfBlockedError || err instanceof GitHubApiError
            ? err.code
            : 'ERR_AUDIT_STREAM';
        send('error', { message, code });
      } finally {
        controller.close();
      }
    },
  });

  return new Response(stream, {
    headers: {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
    },
  });
}
