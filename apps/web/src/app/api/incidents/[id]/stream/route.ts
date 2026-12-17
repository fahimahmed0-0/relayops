import { and, asc, eq } from 'drizzle-orm';
import {
  dispatchOperationalAlert,
  getDb,
  incidents,
  runCiRepairInvestigation,
  traceSteps,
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
  const { id: incidentId } = await context.params;
  const { workspaceId } = await getOrCreateWorkspace(req.headers.get('x-relayops-workspace'));
  const { db } = await getDb();

  const url = new URL(req.url);
  const providerParam = (url.searchParams.get('provider') ?? 'auto') as 'auto' | LlmProviderName;

  const [incident] = await db
    .select()
    .from(incidents)
    .where(and(eq(incidents.id, incidentId), eq(incidents.workspaceId, workspaceId)))
    .limit(1);

  if (!incident) {
    return new Response(JSON.stringify({ error: 'Incident not found' }), {
      status: 404,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  const encoder = new TextEncoder();

  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      const send = (event: string, data: unknown) => {
        controller.enqueue(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
      };

      try {
        // If already triaged/terminal, replay persisted steps smoothly
        if (incident.status !== 'OPEN') {
          const existingSteps = await db
            .select()
            .from(traceSteps)
            .where(and(eq(traceSteps.incidentId, incident.id), eq(traceSteps.workspaceId, workspaceId)))
            .orderBy(asc(traceSteps.seq));

          for (const step of existingSteps) {
            send('step', step);
          }
          send('done', {
            incidentId: incident.id,
            finalStatus: incident.status,
            replayed: true,
          });
          controller.close();
          return;
        }

        send('status', { incidentId: incident.id, status: 'TRIAGING' });

        const result = await runCiRepairInvestigation(db, {
          workspaceId,
          incidentId: incident.id,
          preferredProvider: providerParam,
          onStep: (step) => {
            send('step', step);
          },
        });

        send('done', {
          incidentId: incident.id,
          runId: result.runId,
          finalStatus: result.finalStatus,
          approvalId: result.approvalId ?? null,
          provider: result.provider,
          model: result.model,
          fallbackUsed: result.fallbackUsed,
          totalTokens: result.totalTokens,
          durationMs: result.durationMs,
        });

        runAfterResponse(async () => {
          await dispatchOperationalAlert({
            incidentId: incident.id,
            status: result.finalStatus,
            title: incident.title,
            summary: `${incident.summary} (${result.provider})`,
          });
        });
      } catch (err) {
        send('error', {
          message: err instanceof Error ? err.message : 'Investigation stream error',
        });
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
