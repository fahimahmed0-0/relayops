import { NextResponse } from 'next/server';
import {
  dispatchOperationalAlert,
  getDb,
  getWebhookSecret,
  ingestPaymentWebhook,
  runIncidentInvestigation,
  WebhookAuthError,
} from '@relayops/core';
import { runAfterResponse } from '@/lib/after';
import { getOrCreateWorkspace } from '@/lib/workspace';

export async function POST(req: Request) {
  const rawBody = await req.text();
  const signatureHeader = req.headers.get('x-relayops-signature');
  const { workspaceId } = await getOrCreateWorkspace(req.headers.get('x-relayops-workspace'));
  const { db } = await getDb();

  try {
    const result = await ingestPaymentWebhook(db, {
      workspaceId,
      rawBody,
      signatureHeader,
      secret: getWebhookSecret(),
    });

    if (!result.deduplicated && result.incidentId) {
      runAfterResponse(async () => {
        const run = await runIncidentInvestigation(db, {
          workspaceId,
          incidentId: result.incidentId,
        });
        await dispatchOperationalAlert({
          incidentId: result.incidentId,
          status: run.finalStatus,
          title: `Webhook Incident ${result.incidentId}`,
          summary: `Completed triage in ${run.durationMs}ms via ${run.provider}.`,
        });
      });
    }

    return NextResponse.json(result, { status: result.deduplicated ? 200 : 202 });
  } catch (err) {
    if (err instanceof WebhookAuthError) {
      return NextResponse.json({ error: err.message }, { status: 401 });
    }
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Invalid webhook payload' },
      { status: 400 },
    );
  }
}
