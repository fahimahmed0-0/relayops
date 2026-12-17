import { NextResponse } from 'next/server';
import {
  dispatchOperationalAlert,
  getDb,
  getGitHubWebhookSecret,
  GitHubWebhookAuthError,
  ingestGitHubWebhook,
  runCiRepairInvestigation,
} from '@relayops/core';
import { runAfterResponse } from '@/lib/after';
import { getOrCreateWorkspace } from '@/lib/workspace';

export const dynamic = 'force-dynamic';
export const maxDuration = 300;

export async function POST(req: Request) {
  const rawBody = await req.text();
  const signatureHeader = req.headers.get('x-hub-signature-256');
  const deliveryId = req.headers.get('x-github-delivery');
  const eventName = req.headers.get('x-github-event');

  const { workspaceId } = await getOrCreateWorkspace(req.headers.get('x-relayops-workspace'));
  const { db } = await getDb();

  try {
    const result = await ingestGitHubWebhook(db, {
      workspaceId,
      deliveryId,
      eventName,
      signatureHeader,
      rawBody,
      secret: getGitHubWebhookSecret(),
    });

    if (!result.deduplicated && !result.ignored && result.incidentId) {
      runAfterResponse(async () => {
        const res = await runCiRepairInvestigation(db, {
          workspaceId,
          incidentId: result.incidentId!,
        });
        await dispatchOperationalAlert({
          incidentId: result.incidentId!,
          status: res.finalStatus,
          title: `GitHub Webhook ${deliveryId ?? result.incidentId}`,
          summary: `Completed CI repair triage via ${res.provider} (${res.durationMs}ms).`,
        });
      });
    }

    return NextResponse.json(result, {
      status: result.deduplicated || result.ignored ? 200 : 202,
    });
  } catch (err) {
    if (err instanceof GitHubWebhookAuthError) {
      return NextResponse.json({ error: err.message }, { status: 401 });
    }
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Invalid GitHub webhook payload' },
      { status: 400 },
    );
  }
}
