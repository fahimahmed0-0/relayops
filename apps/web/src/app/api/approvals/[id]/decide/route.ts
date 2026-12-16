import { NextResponse } from 'next/server';
import {
  ApprovalDecisionInputSchema,
  decideApproval,
  dispatchOperationalAlert,
  getDb,
} from '@relayops/core';
import { runAfterResponse } from '@/lib/after';
import { getOrCreateWorkspace } from '@/lib/workspace';

export async function POST(
  req: Request,
  context: { params: Promise<{ id: string }> },
) {
  const { id: approvalId } = await context.params;
  let bodyJson: unknown;
  try {
    bodyJson = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  const parsed = ApprovalDecisionInputSchema.safeParse(bodyJson);
  if (!parsed.success) {
    return NextResponse.json(
      { error: parsed.error.issues[0]?.message ?? 'Invalid decision payload' },
      { status: 400 },
    );
  }

  const { workspaceId } = await getOrCreateWorkspace(req.headers.get('x-relayops-workspace'));
  const { db } = await getDb();

  try {
    const result = await decideApproval(db, {
      workspaceId,
      approvalId,
      decision: parsed.data.decision,
      actor: parsed.data.actor,
      reason: parsed.data.reason,
      editedAmountCents: parsed.data.editedAmountCents,
      idempotencyKey: parsed.data.idempotencyKey,
    });

    if (!result.idempotentReplay) {
      runAfterResponse(async () => {
        await dispatchOperationalAlert({
          incidentId: approvalId,
          status: result.status,
          title: `Approval ${approvalId} -> ${result.status}`,
          summary: result.message,
        });
      });
    }

    return NextResponse.json(result, { status: result.ok ? 200 : 409 });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Approval decision failed' },
      { status: 404 },
    );
  }
}
