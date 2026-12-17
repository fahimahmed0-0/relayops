import crypto from 'node:crypto';
import { and, eq, sql } from 'drizzle-orm';
import { auditLogs, incidents } from './db/schema';
import type { RelayTx } from './db/client';
import type { IncidentStatus } from './schemas';

const ALLOWED_TRANSITIONS: Record<IncidentStatus, readonly IncidentStatus[]> = {
  OPEN: ['TRIAGING', 'BLOCKED', 'ESCALATED'],
  TRIAGING: ['AWAITING_APPROVAL', 'VERIFIED', 'BLOCKED', 'ESCALATED'],
  AWAITING_APPROVAL: ['EXECUTING', 'REJECTED', 'ESCALATED', 'BLOCKED'],
  EXECUTING: ['VERIFIED', 'ROLLED_BACK'],
  VERIFIED: [],
  ROLLED_BACK: ['ESCALATED'],
  BLOCKED: [],
  ESCALATED: [],
  REJECTED: [],
};

export class IllegalStateTransitionError extends Error {
  readonly from: IncidentStatus;
  readonly to: IncidentStatus;

  constructor(from: IncidentStatus, to: IncidentStatus) {
    super(`Illegal incident state transition: ${from} -> ${to}`);
    this.name = 'IllegalStateTransitionError';
    this.from = from;
    this.to = to;
  }
}

export function canTransition(from: IncidentStatus, to: IncidentStatus): boolean {
  return ALLOWED_TRANSITIONS[from].includes(to);
}

export async function transitionIncident(
  tx: RelayTx,
  params: {
    workspaceId: string;
    incidentId: string;
    to: IncidentStatus;
    actor: string;
    reason?: string;
    confidenceScore?: number;
    resolutionSummary?: string;
  },
): Promise<{ from: IncidentStatus; to: IncidentStatus }> {
  // Lock row for update so concurrent state changes serialize cleanly
  const rows = await tx.execute(sql`
    SELECT id, status FROM incidents
    WHERE id = ${params.incidentId} AND workspace_id = ${params.workspaceId}
    FOR UPDATE
  `);

  const row = rows.rows[0] as { id: string; status: IncidentStatus } | undefined;
  if (!row) {
    throw new Error(`Incident not found in workspace: ${params.incidentId}`);
  }

  const from = row.status;
  if (!canTransition(from, params.to)) {
    throw new IllegalStateTransitionError(from, params.to);
  }

  await tx
    .update(incidents)
    .set({
      status: params.to,
      updatedAt: new Date(),
      ...(params.confidenceScore !== undefined ? { confidenceScore: params.confidenceScore } : {}),
      ...(params.resolutionSummary !== undefined
        ? { resolutionSummary: params.resolutionSummary }
        : {}),
    })
    .where(and(eq(incidents.id, params.incidentId), eq(incidents.workspaceId, params.workspaceId)));

  await tx.insert(auditLogs).values({
    id: `aud_${crypto.randomUUID()}`,
    workspaceId: params.workspaceId,
    incidentId: params.incidentId,
    actor: params.actor,
    action: `STATE_${from}_TO_${params.to}`,
    detailJson: {
      from,
      to: params.to,
      reason: params.reason ?? null,
    },
  });

  return { from, to: params.to };
}
