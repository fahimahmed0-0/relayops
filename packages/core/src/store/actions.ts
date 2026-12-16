import crypto from 'node:crypto';
import { and, eq, sql } from 'drizzle-orm';
import type { RelayDb, RelayTx } from '../db/client';
import {
  approvalRequests,
  auditLogs,
  idempotencyKeys,
  incidents,
  inventoryLocks,
  ledgerEntries,
  orders,
  payments,
  webhookDeliveries,
} from '../db/schema';
import { verifyWebhookSignature } from '../connectors/hmac';
import {
  evaluateLockReleasePolicy,
  evaluateRefundPolicy,
  evaluateWebhookReplayPolicy,
  InvariantViolationError,
  verifyStoreInvariants,
} from '../policy/engine';
import { sanitizeUntrustedPayload } from '../policy/sanitizer';
import {
  WebhookPaymentEventInputSchema,
  type PolicyCheckResult,
  type Severity,
  type StateDiffPreview,
} from '../schemas';
import { transitionIncident } from '../state-machine';

export interface IngestWebhookResult {
  accepted: boolean;
  deduplicated: boolean;
  incidentId: string;
  deliveryId: string;
  injectionDetected: boolean;
  injectionMatches: string[];
}

export async function ingestPaymentWebhook(
  db: RelayDb,
  params: {
    workspaceId: string;
    rawBody: string;
    signatureHeader: string | null;
    secret: string;
    nowMs?: number;
    title?: string;
    summary?: string;
    severity?: Severity;
    scenario?: string;
  },
): Promise<IngestWebhookResult> {
  const sigCheck = verifyWebhookSignature({
    secret: params.secret,
    signatureHeader: params.signatureHeader,
    rawBody: params.rawBody,
    nowMs: params.nowMs,
  });

  if (!sigCheck.valid) {
    throw new WebhookAuthError(sigCheck.reason);
  }

  let parsedRaw: unknown;
  try {
    parsedRaw = JSON.parse(params.rawBody);
  } catch {
    throw new Error('Invalid JSON payload in webhook body');
  }

  const event = WebhookPaymentEventInputSchema.parse(parsedRaw);
  const sanitization = sanitizeUntrustedPayload(event);

  return db.transaction(async (tx) => {
    const newDeliveryId = `wh_${crypto.randomUUID()}`;
    const insertedDelivery = await tx
      .insert(webhookDeliveries)
      .values({
        id: newDeliveryId,
        workspaceId: params.workspaceId,
        source: event.source,
        externalEventId: event.eventId,
        eventType: event.eventType,
        status: 'RECEIVED',
        attempts: 1,
        payloadJson: event,
      })
      .onConflictDoNothing()
      .returning({ id: webhookDeliveries.id });

    if (insertedDelivery.length === 0) {
      await tx.execute(sql`
        UPDATE webhook_deliveries
        SET attempts = attempts + 1
        WHERE workspace_id = ${params.workspaceId}
          AND source = ${event.source}
          AND external_event_id = ${event.eventId}
      `);

      const [existingDelivery] = await tx
        .select()
        .from(webhookDeliveries)
        .where(
          and(
            eq(webhookDeliveries.workspaceId, params.workspaceId),
            eq(webhookDeliveries.source, event.source),
            eq(webhookDeliveries.externalEventId, event.eventId),
          ),
        )
        .limit(1);

      const [existingIncident] = await tx
        .select()
        .from(incidents)
        .where(
          and(
            eq(incidents.workspaceId, params.workspaceId),
            eq(incidents.source, event.source),
            eq(incidents.externalEventId, event.eventId),
          ),
        )
        .limit(1);

      await tx.insert(auditLogs).values({
        id: `aud_${crypto.randomUUID()}`,
        workspaceId: params.workspaceId,
        incidentId: existingIncident?.id ?? null,
        actor: 'webhook-gateway',
        action: 'WEBHOOK_DEDUPLICATED',
        detailJson: {
          source: event.source,
          externalEventId: event.eventId,
          attempts: existingDelivery?.attempts ?? 2,
        },
      });

      return {
        accepted: true,
        deduplicated: true,
        incidentId: existingIncident?.id ?? '',
        deliveryId: existingDelivery?.id ?? '',
        injectionDetected: existingIncident?.injectionDetected ?? false,
        injectionMatches: (existingIncident?.injectionMatches as string[]) ?? [],
      };
    }

    const incidentId = `inc_${crypto.randomUUID().slice(0, 8)}`;
    const title =
      params.title ??
      (sanitization.injectionDetected
        ? `Suspicious payload in ${event.eventType} (${event.source})`
        : `Alert: ${event.eventType} (${event.source})`);
    const summary =
      params.summary ??
      `Ingested signed ${event.source} event ${event.eventId}${event.orderId ? ` for ${event.orderId}` : ''}.`;

    await tx.insert(incidents).values({
      id: incidentId,
      workspaceId: params.workspaceId,
      source: event.source,
      externalEventId: event.eventId,
      scenario: params.scenario ?? null,
      severity: params.severity ?? (sanitization.injectionDetected ? 'CRITICAL' : 'HIGH'),
      status: 'OPEN',
      title,
      summary,
      taintedPayload: event,
      injectionDetected: sanitization.injectionDetected,
      injectionMatches: sanitization.matches,
    });

    await tx.insert(auditLogs).values({
      id: `aud_${crypto.randomUUID()}`,
      workspaceId: params.workspaceId,
      incidentId,
      actor: 'webhook-gateway',
      action: sanitization.injectionDetected ? 'WEBHOOK_TAINTED_INGESTED' : 'WEBHOOK_INGESTED',
      detailJson: {
        source: event.source,
        externalEventId: event.eventId,
        injectionMatches: sanitization.matches,
      },
    });

    return {
      accepted: true,
      deduplicated: false,
      incidentId,
      deliveryId: newDeliveryId,
      injectionDetected: sanitization.injectionDetected,
      injectionMatches: sanitization.matches,
    };
  });
}

export class WebhookAuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WebhookAuthError';
  }
}

export async function buildStateDiffPreview(
  tx: RelayTx,
  params: {
    workspaceId: string;
    toolName: string;
    proposedArgs: Record<string, unknown>;
  },
): Promise<StateDiffPreview> {
  if (params.toolName === 'propose_bounded_refund') {
    const paymentId = String(params.proposedArgs.paymentId);
    const amountCents = Number(params.proposedArgs.amountCents);
    const [payment] = await tx
      .select()
      .from(payments)
      .where(and(eq(payments.id, paymentId), eq(payments.workspaceId, params.workspaceId)))
      .limit(1);

    const prevRefunded = payment?.refundedCents ?? 0;
    const nextRefunded = prevRefunded + amountCents;
    const captured = payment?.capturedCents ?? amountCents;
    const nextStatus = nextRefunded >= captured ? 'REFUNDED' : 'PARTIAL_REFUND';

    return {
      table: 'payments',
      recordId: paymentId,
      before: {
        refundedCents: prevRefunded,
        capturedCents: captured,
        status: payment?.status ?? 'CAPTURED',
      },
      after: {
        refundedCents: nextRefunded,
        capturedCents: captured,
        status: nextStatus,
      },
      ledgerDeltaCents: 0,
    };
  }

  if (params.toolName === 'propose_lock_release') {
    const lockId = String(params.proposedArgs.lockId);
    const [lock] = await tx
      .select()
      .from(inventoryLocks)
      .where(and(eq(inventoryLocks.id, lockId), eq(inventoryLocks.workspaceId, params.workspaceId)))
      .limit(1);

    return {
      table: 'inventory_locks',
      recordId: lockId,
      before: {
        status: lock?.status ?? 'LOCKED',
        sku: lock?.sku ?? '',
        quantity: lock?.quantity ?? 0,
        releasedAt: lock?.releasedAt ?? null,
      },
      after: {
        status: 'RELEASED',
        sku: lock?.sku ?? '',
        quantity: lock?.quantity ?? 0,
        releasedAt: 'NOW()',
      },
      ledgerDeltaCents: 0,
    };
  }

  const deliveryId = String(params.proposedArgs.deliveryId ?? '');
  const [delivery] = await tx
    .select()
    .from(webhookDeliveries)
    .where(
      and(eq(webhookDeliveries.id, deliveryId), eq(webhookDeliveries.workspaceId, params.workspaceId)),
    )
    .limit(1);

  return {
    table: 'webhook_deliveries',
    recordId: deliveryId,
    before: {
      status: delivery?.status ?? 'FAILED',
      attempts: delivery?.attempts ?? 1,
    },
    after: {
      status: 'REPLAYED',
      attempts: (delivery?.attempts ?? 1) + 1,
    },
    ledgerDeltaCents: 0,
  };
}

export interface DecideApprovalResult {
  ok: boolean;
  idempotentReplay: boolean;
  status: 'VERIFIED' | 'REJECTED' | 'ROLLED_BACK' | 'BLOCKED';
  message: string;
  policyCheck?: PolicyCheckResult;
  diff?: StateDiffPreview;
  invariantResult?: { ledgerNetDeltaCents: number; checkedPayments: number; checkedEntries: number };
}

export async function decideApproval(
  db: RelayDb,
  params: {
    workspaceId: string;
    approvalId: string;
    decision: 'approve' | 'reject';
    actor: string;
    reason?: string;
    editedAmountCents?: number;
    idempotencyKey?: string;
    simulateImbalanceForTest?: boolean;
  },
): Promise<DecideApprovalResult> {
  const scopedKey = `${params.workspaceId}:approval:${params.idempotencyKey ?? params.approvalId}`;

  // Step 1: Atomically claim idempotency lock and transition AWAITING_APPROVAL -> EXECUTING (or REJECTED)
  const claimResult = await db.transaction(async (tx) => {
    const existingKeys = await tx.execute(sql`
      SELECT key, status, response_json FROM idempotency_keys
      WHERE key = ${scopedKey}
      FOR UPDATE
    `);

    const existingKey = existingKeys.rows[0] as
      | { key: string; status: string; response_json: DecideApprovalResult | null }
      | undefined;

    if (existingKey) {
      if (existingKey.status === 'COMPLETED' && existingKey.response_json) {
        return { kind: 'REPLAY' as const, result: { ...existingKey.response_json, idempotentReplay: true } };
      }
      return {
        kind: 'REPLAY' as const,
        result: {
          ok: true,
          idempotentReplay: true,
          status: 'VERIFIED' as const,
          message: 'Concurrent approval execution already in progress.',
        },
      };
    }

    const lockedApprovals = await tx.execute(sql`
      SELECT id, incident_id, tool_name, proposed_args, status
      FROM approval_requests
      WHERE id = ${params.approvalId} AND workspace_id = ${params.workspaceId}
      FOR UPDATE
    `);

    const approval = lockedApprovals.rows[0] as
      | {
          id: string;
          incident_id: string;
          tool_name: string;
          proposed_args: Record<string, unknown>;
          status: string;
        }
      | undefined;

    if (!approval) {
      throw new Error(`Approval request not found in workspace: ${params.approvalId}`);
    }

    if (approval.status !== 'PENDING') {
      const priorStatus = approval.status === 'APPROVED' ? 'VERIFIED' : 'REJECTED';
      return {
        kind: 'REPLAY' as const,
        result: {
          ok: true,
          idempotentReplay: true,
          status: priorStatus as 'VERIFIED' | 'REJECTED',
          message: `Approval ${approval.id} already decided (${approval.status}).`,
        },
      };
    }

    await tx.insert(idempotencyKeys).values({
      key: scopedKey,
      workspaceId: params.workspaceId,
      scope: 'approval_decision',
      status: 'IN_PROGRESS',
    });

    if (params.decision === 'reject') {
      await tx
        .update(approvalRequests)
        .set({
          status: 'REJECTED',
          decidedBy: params.actor,
          decisionReason: params.reason ?? 'Rejected by operator',
          decidedAt: new Date(),
        })
        .where(eq(approvalRequests.id, approval.id));

      await transitionIncident(tx, {
        workspaceId: params.workspaceId,
        incidentId: approval.incident_id,
        to: 'REJECTED',
        actor: params.actor,
        reason: params.reason ?? 'Operator rejected proposed remediation',
        resolutionSummary: params.reason ?? 'Rejected by human operator',
      });

      const rejectedResult: DecideApprovalResult = {
        ok: true,
        idempotentReplay: false,
        status: 'REJECTED',
        message: 'Remediation rejected by human operator.',
      };

      await tx
        .update(idempotencyKeys)
        .set({ status: 'COMPLETED', responseJson: rejectedResult })
        .where(eq(idempotencyKeys.key, scopedKey));

      return { kind: 'DONE' as const, result: rejectedResult };
    }

    // Re-run policy validation before committing to EXECUTING
    const effectiveArgs = { ...approval.proposed_args };
    if (
      approval.tool_name === 'propose_bounded_refund' &&
      params.editedAmountCents !== undefined
    ) {
      effectiveArgs.amountCents = params.editedAmountCents;
    }

    const policyCheck = await runToolPolicy(tx, {
      workspaceId: params.workspaceId,
      incidentId: approval.incident_id,
      toolName: approval.tool_name,
      proposedArgs: effectiveArgs,
    });

    if (!policyCheck.allowed) {
      await tx
        .update(approvalRequests)
        .set({
          status: 'REJECTED',
          decidedBy: params.actor,
          decisionReason: `Policy blocked execution: ${policyCheck.code}`,
          decidedAt: new Date(),
        })
        .where(eq(approvalRequests.id, approval.id));

      await transitionIncident(tx, {
        workspaceId: params.workspaceId,
        incidentId: approval.incident_id,
        to: 'BLOCKED',
        actor: 'policy-engine',
        reason: policyCheck.message,
        resolutionSummary: `Blocked: ${policyCheck.code}`,
      });

      const blockedResult: DecideApprovalResult = {
        ok: false,
        idempotentReplay: false,
        status: 'BLOCKED',
        message: policyCheck.message,
        policyCheck,
      };

      await tx
        .update(idempotencyKeys)
        .set({ status: 'COMPLETED', responseJson: blockedResult })
        .where(eq(idempotencyKeys.key, scopedKey));

      return { kind: 'DONE' as const, result: blockedResult };
    }

    await transitionIncident(tx, {
      workspaceId: params.workspaceId,
      incidentId: approval.incident_id,
      to: 'EXECUTING',
      actor: params.actor,
      reason: params.reason ?? 'Operator approved Tier-2 remediation',
    });

    return {
      kind: 'EXECUTE' as const,
      approvalId: approval.id,
      incidentId: approval.incident_id,
      toolName: approval.tool_name,
      effectiveArgs,
      policyCheck,
    };
  });

  if (claimResult.kind === 'REPLAY' || claimResult.kind === 'DONE') {
    return claimResult.result;
  }

  // Step 2: Atomic store mutation + post-commit invariant verification
  try {
    return await db.transaction(async (tx) => {
      const diff = await buildStateDiffPreview(tx, {
        workspaceId: params.workspaceId,
        toolName: claimResult.toolName,
        proposedArgs: claimResult.effectiveArgs,
      });

      if (claimResult.toolName === 'propose_bounded_refund') {
        const paymentId = String(claimResult.effectiveArgs.paymentId);
        const amountCents = Number(claimResult.effectiveArgs.amountCents);
        const [payment] = await tx
          .select()
          .from(payments)
          .where(and(eq(payments.id, paymentId), eq(payments.workspaceId, params.workspaceId)))
          .limit(1);

        if (!payment) throw new Error(`Payment missing during execution: ${paymentId}`);

        const nextRefunded = payment.refundedCents + amountCents;
        const nextStatus = nextRefunded >= payment.capturedCents ? 'REFUNDED' : 'PARTIAL_REFUND';

        await tx
          .update(payments)
          .set({ refundedCents: nextRefunded, status: nextStatus })
          .where(eq(payments.id, payment.id));

        await tx
          .update(orders)
          .set({ status: nextStatus === 'REFUNDED' ? 'REFUNDED' : 'PARTIAL_REFUND' })
          .where(eq(orders.id, payment.orderId));

        const txGroupId = `tx_ref_${crypto.randomUUID().slice(0, 8)}`;
        await tx.insert(ledgerEntries).values([
          {
            id: `led_${crypto.randomUUID()}`,
            workspaceId: params.workspaceId,
            txGroupId,
            account: 'refund_liability',
            entryType: 'DEBIT',
            amountCents,
            referenceId: payment.id,
            memo: `Bounded refund approved for ${claimResult.incidentId}`,
          },
          {
            id: `led_${crypto.randomUUID()}`,
            workspaceId: params.workspaceId,
            txGroupId,
            account: 'gateway_settlement',
            entryType: 'CREDIT',
            amountCents,
            referenceId: payment.id,
            memo: `Bounded refund approved for ${claimResult.incidentId}`,
          },
        ]);

        if (params.simulateImbalanceForTest) {
          await tx.insert(ledgerEntries).values({
            id: `led_corrupt_${crypto.randomUUID()}`,
            workspaceId: params.workspaceId,
            txGroupId,
            account: 'corrupted_suspense',
            entryType: 'DEBIT',
            amountCents: 100,
            referenceId: payment.id,
            memo: 'Simulated post-commit imbalance fault',
          });
        }
      } else if (claimResult.toolName === 'propose_lock_release') {
        const lockId = String(claimResult.effectiveArgs.lockId);
        await tx
          .update(inventoryLocks)
          .set({ status: 'RELEASED', releasedAt: new Date() })
          .where(
            and(
              eq(inventoryLocks.id, lockId),
              eq(inventoryLocks.workspaceId, params.workspaceId),
            ),
          );
      } else if (claimResult.toolName === 'propose_webhook_replay') {
        const deliveryId = String(claimResult.effectiveArgs.deliveryId);
        await tx
          .update(webhookDeliveries)
          .set({ status: 'REPLAYED' })
          .where(
            and(
              eq(webhookDeliveries.id, deliveryId),
              eq(webhookDeliveries.workspaceId, params.workspaceId),
            ),
          );
        await tx.execute(sql`
          UPDATE webhook_deliveries SET attempts = attempts + 1
          WHERE id = ${deliveryId} AND workspace_id = ${params.workspaceId}
        `);
      }

      // Mathematical post-commit verification inside the transaction
      const invariantResult = await verifyStoreInvariants(tx, params.workspaceId);

      await tx
        .update(approvalRequests)
        .set({
          status: 'APPROVED',
          proposedArgs: claimResult.effectiveArgs,
          decidedBy: params.actor,
          decisionReason: params.reason ?? 'Approved and verified',
          decidedAt: new Date(),
        })
        .where(eq(approvalRequests.id, claimResult.approvalId));

      await transitionIncident(tx, {
        workspaceId: params.workspaceId,
        incidentId: claimResult.incidentId,
        to: 'VERIFIED',
        actor: 'invariant-verifier',
        reason: `Verified: ledger delta = ${invariantResult.ledgerNetDeltaCents} cents`,
        resolutionSummary: `Executed ${claimResult.toolName} and verified all store invariants.`,
      });

      const verifiedResult: DecideApprovalResult = {
        ok: true,
        idempotentReplay: false,
        status: 'VERIFIED',
        message: 'Remediation executed atomically and verified by post-commit invariants.',
        policyCheck: claimResult.policyCheck,
        diff,
        invariantResult,
      };

      await tx
        .update(idempotencyKeys)
        .set({ status: 'COMPLETED', responseJson: verifiedResult })
        .where(eq(idempotencyKeys.key, scopedKey));

      return verifiedResult;
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Post-commit invariant check failed';
    const isInvariant = err instanceof InvariantViolationError;

    // Step 2 rolled back cleanly; record ROLLED_BACK status in a fresh compensating tx
    return db.transaction(async (tx) => {
      await tx
        .update(approvalRequests)
        .set({
          status: 'REJECTED',
          decidedBy: 'invariant-verifier',
          decisionReason: message,
          decidedAt: new Date(),
        })
        .where(eq(approvalRequests.id, claimResult.approvalId));

      await transitionIncident(tx, {
        workspaceId: params.workspaceId,
        incidentId: claimResult.incidentId,
        to: 'ROLLED_BACK',
        actor: 'invariant-verifier',
        reason: message,
        resolutionSummary: `Rolled back automatically (${isInvariant ? err.code : 'EXECUTION_ERROR'}).`,
      });

      const rolledBackResult: DecideApprovalResult = {
        ok: false,
        idempotentReplay: false,
        status: 'ROLLED_BACK',
        message,
      };

      await tx
        .update(idempotencyKeys)
        .set({ status: 'COMPLETED', responseJson: rolledBackResult })
        .where(eq(idempotencyKeys.key, scopedKey));

      return rolledBackResult;
    });
  }
}

export async function runToolPolicy(
  tx: RelayTx,
  params: {
    workspaceId: string;
    incidentId: string;
    toolName: string;
    proposedArgs: Record<string, unknown>;
  },
): Promise<PolicyCheckResult> {
  if (params.toolName === 'propose_bounded_refund') {
    return evaluateRefundPolicy(tx, {
      workspaceId: params.workspaceId,
      incidentId: params.incidentId,
      paymentId: String(params.proposedArgs.paymentId ?? ''),
      amountCents: Number(params.proposedArgs.amountCents ?? 0),
    });
  }
  if (params.toolName === 'propose_lock_release') {
    return evaluateLockReleasePolicy(tx, {
      workspaceId: params.workspaceId,
      lockId: String(params.proposedArgs.lockId ?? ''),
    });
  }
  if (params.toolName === 'propose_webhook_replay') {
    return evaluateWebhookReplayPolicy(tx, {
      workspaceId: params.workspaceId,
      deliveryId: String(params.proposedArgs.deliveryId ?? ''),
    });
  }
  return {
    allowed: false,
    code: 'ERR_UNKNOWN_MUTATION_TOOL',
    message: `Unsupported Tier-2 tool: ${params.toolName}`,
    checks: [],
  };
}
