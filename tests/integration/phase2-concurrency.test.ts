import crypto from 'node:crypto';
import { describe, expect, it, afterEach } from 'vitest';
import { and, eq } from 'drizzle-orm';
import {
  agentRuns,
  approvalRequests,
  auditLogs,
  createIsolatedTestDb,
  decideApproval,
  incidents,
  ingestPaymentWebhook,
  ledgerEntries,
  payments,
  seedWorkspace,
  signWebhookPayload,
} from '@relayops/core';

describe('Phase 2 Integration (PGlite): Concurrency, Rollback & Deduplication (T2.4–T2.7, T2.10)', () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const close = closers.pop();
      if (close) await close();
    }
  });

  async function seedPendingRefundApproval(wsId: string) {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, wsId);

    const incidentId = `inc_${crypto.randomUUID().slice(0, 6)}`;
    const runId = `run_${crypto.randomUUID().slice(0, 6)}`;
    const approvalId = `apr_${crypto.randomUUID().slice(0, 6)}`;

    await db.insert(incidents).values({
      id: incidentId,
      workspaceId: wsId,
      source: 'stripe',
      externalEventId: `evt_${incidentId}`,
      severity: 'HIGH',
      status: 'AWAITING_APPROVAL',
      title: 'Duplicate webhook charge on ORD-1001',
      summary: 'Overcharged $49.00',
      taintedPayload: {},
    });

    await db.insert(agentRuns).values({
      id: runId,
      workspaceId: wsId,
      incidentId,
      modelProvider: 'fallback',
      modelName: 'deterministic-v1',
      status: 'AWAITING_APPROVAL',
    });

    await db.insert(approvalRequests).values({
      id: approvalId,
      workspaceId: wsId,
      incidentId,
      runId,
      toolName: 'propose_bounded_refund',
      proposedArgs: {
        workspaceId: wsId,
        incidentId,
        paymentId: `${wsId}:pay_1001`,
        amountCents: 4900,
        reason: 'Refund duplicate $49.00 capture',
        idempotencyKey: `idem_${approvalId}`,
      },
      policyReport: { allowed: true, code: 'POLICY_PASS', message: 'ok', checks: [] },
      stateDiffPreview: { table: 'payments', recordId: `${wsId}:pay_1001`, before: {}, after: {}, ledgerDeltaCents: 0 },
      status: 'PENDING',
    });

    return { db, incidentId, approvalId };
  }

  it('T2.4 & T2.6 & T2.10: concurrent double-approve executes refund once, balances ledger, and writes audit logs', async () => {
    const { db, incidentId, approvalId } = await seedPendingRefundApproval('ws_conc');

    const [first, second] = await Promise.all([
      decideApproval(db, {
        workspaceId: 'ws_conc',
        approvalId,
        decision: 'approve',
        actor: 'operator_1',
        idempotencyKey: 'same_click_key',
      }),
      decideApproval(db, {
        workspaceId: 'ws_conc',
        approvalId,
        decision: 'approve',
        actor: 'operator_1',
        idempotencyKey: 'same_click_key',
      }),
    ]);

    const outcomes = [first, second];
    expect(outcomes.some((r) => !r.idempotentReplay && r.status === 'VERIFIED')).toBe(true);
    expect(outcomes.some((r) => r.idempotentReplay)).toBe(true);

    const [payment] = await db
      .select()
      .from(payments)
      .where(eq(payments.id, 'ws_conc:pay_1001'));
    expect(payment?.refundedCents).toBe(4900); // Refunded ONCE, not 9800!
    expect(payment?.status).toBe('PARTIAL_REFUND');

    const entries = await db
      .select()
      .from(ledgerEntries)
      .where(eq(ledgerEntries.workspaceId, 'ws_conc'));
    const netDelta = entries.reduce(
      (acc, e) => acc + (e.entryType === 'DEBIT' ? e.amountCents : -e.amountCents),
      0,
    );
    expect(netDelta).toBe(0);

    const logs = await db
      .select()
      .from(auditLogs)
      .where(and(eq(auditLogs.workspaceId, 'ws_conc'), eq(auditLogs.incidentId, incidentId)));
    expect(logs.some((l) => l.action === 'STATE_EXECUTING_TO_VERIFIED')).toBe(true);
  });

  it('T2.5: rolls back atomic transaction completely when post-commit invariant fails', async () => {
    const { db, incidentId, approvalId } = await seedPendingRefundApproval('ws_rb');

    const res = await decideApproval(db, {
      workspaceId: 'ws_rb',
      approvalId,
      decision: 'approve',
      actor: 'operator_1',
      idempotencyKey: 'corrupt_run',
      simulateImbalanceForTest: true,
    });

    expect(res.ok).toBe(false);
    expect(res.status).toBe('ROLLED_BACK');

    // Payment must remain completely untouched due to rollback
    const [payment] = await db
      .select()
      .from(payments)
      .where(eq(payments.id, 'ws_rb:pay_1001'));
    expect(payment?.refundedCents).toBe(0);
    expect(payment?.status).toBe('CAPTURED');

    const [inc] = await db.select().from(incidents).where(eq(incidents.id, incidentId));
    expect(inc?.status).toBe('ROLLED_BACK');
  });

  it('T2.7: deduplicates identical signed webhook deliveries via Postgres unique constraint', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, 'ws_wh');

    const secret = 'whsec_test';
    const rawBody = JSON.stringify({
      eventId: 'evt_dup_99',
      source: 'stripe',
      eventType: 'payment_intent.succeeded',
      orderId: 'ws_wh:ord_1001',
      paymentId: 'ws_wh:pay_1001',
      amountCents: 4900,
    });
    const nowMs = Date.now();
    const sig = signWebhookPayload(secret, Math.floor(nowMs / 1000), rawBody);

    const first = await ingestPaymentWebhook(db, {
      workspaceId: 'ws_wh',
      rawBody,
      signatureHeader: sig,
      secret,
      nowMs,
    });
    const second = await ingestPaymentWebhook(db, {
      workspaceId: 'ws_wh',
      rawBody,
      signatureHeader: sig,
      secret,
      nowMs,
    });

    expect(first.deduplicated).toBe(false);
    expect(second.deduplicated).toBe(true);
    expect(second.incidentId).toBe(first.incidentId);

    const wsIncidents = await db
      .select()
      .from(incidents)
      .where(eq(incidents.workspaceId, 'ws_wh'));
    expect(wsIncidents).toHaveLength(1);
  });
});
