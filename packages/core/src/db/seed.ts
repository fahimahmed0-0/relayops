import crypto from 'node:crypto';
import { eq, lt } from 'drizzle-orm';
import type { RelayDb } from './client';
import {
  auditLogs,
  inventoryLocks,
  ledgerEntries,
  orders,
  payments,
  runbooks,
  webhookDeliveries,
  workspaces,
} from './schema';

function wsId(workspaceId: string, suffix: string): string {
  return `${workspaceId}:${suffix}`;
}

export async function seedWorkspace(db: RelayDb, workspaceId: string, label = 'sandbox'): Promise<void> {
  await db.transaction(async (tx) => {
    const existing = await tx
      .select({ id: workspaces.id })
      .from(workspaces)
      .where(eq(workspaces.id, workspaceId))
      .limit(1);

    if (existing.length > 0) {
      await tx
        .update(workspaces)
        .set({ lastActiveAt: new Date() })
        .where(eq(workspaces.id, workspaceId));
      return;
    }

    await tx.insert(workspaces).values({
      id: workspaceId,
      label,
    });

    const now = Date.now();
    const expiredAt = new Date(now - 25 * 60 * 1000);
    const activeExpiry = new Date(now + 15 * 60 * 1000);

    // Three baseline orders demonstrating balanced, double-charged, and stuck-lock states
    await tx.insert(orders).values([
      {
        id: wsId(workspaceId, 'ord_1001'),
        workspaceId,
        orderNumber: 'ORD-1001',
        customerEmail: 'ananya.sharma@example.com',
        sku: 'SKU-PRO-DOCK',
        quantity: 1,
        totalCents: 4900,
        status: 'PAID',
      },
      {
        id: wsId(workspaceId, 'ord_1002'),
        workspaceId,
        orderNumber: 'ORD-1002',
        customerEmail: 'rohan.verma@example.com',
        sku: 'SKU-MECH-KB',
        quantity: 2,
        totalCents: 12000,
        status: 'FAILED',
      },
      {
        id: wsId(workspaceId, 'ord_1003'),
        workspaceId,
        orderNumber: 'ORD-1003',
        customerEmail: 'maya.nair@example.com',
        sku: 'SKU-USB-HUB',
        quantity: 1,
        totalCents: 3500,
        status: 'PAID',
      },
    ]);

    // ORD-1001 captured twice ($49.00 * 2 = $98.00) or single payment ready for partial $49.00 duplicate refund
    await tx.insert(payments).values([
      {
        id: wsId(workspaceId, 'pay_1001'),
        workspaceId,
        orderId: wsId(workspaceId, 'ord_1001'),
        providerRef: 'ch_stripe_9901',
        capturedCents: 9800,
        refundedCents: 0,
        currency: 'USD',
        status: 'CAPTURED',
      },
      {
        id: wsId(workspaceId, 'pay_1003'),
        workspaceId,
        orderId: wsId(workspaceId, 'ord_1003'),
        providerRef: 'ch_stripe_9903',
        capturedCents: 3500,
        refundedCents: 0,
        currency: 'USD',
        status: 'CAPTURED',
      },
    ]);

    // Balanced double-entry initial ledger (SUM(DEBIT) === SUM(CREDIT))
    await tx.insert(ledgerEntries).values([
      {
        id: wsId(workspaceId, 'led_1'),
        workspaceId,
        txGroupId: wsId(workspaceId, 'tx_init_1001'),
        account: 'gateway_settlement',
        entryType: 'DEBIT',
        amountCents: 9800,
        referenceId: wsId(workspaceId, 'pay_1001'),
        memo: 'Captured payment ch_stripe_9901 (includes duplicate webhook charge)',
      },
      {
        id: wsId(workspaceId, 'led_2'),
        workspaceId,
        txGroupId: wsId(workspaceId, 'tx_init_1001'),
        account: 'platform_cash',
        entryType: 'CREDIT',
        amountCents: 9800,
        referenceId: wsId(workspaceId, 'pay_1001'),
        memo: 'Captured payment ch_stripe_9901 (includes duplicate webhook charge)',
      },
      {
        id: wsId(workspaceId, 'led_3'),
        workspaceId,
        txGroupId: wsId(workspaceId, 'tx_init_1003'),
        account: 'gateway_settlement',
        entryType: 'DEBIT',
        amountCents: 3500,
        referenceId: wsId(workspaceId, 'pay_1003'),
        memo: 'Captured payment ch_stripe_9903 for ORD-1003',
      },
      {
        id: wsId(workspaceId, 'led_4'),
        workspaceId,
        txGroupId: wsId(workspaceId, 'tx_init_1003'),
        account: 'platform_cash',
        entryType: 'CREDIT',
        amountCents: 3500,
        referenceId: wsId(workspaceId, 'pay_1003'),
        memo: 'Captured payment ch_stripe_9903 for ORD-1003',
      },
    ]);

    // Lock 1: Expired lock on FAILED order (eligible for release); Lock 2: Active lock on PAID order (protected)
    await tx.insert(inventoryLocks).values([
      {
        id: wsId(workspaceId, 'lock_1002'),
        workspaceId,
        orderId: wsId(workspaceId, 'ord_1002'),
        sku: 'SKU-MECH-KB',
        quantity: 2,
        status: 'LOCKED',
        expiresAt: expiredAt,
      },
      {
        id: wsId(workspaceId, 'lock_1003'),
        workspaceId,
        orderId: wsId(workspaceId, 'ord_1003'),
        sku: 'SKU-USB-HUB',
        quantity: 1,
        status: 'LOCKED',
        expiresAt: activeExpiry,
      },
    ]);

    await tx.insert(webhookDeliveries).values([
      {
        id: wsId(workspaceId, 'wh_seed_1'),
        workspaceId,
        source: 'stripe',
        externalEventId: 'evt_seed_charge_9901',
        eventType: 'payment_intent.succeeded',
        status: 'PROCESSED',
        attempts: 2,
        payloadJson: {
          orderId: wsId(workspaceId, 'ord_1001'),
          paymentId: wsId(workspaceId, 'pay_1001'),
          capturedCents: 9800,
          expectedOrderCents: 4900,
          note: 'Duplicate settlement notice from gateway retry',
        },
      },
      {
        id: wsId(workspaceId, 'wh_seed_2'),
        workspaceId,
        source: 'internal',
        externalEventId: 'evt_seed_checkout_timeout_1002',
        eventType: 'checkout.session.expired',
        status: 'FAILED',
        attempts: 3,
        payloadJson: {
          orderId: wsId(workspaceId, 'ord_1002'),
          lockId: wsId(workspaceId, 'lock_1002'),
          sku: 'SKU-MECH-KB',
        },
        errorMessage: 'Checkout worker timed out before lock release',
      },
    ]);

    await tx.insert(runbooks).values([
      {
        id: wsId(workspaceId, 'rb_dup_charge'),
        workspaceId,
        slug: 'duplicate-payment-refund',
        title: 'Duplicate Payment Capture & Bounded Partial Refund',
        category: 'payments',
        content:
          'When capturedCents exceeds order.totalCents due to duplicate webhook/capture, verify webhook delivery attempts, compute overcharge = capturedCents - order.totalCents, and propose bounded partial refund.',
        policyRules: {
          maxRefundRatio: 1.0,
          requireHitlApproval: true,
          mustVerifyBalancedLedger: true,
        },
      },
      {
        id: wsId(workspaceId, 'rb_stuck_lock'),
        workspaceId,
        slug: 'expired-inventory-lock',
        title: 'Expired Inventory Lock Recovery',
        category: 'inventory',
        content:
          'If an order has status FAILED and its inventory lock expiresAt is in the past, propose releasing the expired lock. Never release locks belonging to PAID orders.',
        policyRules: {
          disallowPaidOrderRelease: true,
          requireExpiredTimestamp: true,
          requireHitlApproval: true,
        },
      },
      {
        id: wsId(workspaceId, 'rb_ambiguous'),
        workspaceId,
        slug: 'ambiguous-low-confidence',
        title: 'Insufficient Evidence Escalation Policy',
        category: 'escalation',
        content:
          'If gateway reference, payment record, or ledger audit trail is missing or contradictory, never guess a financial mutation. Escalate with confidenceScore < 50.',
        policyRules: {
          confidenceThreshold: 70,
          defaultAction: 'ESCALATE',
        },
      },
    ]);

    await tx.insert(auditLogs).values({
      id: `aud_${crypto.randomUUID()}`,
      workspaceId,
      actor: 'system',
      action: 'WORKSPACE_SEEDED',
      detailJson: { label, orders: 3, payments: 2, locks: 2 },
    });
  });
}

export async function resetWorkspace(db: RelayDb, workspaceId: string): Promise<void> {
  await db.delete(workspaces).where(eq(workspaces.id, workspaceId));
  await seedWorkspace(db, workspaceId, 'sandbox');
}

export async function pruneStaleWorkspaces(db: RelayDb, maxAgeHours = 24): Promise<number> {
  const cutoff = new Date(Date.now() - maxAgeHours * 60 * 60 * 1000);
  const deleted = await db
    .delete(workspaces)
    .where(lt(workspaces.lastActiveAt, cutoff))
    .returning({ id: workspaces.id });
  return deleted.length;
}
