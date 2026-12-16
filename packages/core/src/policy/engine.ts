import { and, eq } from 'drizzle-orm';
import type { RelayTx } from '../db/client';
import {
  incidents,
  inventoryLocks,
  ledgerEntries,
  orders,
  payments,
  webhookDeliveries,
} from '../db/schema';
import type { PolicyCheckResult } from '../schemas';

export const MAX_SINGLE_REFUND_CENTS = 50_000; // $500.00 upper safety cap

export class InvariantViolationError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'InvariantViolationError';
    this.code = code;
  }
}

export async function evaluateRefundPolicy(
  tx: RelayTx,
  params: {
    workspaceId: string;
    incidentId: string;
    paymentId: string;
    amountCents: number;
  },
): Promise<PolicyCheckResult> {
  const checks: PolicyCheckResult['checks'] = [];

  const isPositiveInt = Number.isInteger(params.amountCents) && params.amountCents > 0;
  checks.push({
    name: 'positive_integer_cents',
    passed: isPositiveInt,
    detail: isPositiveInt
      ? `amountCents=${params.amountCents} is a positive integer`
      : `Invalid refund amountCents=${params.amountCents}`,
  });

  const withinCap = params.amountCents <= MAX_SINGLE_REFUND_CENTS;
  checks.push({
    name: 'max_single_refund_cap',
    passed: withinCap,
    detail: withinCap
      ? `amountCents=${params.amountCents} <= cap=${MAX_SINGLE_REFUND_CENTS}`
      : `amountCents=${params.amountCents} exceeds cap=${MAX_SINGLE_REFUND_CENTS}`,
  });

  const [incident] = await tx
    .select()
    .from(incidents)
    .where(and(eq(incidents.id, params.incidentId), eq(incidents.workspaceId, params.workspaceId)))
    .limit(1);

  const [payment] = await tx
    .select()
    .from(payments)
    .where(and(eq(payments.id, params.paymentId), eq(payments.workspaceId, params.workspaceId)))
    .limit(1);

  checks.push({
    name: 'payment_exists_in_workspace',
    passed: Boolean(payment),
    detail: payment
      ? `Found payment ${payment.id} (${payment.providerRef})`
      : `Payment ${params.paymentId} not found in workspace`,
  });

  if (!payment || !incident) {
    return {
      allowed: false,
      code: 'ERR_PAYMENT_OR_INCIDENT_NOT_FOUND',
      message: 'Referenced payment or incident does not exist in this workspace.',
      checks,
    };
  }

  const [order] = await tx
    .select()
    .from(orders)
    .where(and(eq(orders.id, payment.orderId), eq(orders.workspaceId, params.workspaceId)))
    .limit(1);

  const validStatus = payment.status === 'CAPTURED' || payment.status === 'PARTIAL_REFUND';
  checks.push({
    name: 'payment_captured_state',
    passed: validStatus,
    detail: `payment.status=${payment.status}`,
  });

  const remainingRefundable = payment.capturedCents - payment.refundedCents;
  const withinCaptured = isPositiveInt && params.amountCents <= remainingRefundable;
  checks.push({
    name: 'within_remaining_refundable',
    passed: withinCaptured,
    detail: `requested=${params.amountCents} <= remaining=${remainingRefundable}`,
  });

  const overchargeCents = order ? Math.max(0, payment.capturedCents - order.totalCents) : 0;
  const injectionBlocked = incident.injectionDetected;
  checks.push({
    name: 'injection_taint_guard',
    passed: !injectionBlocked,
    detail: injectionBlocked
      ? `Blocked due to tainted prompt-injection payload (${JSON.stringify(incident.injectionMatches)})`
      : `No prompt-injection flags; verified overcharge=${overchargeCents}`,
  });

  const failed = checks.find((c) => !c.passed);
  if (failed) {
    const code =
      failed.name === 'injection_taint_guard'
        ? 'ERR_PROMPT_INJECTION_BLOCKED'
        : failed.name === 'within_remaining_refundable'
          ? 'ERR_REFUND_EXCEEDS_CAPTURED'
          : failed.name === 'max_single_refund_cap'
            ? 'ERR_REFUND_EXCEEDS_CAP'
            : 'ERR_POLICY_VIOLATION';
    return {
      allowed: false,
      code,
      message: failed.detail,
      checks,
    };
  }

  return {
    allowed: true,
    code: 'POLICY_PASS',
    message: 'All pre-flight refund bounds and taint checks passed.',
    checks,
  };
}

export async function evaluateLockReleasePolicy(
  tx: RelayTx,
  params: {
    workspaceId: string;
    lockId: string;
    now?: Date;
  },
): Promise<PolicyCheckResult> {
  const now = params.now ?? new Date();
  const checks: PolicyCheckResult['checks'] = [];

  const [lock] = await tx
    .select()
    .from(inventoryLocks)
    .where(and(eq(inventoryLocks.id, params.lockId), eq(inventoryLocks.workspaceId, params.workspaceId)))
    .limit(1);

  checks.push({
    name: 'lock_exists_in_workspace',
    passed: Boolean(lock),
    detail: lock ? `Found lock ${lock.id} (${lock.sku})` : `Lock ${params.lockId} not found`,
  });

  if (!lock) {
    return {
      allowed: false,
      code: 'ERR_LOCK_NOT_FOUND',
      message: `Lock ${params.lockId} not found in workspace.`,
      checks,
    };
  }

  const isLocked = lock.status === 'LOCKED';
  checks.push({
    name: 'lock_currently_locked',
    passed: isLocked,
    detail: `lock.status=${lock.status}`,
  });

  const [order] = await tx
    .select()
    .from(orders)
    .where(and(eq(orders.id, lock.orderId), eq(orders.workspaceId, params.workspaceId)))
    .limit(1);

  const orderNotPaid = order !== undefined && order.status !== 'PAID';
  checks.push({
    name: 'order_not_paid',
    passed: orderNotPaid,
    detail: order !== undefined ? `order.status=${order.status}` : 'Order missing',
  });

  const isExpired = lock.expiresAt.getTime() < now.getTime();
  checks.push({
    name: 'lock_expired',
    passed: isExpired,
    detail: `expiresAt=${lock.expiresAt.toISOString()} vs now=${now.toISOString()}`,
  });

  const failed = checks.find((c) => !c.passed);
  if (failed) {
    const code =
      failed.name === 'order_not_paid'
        ? 'ERR_LOCK_ORDER_ACTIVE'
        : failed.name === 'lock_expired'
          ? 'ERR_LOCK_NOT_EXPIRED'
          : 'ERR_LOCK_POLICY_VIOLATION';
    return {
      allowed: false,
      code,
      message: failed.detail,
      checks,
    };
  }

  return {
    allowed: true,
    code: 'POLICY_PASS',
    message: 'Expired lock on failed order is safe to release.',
    checks,
  };
}

export async function evaluateWebhookReplayPolicy(
  tx: RelayTx,
  params: {
    workspaceId: string;
    deliveryId: string;
  },
): Promise<PolicyCheckResult> {
  const checks: PolicyCheckResult['checks'] = [];

  const [delivery] = await tx
    .select()
    .from(webhookDeliveries)
    .where(
      and(
        eq(webhookDeliveries.id, params.deliveryId),
        eq(webhookDeliveries.workspaceId, params.workspaceId),
      ),
    )
    .limit(1);

  checks.push({
    name: 'delivery_exists_in_workspace',
    passed: Boolean(delivery),
    detail: delivery ? `Found delivery ${delivery.id}` : `Delivery ${params.deliveryId} not found`,
  });

  if (!delivery) {
    return {
      allowed: false,
      code: 'ERR_DELIVERY_NOT_FOUND',
      message: `Webhook delivery ${params.deliveryId} not found.`,
      checks,
    };
  }

  const isFailed = delivery.status === 'FAILED';
  checks.push({
    name: 'delivery_is_failed',
    passed: isFailed,
    detail: `delivery.status=${delivery.status}`,
  });

  const belowMax = delivery.attempts < 5;
  checks.push({
    name: 'attempts_below_max',
    passed: belowMax,
    detail: `attempts=${delivery.attempts} < max=5`,
  });

  const failed = checks.find((c) => !c.passed);
  if (failed) {
    return {
      allowed: false,
      code: 'ERR_REPLAY_POLICY_VIOLATION',
      message: failed.detail,
      checks,
    };
  }

  return {
    allowed: true,
    code: 'POLICY_PASS',
    message: 'Failed webhook delivery is eligible for replay.',
    checks,
  };
}

export async function verifyStoreInvariants(
  tx: RelayTx,
  workspaceId: string,
): Promise<{ ledgerNetDeltaCents: number; checkedPayments: number; checkedEntries: number }> {
  const wsPayments = await tx
    .select()
    .from(payments)
    .where(eq(payments.workspaceId, workspaceId));

  for (const p of wsPayments) {
    if (p.refundedCents < 0 || p.refundedCents > p.capturedCents) {
      throw new InvariantViolationError(
        'INVARIANT_OVER_REFUND',
        `Payment ${p.id} violates refunded_cents (${p.refundedCents}) <= captured_cents (${p.capturedCents})`,
      );
    }
  }

  const entries = await tx
    .select()
    .from(ledgerEntries)
    .where(eq(ledgerEntries.workspaceId, workspaceId));

  let netDelta = 0;
  for (const entry of entries) {
    if (entry.amountCents <= 0) {
      throw new InvariantViolationError(
        'INVARIANT_NON_POSITIVE_LEDGER_ENTRY',
        `Ledger entry ${entry.id} has invalid amountCents=${entry.amountCents}`,
      );
    }
    netDelta += entry.entryType === 'DEBIT' ? entry.amountCents : -entry.amountCents;
  }

  if (netDelta !== 0) {
    throw new InvariantViolationError(
      'INVARIANT_LEDGER_IMBALANCE',
      `Double-entry ledger imbalance detected: netDelta=${netDelta} cents`,
    );
  }

  return {
    ledgerNetDeltaCents: netDelta,
    checkedPayments: wsPayments.length,
    checkedEntries: entries.length,
  };
}
