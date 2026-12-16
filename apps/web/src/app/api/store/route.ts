import { NextResponse } from 'next/server';
import { desc, eq } from 'drizzle-orm';
import {
  auditLogs,
  getDb,
  inventoryLocks,
  ledgerEntries,
  orders,
  payments,
  webhookDeliveries,
} from '@relayops/core';
import { getOrCreateWorkspace, workspaceCookieHeader } from '@/lib/workspace';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const { workspaceId, cookieValue, isNew } = await getOrCreateWorkspace(
    req.headers.get('x-relayops-workspace'),
  );
  const { db } = await getDb();

  const [wsOrders, wsPayments, wsLedger, wsLocks, wsWebhooks, wsAudit] = await Promise.all([
    db.select().from(orders).where(eq(orders.workspaceId, workspaceId)).orderBy(desc(orders.createdAt)),
    db.select().from(payments).where(eq(payments.workspaceId, workspaceId)).orderBy(desc(payments.createdAt)),
    db.select().from(ledgerEntries).where(eq(ledgerEntries.workspaceId, workspaceId)).orderBy(desc(ledgerEntries.createdAt)),
    db.select().from(inventoryLocks).where(eq(inventoryLocks.workspaceId, workspaceId)).orderBy(desc(inventoryLocks.createdAt)),
    db.select().from(webhookDeliveries).where(eq(webhookDeliveries.workspaceId, workspaceId)).orderBy(desc(webhookDeliveries.createdAt)),
    db.select().from(auditLogs).where(eq(auditLogs.workspaceId, workspaceId)).orderBy(desc(auditLogs.createdAt)).limit(30),
  ]);

  let totalDebitCents = 0;
  let totalCreditCents = 0;
  for (const row of wsLedger) {
    if (row.entryType === 'DEBIT') totalDebitCents += row.amountCents;
    else totalCreditCents += row.amountCents;
  }

  const res = NextResponse.json({
    workspaceId,
    ledgerIntegrity: {
      totalDebitCents,
      totalCreditCents,
      netDeltaCents: totalDebitCents - totalCreditCents,
      balanced: totalDebitCents === totalCreditCents,
    },
    orders: wsOrders,
    payments: wsPayments,
    ledgerEntries: wsLedger,
    inventoryLocks: wsLocks,
    webhookDeliveries: wsWebhooks,
    auditLogs: wsAudit,
  });

  if (isNew && !req.headers.get('x-relayops-workspace')) {
    res.headers.set('Set-Cookie', workspaceCookieHeader(cookieValue));
  }
  return res;
}
