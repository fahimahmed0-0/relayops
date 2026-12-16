import { describe, expect, it, afterEach } from 'vitest';
import { eq, sql } from 'drizzle-orm';
import {
  createIsolatedTestDb,
  initConnection,
  ledgerEntries,
  orders,
  pruneStaleWorkspaces,
  resetWorkspace,
  seedWorkspace,
  workspaces,
} from '@relayops/core';

describe('Phase 1: Workspace DB, Seeding & Isolation (T1.1–T1.3)', () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const close = closers.pop();
      if (close) await close();
    }
    delete process.env.VERCEL;
    delete process.env.DATABASE_URL;
  });

  it('T1.1: boots PGlite with zero config and seeds balanced double-entry ledger', async () => {
    const { db, engine, close } = await createIsolatedTestDb();
    closers.push(close);

    expect(engine).toBe('pglite');
    await seedWorkspace(db, 'ws_alpha');

    const wsOrders = await db.select().from(orders).where(eq(orders.workspaceId, 'ws_alpha'));
    expect(wsOrders).toHaveLength(3);

    const ledgerRows = await db
      .select()
      .from(ledgerEntries)
      .where(eq(ledgerEntries.workspaceId, 'ws_alpha'));
    expect(ledgerRows).toHaveLength(4);

    const netDelta = ledgerRows.reduce(
      (acc, row) => acc + (row.entryType === 'DEBIT' ? row.amountCents : -row.amountCents),
      0,
    );
    expect(netDelta).toBe(0);
  });

  it('T1.2: isolates rows strictly by workspace_id and resets cleanly', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);

    await seedWorkspace(db, 'ws_one');
    await seedWorkspace(db, 'ws_two');

    const oneOrders = await db.select().from(orders).where(eq(orders.workspaceId, 'ws_one'));
    const twoOrders = await db.select().from(orders).where(eq(orders.workspaceId, 'ws_two'));
    expect(oneOrders).toHaveLength(3);
    expect(twoOrders).toHaveLength(3);
    expect(oneOrders.every((o) => o.id.startsWith('ws_one:'))).toBe(true);
    expect(twoOrders.every((o) => o.id.startsWith('ws_two:'))).toBe(true);

    // Mutate ws_one then reset; ws_two remains untouched
    await db
      .update(orders)
      .set({ status: 'REFUNDED' })
      .where(eq(orders.id, 'ws_one:ord_1001'));
    await resetWorkspace(db, 'ws_one');

    const [restored] = await db
      .select()
      .from(orders)
      .where(eq(orders.id, 'ws_one:ord_1001'));
    expect(restored?.status).toBe('PAID');

    // Prune stale workspaces older than 24h
    await db.execute(
      sql`UPDATE workspaces SET last_active_at = NOW() - INTERVAL '30 hours' WHERE id = 'ws_one'`,
    );
    const pruned = await pruneStaleWorkspaces(db, 24);
    expect(pruned).toBe(1);

    const remainingWs = await db.select().from(workspaces);
    expect(remainingWs.map((w) => w.id)).toEqual(['ws_two']);
  });

  it('T1.3: refuses ephemeral PGlite on Vercel production when DATABASE_URL is absent', () => {
    process.env.VERCEL = '1';
    delete process.env.DATABASE_URL;
    expect(() => initConnection({ databaseUrl: '' })).toThrow(/DATABASE_URL is required/i);
  });
});
