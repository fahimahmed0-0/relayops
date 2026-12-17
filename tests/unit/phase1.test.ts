import { afterEach, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';
import {
  createIsolatedTestDb,
  initConnection,
  pruneStaleWorkspaces,
  resetWorkspace,
  runbooks,
  seedWorkspace,
  workspaces,
} from '@relayops/core';

describe('Core Infrastructure: Workspace DB, Seeding & Isolation (T1.1–T1.3)', () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const close = closers.pop();
      if (close) await close();
    }
    delete process.env.VERCEL;
    delete process.env.DATABASE_URL;
  });

  it('T1.1: boots PGlite with zero config and seeds policy runbooks', async () => {
    const { db, engine, close } = await createIsolatedTestDb();
    closers.push(close);

    expect(engine).toBe('pglite');
    await seedWorkspace(db, 'ws_test_1', 'Test Sandbox');

    const wsRows = await db.select().from(workspaces).where(eq(workspaces.id, 'ws_test_1'));
    expect(wsRows).toHaveLength(1);

    const rbRows = await db.select().from(runbooks).where(eq(runbooks.workspaceId, 'ws_test_1'));
    expect(rbRows).toHaveLength(3);
  });

  it('T1.2: isolates rows strictly by workspace_id and resets cleanly', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);

    await seedWorkspace(db, 'ws_a');
    await seedWorkspace(db, 'ws_b');

    const aBooks = await db.select().from(runbooks).where(eq(runbooks.workspaceId, 'ws_a'));
    const bBooks = await db.select().from(runbooks).where(eq(runbooks.workspaceId, 'ws_b'));
    expect(aBooks.every((r) => r.workspaceId === 'ws_a')).toBe(true);
    expect(bBooks.every((r) => r.workspaceId === 'ws_b')).toBe(true);

    await resetWorkspace(db, 'ws_a');
    expect(await db.select().from(runbooks).where(eq(runbooks.workspaceId, 'ws_a'))).toHaveLength(3);
    expect(await db.select().from(runbooks).where(eq(runbooks.workspaceId, 'ws_b'))).toHaveLength(3);

    await db
      .update(workspaces)
      .set({ lastActiveAt: new Date(Date.now() - 48 * 60 * 60 * 1000) })
      .where(eq(workspaces.id, 'ws_a'));

    const pruned = await pruneStaleWorkspaces(db, 24);
    expect(pruned).toBe(1);
    expect(await db.select().from(workspaces).where(eq(workspaces.id, 'ws_a'))).toHaveLength(0);
    expect(await db.select().from(workspaces).where(eq(workspaces.id, 'ws_b'))).toHaveLength(1);
  });

  it('T1.3: refuses ephemeral PGlite on Vercel when DATABASE_URL is absent', () => {
    process.env.VERCEL = '1';
    delete process.env.DATABASE_URL;
    expect(() => initConnection()).toThrow(/DATABASE_URL is required in Vercel production/i);
  });
});
