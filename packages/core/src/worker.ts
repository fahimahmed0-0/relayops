import { sql } from 'drizzle-orm';
import { getDb, type RelayDb } from './db/client';
import { runCiRepairInvestigation } from './agent/ci-runner';

export async function claimAndProcessNextIncident(
  db: RelayDb,
  workspaceId?: string,
): Promise<{ claimed: boolean; incidentId?: string; status?: string }> {
  const claimed = await db.transaction(async (tx) => {
    const query = workspaceId
      ? sql`
          SELECT id, workspace_id FROM incidents
          WHERE status = 'OPEN' AND workspace_id = ${workspaceId}
          ORDER BY created_at ASC
          LIMIT 1
          FOR UPDATE SKIP LOCKED
        `
      : sql`
          SELECT id, workspace_id FROM incidents
          WHERE status = 'OPEN'
          ORDER BY created_at ASC
          LIMIT 1
          FOR UPDATE SKIP LOCKED
        `;

    const res = await tx.execute(query);
    const row = res.rows[0] as { id: string; workspace_id: string } | undefined;
    if (!row) return null;

    await tx.execute(sql`
      UPDATE incidents SET status = 'TRIAGING', updated_at = NOW()
      WHERE id = ${row.id}
    `);
    return row;
  });

  if (!claimed) return { claimed: false };

  const result = await runCiRepairInvestigation(db, {
    workspaceId: claimed.workspace_id,
    incidentId: claimed.id,
  });

  return {
    claimed: true,
    incidentId: claimed.id,
    status: result.finalStatus,
  };
}

async function runWorkerLoop() {
  const { db, engine } = await getDb();
  console.log(`[relayops:worker] Polling OPEN incidents via FOR UPDATE SKIP LOCKED (${engine})`);
  let stopping = false;
  process.on('SIGINT', () => {
    stopping = true;
  });

  while (!stopping) {
    try {
      const outcome = await claimAndProcessNextIncident(db);
      if (!outcome.claimed) {
        await new Promise((r) => setTimeout(r, 1500));
      } else {
        console.log(`[relayops:worker] Processed ${outcome.incidentId} -> ${outcome.status}`);
      }
    } catch (err) {
      console.error('[relayops:worker] Error:', err);
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  void runWorkerLoop();
}
