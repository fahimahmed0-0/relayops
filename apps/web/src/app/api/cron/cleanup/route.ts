import { NextResponse } from 'next/server';
import { getDb, pruneStaleWorkspaces } from '@relayops/core';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const secret = process.env.CRON_SECRET?.trim();
  const auth = req.headers.get('authorization');

  if (secret && auth !== `Bearer ${secret}`) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const { db } = await getDb();
  const prunedCount = await pruneStaleWorkspaces(db, 24);
  return NextResponse.json({
    ok: true,
    prunedWorkspaces: prunedCount,
    timestamp: new Date().toISOString(),
  });
}
