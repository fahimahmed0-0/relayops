import { NextResponse } from 'next/server';
import { getDb, resetWorkspace } from '@relayops/core';
import { getOrCreateWorkspace, workspaceCookieHeader } from '@/lib/workspace';

export async function POST(req: Request) {
  const { workspaceId, cookieValue } = await getOrCreateWorkspace(
    req.headers.get('x-relayops-workspace'),
  );
  const { db } = await getDb();
  await resetWorkspace(db, workspaceId);

  const res = NextResponse.json({
    ok: true,
    workspaceId,
    message: 'Workspace reset to clean baseline ledger and orders.',
  });
  if (!req.headers.get('x-relayops-workspace')) {
    res.headers.set('Set-Cookie', workspaceCookieHeader(cookieValue));
  }
  return res;
}
