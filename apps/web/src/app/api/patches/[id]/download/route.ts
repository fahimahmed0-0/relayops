import { and, eq } from 'drizzle-orm';
import { codePatches, getDb } from '@relayops/core';
import { getOrCreateWorkspace } from '@/lib/workspace';

export const dynamic = 'force-dynamic';

export async function GET(
  req: Request,
  context: { params: Promise<{ id: string }> },
) {
  const { id } = await context.params;
  const { workspaceId } = await getOrCreateWorkspace(req.headers.get('x-relayops-workspace'));
  const { db } = await getDb();

  const [patch] = await db
    .select()
    .from(codePatches)
    .where(and(eq(codePatches.id, id), eq(codePatches.workspaceId, workspaceId)))
    .limit(1);

  if (!patch) {
    return new Response(JSON.stringify({ error: 'Code patch not found in workspace' }), {
      status: 404,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  const safeFile = patch.id.replace(/[^a-zA-Z0-9_-]/g, '');
  return new Response(patch.unifiedDiff, {
    status: 200,
    headers: {
      'Content-Type': 'text/x-diff; charset=utf-8',
      'Content-Disposition': `attachment; filename="relayops-${safeFile}.patch"`,
    },
  });
}
