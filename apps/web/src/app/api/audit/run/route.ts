import { NextResponse } from 'next/server';
import {
  assertSafeExternalUrl,
  AuditScanInputSchema,
  checkRateLimit,
  getDb,
  GitHubApiError,
  GitHubTargetParseError,
  parseGitHubTarget,
  queueProjectAudit,
  runProjectAudit,
  SsrfBlockedError,
} from '@relayops/core';
import { getOrCreateWorkspace, workspaceCookieHeader } from '@/lib/workspace';
import { z } from 'zod';

export const dynamic = 'force-dynamic';
export const maxDuration = 300;

const RunAuditRequestSchema = AuditScanInputSchema.and(
  z.object({
    provider: z.enum(['auto', 'groq', 'gemini', 'openrouter', 'ollama', 'fallback']).optional(),
    async: z.boolean().optional(),
  }),
);

export async function POST(req: Request) {
  const clientIp = req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'local';
  const rl = await checkRateLimit({
    key: `rl:audit:${clientIp}`,
    limit: 20,
    windowSec: 300,
  });

  if (!rl.allowed) {
    return NextResponse.json(
      { error: 'Audit rate limit reached. Please retry shortly.' },
      { status: 429, headers: { 'Retry-After': String(rl.resetAfterSec) } },
    );
  }

  let rawBody: unknown;
  try {
    rawBody = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  const parsed = RunAuditRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    return NextResponse.json(
      { error: parsed.error.issues[0]?.message ?? 'Invalid audit input' },
      { status: 400 },
    );
  }

  const { targetUrl, repoOrUrl, snapshotId, githubToken, provider, async: runAsync } = parsed.data;

  try {
    if (targetUrl && !snapshotId) {
      await assertSafeExternalUrl(targetUrl);
    }
    if (repoOrUrl && !snapshotId) {
      parseGitHubTarget(repoOrUrl);
    }
  } catch (err) {
    if (err instanceof SsrfBlockedError || err instanceof GitHubTargetParseError) {
      return NextResponse.json({ error: err.message, code: err.code }, { status: 400 });
    }
    throw err;
  }

  let workspaceId: string;
  let cookieValue: string;
  let isNew: boolean;
  let db: Awaited<ReturnType<typeof getDb>>['db'];
  try {
    const ws = await getOrCreateWorkspace(req.headers.get('x-relayops-workspace'));
    workspaceId = ws.workspaceId;
    cookieValue = ws.cookieValue;
    isNew = ws.isNew;
    db = (await getDb()).db;
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Database initialization failed';
    return NextResponse.json(
      { error: message, code: 'ERR_DB_UNAVAILABLE' },
      { status: message.includes('DATABASE_URL') ? 503 : 500 },
    );
  }

  const attachCookie = (res: NextResponse) => {
    if (isNew && !req.headers.get('x-relayops-workspace')) {
      res.headers.set('Set-Cookie', workspaceCookieHeader(cookieValue));
    }
    return res;
  };

  if (runAsync) {
    const queued = await queueProjectAudit(db, {
      workspaceId,
      input: { targetUrl, repoOrUrl, snapshotId },
      preferredProvider: provider,
    });
    return attachCookie(
      NextResponse.json(
        {
          ...queued,
          streamUrl: `/api/audit/${queued.scanId}/stream`,
          reportUrl: `/report/${queued.reportSlug}`,
        },
        { status: 202 },
      ),
    );
  }

  try {
    const result = await runProjectAudit(db, {
      workspaceId,
      input: { targetUrl, repoOrUrl, snapshotId, githubToken },
      preferredProvider: provider,
    });

    return attachCookie(
      NextResponse.json({
        ...result,
        streamUrl: `/api/audit/${result.scanId}/stream`,
        reportUrl: `/report/${result.reportSlug}`,
      }),
    );
  } catch (err) {
    if (err instanceof SsrfBlockedError || err instanceof GitHubTargetParseError) {
      return NextResponse.json({ error: err.message, code: err.code }, { status: 400 });
    }
    if (err instanceof GitHubApiError) {
      return NextResponse.json(
        { error: err.message, code: err.code },
        { status: err.status === 404 ? 404 : err.status === 401 ? 401 : 429 },
      );
    }
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Audit execution failed' },
      { status: 500 },
    );
  }
}
