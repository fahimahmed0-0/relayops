import { NextResponse } from 'next/server';
import {
  checkRateLimit,
  DEFAULT_EVAL_DATASET,
  DEFAULT_EVAL_REPORT,
  getDb,
  runEvalSuite,
} from '@relayops/core';

export const dynamic = 'force-dynamic';
export const maxDuration = 300;

export async function GET() {
  return NextResponse.json(DEFAULT_EVAL_REPORT);
}

export async function POST(req: Request) {
  const clientIp = req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'local';
  const rl = await checkRateLimit({ key: `rl:eval:${clientIp}`, limit: 5, windowSec: 300 });
  if (!rl.allowed) {
    return NextResponse.json(
      { error: 'Eval benchmark rate limit reached.' },
      { status: 429, headers: { 'Retry-After': String(rl.resetAfterSec) } },
    );
  }

  let provider: 'fallback' | 'auto' = 'fallback';
  const rawBody = await req.text();
  if (rawBody.trim()) {
    try {
      const body = JSON.parse(rawBody) as { live?: boolean };
      if (body?.live) provider = 'auto';
    } catch (err) {
      console.warn(
        'POST /api/evals ignored non-JSON body:',
        err instanceof Error ? err.message : 'parse error',
      );
    }
  }

  const { db } = await getDb();
  const report = await runEvalSuite(DEFAULT_EVAL_DATASET, { preferredProvider: provider, db });
  return NextResponse.json(report);
}
