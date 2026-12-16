import { NextResponse } from 'next/server';
import { getDb, resolveConfiguredProvider } from '@relayops/core';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const { engine } = await getDb();
    const llm = resolveConfiguredProvider('auto');
    return NextResponse.json({
      status: 'ok',
      db: engine,
      llmProvider: llm.provider,
      llmModel: llm.model,
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    return NextResponse.json(
      {
        status: 'error',
        error: err instanceof Error ? err.message : 'Database initialization failed',
      },
      { status: 500 },
    );
  }
}
