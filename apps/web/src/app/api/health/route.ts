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
    const detectedPostgresEnvKeys = Object.keys(process.env).filter(
      (k) =>
        /(?:DATABASE_URL|POSTGRES_URL|SUPABASE)/i.test(k) &&
        !k.startsWith('NEXT_PUBLIC_') &&
        Boolean(process.env[k]?.trim()),
    );
    return NextResponse.json(
      {
        status: 'error',
        error: err instanceof Error ? err.message : 'Database initialization failed',
        detectedDbEnvKeysCount: detectedPostgresEnvKeys.length,
      },
      { status: 500 },
    );
  }
}
