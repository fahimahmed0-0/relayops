import { NextResponse } from 'next/server';
import { getDb, getPublicReportBySlug } from '@relayops/core';

export const dynamic = 'force-dynamic';

export async function GET(
  _req: Request,
  context: { params: Promise<{ slug: string }> },
) {
  const { slug } = await context.params;
  if (!slug || slug.length > 64) {
    return NextResponse.json({ error: 'Invalid report slug' }, { status: 400 });
  }

  const { db } = await getDb();
  const report = await getPublicReportBySlug(db, slug);

  if (!report) {
    return NextResponse.json({ error: 'Report not found' }, { status: 404 });
  }

  return NextResponse.json(report);
}
