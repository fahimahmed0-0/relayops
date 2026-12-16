import { createRelayOpsMcpHttpHandler } from '@relayops/core';

export const dynamic = 'force-dynamic';
export const maxDuration = 60;

const handler = createRelayOpsMcpHttpHandler();

export async function POST(req: Request) {
  return handler.fetch(req);
}

export async function GET(req: Request) {
  return handler.fetch(req);
}

export async function DELETE(req: Request) {
  return handler.fetch(req);
}
