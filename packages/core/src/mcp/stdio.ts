import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { getDb } from '../db/client';
import { createRelayOpsMcpServer } from './server';

async function main() {
  const { db } = await getDb();
  serveStdio(() => createRelayOpsMcpServer(db), {
    onerror: (error) => {
      console.error('[relayops-mcp:stdio]', error);
    },
  });
}

void main();
