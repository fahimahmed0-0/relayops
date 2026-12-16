import { createMcpHandler, McpServer, type StandardSchemaWithJSON } from '@modelcontextprotocol/server';
import type { RelayDb } from '../db/client';
import { getDb } from '../db/client';
import { MAX_SINGLE_REFUND_CENTS } from '../policy/engine';
import { executeRelayTool, TOOL_DEFINITIONS } from './tools';

export function createRelayOpsMcpServer(db: RelayDb): McpServer {
  const server = new McpServer(
    {
      name: 'relayops-mcp',
      version: '1.0.0',
    },
    {
      capabilities: {
        tools: {},
        resources: {},
      },
    },
  );

  for (const def of TOOL_DEFINITIONS) {
    server.registerTool(
      def.name,
      {
        title: def.name,
        description: `[tier:${def.tier}] ${def.description}`,
        inputSchema: def.schema as unknown as StandardSchemaWithJSON,
      },
      async (args) => {
        const outcome = await executeRelayTool(db, def.name, args, {
          actor: 'external-mcp-client',
        });
        return {
          isError: !outcome.ok,
          content: [
            {
              type: 'text' as const,
              text: JSON.stringify(outcome, null, 2),
            },
          ],
        };
      },
    );
  }

  server.registerResource(
    'policy-invariants',
    'relayops://policies/invariants',
    {
      title: 'Deterministic Guardrail & Invariant Rules',
      mimeType: 'application/json',
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          text: JSON.stringify(
            {
              maxSingleRefundCents: MAX_SINGLE_REFUND_CENTS,
              hitlRequiredForAllMutations: true,
              ledgerMustBalanceToZero: true,
              disallowLockReleaseOnPaidOrders: true,
              promptInjectionBlocksAutonomousMutations: true,
            },
            null,
            2,
          ),
        },
      ],
    }),
  );

  server.registerResource(
    'tools-manifest',
    'relayops://tools/manifest',
    {
      title: 'RelayOps MCP Tool Tier Manifest',
      mimeType: 'application/json',
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          text: JSON.stringify(
            TOOL_DEFINITIONS.map((t) => ({
              name: t.name,
              tier: t.tier,
              description: t.description,
            })),
            null,
            2,
          ),
        },
      ],
    }),
  );

  return server;
}

export function createRelayOpsMcpHttpHandler(dbOverride?: RelayDb) {
  return createMcpHandler(async () => {
    const db = dbOverride ?? (await getDb()).db;
    return createRelayOpsMcpServer(db);
  });
}
