import { createMcpHandler, McpServer, type StandardSchemaWithJSON } from '@modelcontextprotocol/server';
import type { RelayDb } from '../db/client';
import { getDb } from '../db/client';
import { AUDIT_TOOL_DEFINITIONS, executeAuditTool } from './audit-tools';
import { CI_TOOL_DEFINITIONS, executeCiTool } from './ci-tools';

interface McpToolDef {
  name: string;
  tier: string;
  description: string;
  schema: unknown;
}

function createConfiguredMcpServer(
  name: string,
  version: string,
  defs: readonly McpToolDef[],
  executor: (toolName: string, args: unknown) => Promise<{ ok: boolean }>,
): McpServer {
  const server = new McpServer(
    { name, version },
    { capabilities: { tools: {}, resources: {} } },
  );

  for (const def of defs) {
    server.registerTool(
      def.name,
      {
        title: def.name,
        description: `[tier:${def.tier}] ${def.description}`,
        inputSchema: def.schema as StandardSchemaWithJSON,
      },
      async (args) => {
        const outcome = await executor(def.name, args);
        return {
          isError: !outcome.ok,
          content: [{ type: 'text' as const, text: JSON.stringify(outcome, null, 2) }],
        };
      },
    );
  }

  return server;
}

export function createCiMcpServer(db: RelayDb): McpServer {
  const server = createConfiguredMcpServer(
    'relayops-ci-mcp',
    '2.0.0',
    CI_TOOL_DEFINITIONS,
    (name, args) => executeCiTool(db, name, args, { actor: 'external-mcp-client' }),
  );

  server.registerResource(
    'ci-policy-invariants',
    'relayops://ci/invariants',
    {
      title: 'Zero-Trust CI Patch & AST Policy Invariants',
      mimeType: 'application/json',
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          text: JSON.stringify(
            {
              protectedPathsBlocked: ['.github/workflows/**', '.github/actions/**', '.env*', 'lockfiles'],
              maxFilesPerPatch: 3,
              maxChangedLines: 150,
              requireTypeScriptAstZeroErrors: true,
              requireUnifiedDiffRoundtrip: true,
              hitlApprovalRequiredBeforePr: true,
              patStoredInDatabase: false,
            },
            null,
            2,
          ),
        },
      ],
    }),
  );

  server.registerResource(
    'ci-tools-manifest',
    'relayops://ci/tools/manifest',
    {
      title: 'RelayOps CI & Repo MCP Tool Tier Manifest',
      mimeType: 'application/json',
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          text: JSON.stringify(
            CI_TOOL_DEFINITIONS.map((t) => ({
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

export function createCiMcpHttpHandler(dbOverride?: RelayDb) {
  return createMcpHandler(async () => {
    const db = dbOverride ?? (await getDb()).db;
    return createCiMcpServer(db);
  });
}

export function createAuditMcpServer(db: RelayDb): McpServer {
  const server = createConfiguredMcpServer(
    'relayops-audit-mcp',
    '3.0.0',
    AUDIT_TOOL_DEFINITIONS,
    (name, args) => executeAuditTool(db, name, args, { actor: 'external-mcp-client' }),
  );

  server.registerResource(
    'audit-policy-invariants',
    'relayops://audit/invariants',
    {
      title: 'Zero-Key Auditor Security & Verification Rules',
      mimeType: 'application/json',
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          text: JSON.stringify(
            {
              ssrfPrivateCidrsBlocked: true,
              zeroLlmKeyRequiredForFullScan: true,
              astRegexFalsePositiveSafe: true,
              protectedPathsBlocked: ['.github/workflows/**', '.env*', 'lockfiles'],
              hitlApprovalRequiredBeforePr: true,
            },
            null,
            2,
          ),
        },
      ],
    }),
  );

  return server;
}

export function createAuditMcpHttpHandler(dbOverride?: RelayDb) {
  return createMcpHandler(async () => {
    const db = dbOverride ?? (await getDb()).db;
    return createAuditMcpServer(db);
  });
}
