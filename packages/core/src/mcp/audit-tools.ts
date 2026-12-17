import type { RelayDb } from '../db/client';
import type { GitHubClient } from '../github/client';
import { runProjectAudit } from '../audit/audit-runner';
import { probeLiveUrl } from '../audit/live-prober';
import type { SafeFetchOptions } from '../audit/ssrf-guard';
import { auditNpmDependencies } from '../audit/supply-chain';
import {
  AuditProjectToolInputSchema,
  CheckNpmSupplyChainToolInputSchema,
  EscalateUnrepairableCiInputSchema,
  ProposeCodePatchInputSchema,
  ReadRepoFileInputSchema,
  ScanLiveUrlToolInputSchema,
  type ToolTier,
} from '../schemas';
import { executeCiTool } from './ci-tools';

export interface AuditToolOutcome {
  ok: boolean;
  tier: ToolTier;
  toolName: string;
  data: Record<string, unknown>;
}

export const AUDIT_TOOL_DEFINITIONS = [
  {
    name: 'audit_project',
    tier: 'read' as const,
    description:
      'Run the full zero-key security, supply-chain (npm + OSV.dev), and TypeScript AST project audit and persist a shareable report slug.',
    schema: AuditProjectToolInputSchema,
  },
  {
    name: 'scan_live_url',
    tier: 'read' as const,
    description:
      'SSRF-safe probe of a live URL checking compiled JS chunks for leaked secrets, exposed /.env or .js.map files, CORS reflection, and security headers.',
    schema: ScanLiveUrlToolInputSchema,
  },
  {
    name: 'check_npm_supply_chain',
    tier: 'read' as const,
    description:
      'Verify dependencies against live registry.npmjs.org (slopsquatting detection) and api.osv.dev/v1/querybatch (known CVEs).',
    schema: CheckNpmSupplyChainToolInputSchema,
  },
  {
    name: 'inspect_repo_file',
    tier: 'read' as const,
    description: 'Read up to 250 lines of a repository file pinned to headSha.',
    schema: ReadRepoFileInputSchema,
  },
  {
    name: 'propose_code_patch',
    tier: 'write_hitl' as const,
    description:
      'Propose a verified code patch enforcing protected path blocks, secret scanning, TS AST syntax check, and HITL approval.',
    schema: ProposeCodePatchInputSchema,
  },
  {
    name: 'escalate_finding',
    tier: 'write_hitl' as const,
    description: 'Escalate a critical finding or blocked PR to human engineering without guessing edits.',
    schema: EscalateUnrepairableCiInputSchema,
  },
] as const;

export async function executeAuditTool(
  db: RelayDb,
  toolName: string,
  rawArgs: unknown,
  ctx?: {
    actor?: string;
    githubClient?: GitHubClient;
    probeOptions?: SafeFetchOptions;
    supplyFetchImpl?: typeof fetch;
  },
): Promise<AuditToolOutcome> {
  switch (toolName) {
    case 'audit_project': {
      const input = AuditProjectToolInputSchema.parse(rawArgs);
      const res = await runProjectAudit(db, {
        workspaceId: input.workspaceId,
        input: {
          targetUrl: input.targetUrl,
          repoOrUrl: input.repoOrUrl,
          snapshotId: input.snapshotId,
        },
        preferredProvider: 'fallback',
        githubClient: ctx?.githubClient,
        probeOptions: ctx?.probeOptions,
        supplyFetchImpl: ctx?.supplyFetchImpl,
      });
      return {
        ok: true,
        tier: 'read',
        toolName,
        data: {
          scanId: res.scanId,
          reportSlug: res.reportSlug,
          score: res.score,
          grade: res.grade,
          llmUsed: res.llmUsed,
          findingsCount: res.findings.length,
          findings: res.findings,
          ideFixPrompt: res.ideFixPrompt,
        },
      };
    }

    case 'scan_live_url': {
      const input = ScanLiveUrlToolInputSchema.parse(rawArgs);
      const rep = await probeLiveUrl(input.targetUrl, ctx?.probeOptions);
      return {
        ok: true,
        tier: 'read',
        toolName,
        data: {
          finalUrl: rep.finalUrl,
          httpStatus: rep.httpStatus,
          ttfbMs: rep.ttfbMs,
          bundlesCount: rep.bundleUrlsScanned.length,
          headersSummary: rep.headersSummary,
          findings: rep.findings,
        },
      };
    }

    case 'check_npm_supply_chain': {
      const input = CheckNpmSupplyChainToolInputSchema.parse(rawArgs);
      const rep = await auditNpmDependencies({
        packageJsonText: input.packageJsonText,
        lockfilePresent: input.lockfilePresent,
        knownWorkspacePackageNames: input.knownWorkspacePackageNames,
        fetchImpl: ctx?.supplyFetchImpl,
      });
      return {
        ok: true,
        tier: 'read',
        toolName,
        data: {
          checkedCount: rep.checkedCount,
          slopsquattedPackages: rep.slopsquattedPackages,
          vulnerablePackages: rep.vulnerablePackages,
          findings: rep.findings,
        },
      };
    }

    case 'inspect_repo_file': {
      const res = await executeCiTool(db, 'read_repo_file', rawArgs, {
        actor: ctx?.actor,
        githubClient: ctx?.githubClient,
      });
      return { ok: res.ok, tier: res.tier, toolName, data: res.data };
    }

    case 'propose_code_patch': {
      const res = await executeCiTool(db, 'propose_code_patch', rawArgs, {
        actor: ctx?.actor,
        githubClient: ctx?.githubClient,
      });
      return { ok: res.ok, tier: res.tier, toolName, data: res.data };
    }

    case 'escalate_finding': {
      const res = await executeCiTool(db, 'escalate_unrepairable_ci', rawArgs, {
        actor: ctx?.actor,
      });
      return { ok: res.ok, tier: res.tier, toolName, data: res.data };
    }

    default:
      throw new Error(`Unknown Audit MCP tool: ${toolName}`);
  }
}
