import crypto from 'node:crypto';
import { and, desc, eq } from 'drizzle-orm';
import type { RelayDb } from '../db/client';
import {
  agentRuns,
  auditLogs,
  ciRuns,
  incidents,
  repoFileCache,
} from '../db/schema';
import { proposeCodePatchRecord } from '../ci/actions';
import type { GitHubClient } from '../github/client';
import { getOrFetchRepoFile } from '../github/ingest';
import { normalizeSafeRepoPath, verifyCodePatch, type PatchVerificationResult } from '../policy/patch-verifier';
import { sanitizeUntrustedPayload } from '../policy/sanitizer';
import {
  EscalateUnrepairableCiInputSchema,
  InspectCiRunInputSchema,
  ListRepoFilesInputSchema,
  ProposeCodePatchInputSchema,
  ReadRepoFileInputSchema,
  SearchRepoCodeInputSchema,
  type StateDiffPreview,
  type ToolTier,
} from '../schemas';
import { transitionIncident } from '../state-machine';

const MAX_READ_LINES = 250;

const RETRYABLE_PATCH_CODES = new Set([
  'ERR_SYNTAX_INVALID',
  'ERR_INVALID_JSON',
  'ERR_PLACEHOLDER_DIFF',
  'ERR_EMPTY_PATCH',
]);

export interface CiToolExecutionOutcome {
  ok: boolean;
  retryable?: boolean;
  tier: ToolTier;
  toolName: string;
  data: Record<string, unknown>;
  terminalState?: 'AWAITING_APPROVAL' | 'BLOCKED' | 'ESCALATED';
  approvalId?: string;
  codePatchId?: string;
  policyCheck?: PatchVerificationResult;
  diff?: StateDiffPreview;
}

export const CI_TOOL_DEFINITIONS = [
  {
    name: 'inspect_ci_run',
    tier: 'read' as const,
    description:
      'Inspect a persisted failing GitHub Actions run, job steps, compacted error log, changed commit files, and taint warning flags.',
    schema: InspectCiRunInputSchema,
  },
  {
    name: 'list_repo_files',
    tier: 'read' as const,
    description:
      'List repository file paths pinned to the failing commit headSha, optionally filtered by path prefix.',
    schema: ListRepoFilesInputSchema,
  },
  {
    name: 'read_repo_file',
    tier: 'read' as const,
    description:
      'Read up to 250 lines of a repository file pinned cleanly to the failing headSha via cache or raw.githubusercontent.com.',
    schema: ReadRepoFileInputSchema,
  },
  {
    name: 'search_repo_code',
    tier: 'read' as const,
    description:
      'Search source code across cached and candidate CI files at headSha to find symbol definitions or call sites.',
    schema: SearchRepoCodeInputSchema,
  },
  {
    name: 'propose_code_patch',
    tier: 'write_hitl' as const,
    description:
      'Propose a complete updated file content fixing the CI error. Enforces protected path allowlists, secret scanning, TypeScript/JSON AST syntax verification, unified git diff roundtrip, and pauses for HITL approval.',
    schema: ProposeCodePatchInputSchema,
  },
  {
    name: 'escalate_unrepairable_ci',
    tier: 'write_hitl' as const,
    description:
      'Escalate an unrepairable CI failure (missing third-party secrets, runner OOM/timeouts, or unsafe prompt-injection PRs) cleanly without modifying repository code.',
    schema: EscalateUnrepairableCiInputSchema,
  },
] as const;

export type CiToolName = (typeof CI_TOOL_DEFINITIONS)[number]['name'];

async function ensureRunId(
  db: RelayDb,
  workspaceId: string,
  incidentId: string,
  providedRunId?: string,
): Promise<string> {
  if (providedRunId) return providedRunId;
  const [latest] = await db
    .select({ id: agentRuns.id })
    .from(agentRuns)
    .where(and(eq(agentRuns.workspaceId, workspaceId), eq(agentRuns.incidentId, incidentId)))
    .orderBy(desc(agentRuns.createdAt))
    .limit(1);

  if (latest) return latest.id;

  const fallbackRunId = `run_mcp_${crypto.randomUUID().slice(0, 8)}`;
  await db.insert(agentRuns).values({
    id: fallbackRunId,
    workspaceId,
    incidentId,
    modelProvider: 'mcp-client',
    modelName: 'external-caller',
    status: 'COMPLETED',
  });
  return fallbackRunId;
}

async function getScopedCiRun(db: RelayDb, workspaceId: string, ciRunId: string) {
  const [row] = await db
    .select()
    .from(ciRuns)
    .where(and(eq(ciRuns.id, ciRunId), eq(ciRuns.workspaceId, workspaceId)))
    .limit(1);
  return row ?? null;
}

export async function executeCiTool(
  db: RelayDb,
  toolName: string,
  rawArgs: unknown,
  ctx?: {
    runId?: string;
    actor?: string;
    githubClient?: GitHubClient;
    allowSyntaxRetry?: boolean;
  },
): Promise<CiToolExecutionOutcome> {
  switch (toolName) {
    case 'inspect_ci_run': {
      const input = InspectCiRunInputSchema.parse(rawArgs);
      const run = await getScopedCiRun(db, input.workspaceId, input.ciRunId);
      if (!run) {
        return {
          ok: false,
          tier: 'read',
          toolName,
          data: { error: `CI run ${input.ciRunId} not found in workspace ${input.workspaceId}` },
        };
      }

      const [incident] = await db
        .select()
        .from(incidents)
        .where(and(eq(incidents.id, run.incidentId), eq(incidents.workspaceId, input.workspaceId)))
        .limit(1);

      const meta = (run.rawMetadataJson ?? {}) as Record<string, unknown>;
      const sanitization = sanitizeUntrustedPayload({
        commitMessage: meta.commitMessage ?? '',
        compactLog: run.compactLog,
        annotations: meta.annotations ?? [],
      });

      return {
        ok: true,
        tier: 'read',
        toolName,
        data: {
          ciRunId: run.id,
          incidentId: run.incidentId,
          owner: run.owner,
          repo: run.repo,
          githubRunId: run.githubRunId,
          headSha: run.headSha,
          headBranch: run.headBranch,
          workflowName: run.workflowName,
          conclusion: run.conclusion,
          logSource: run.logSource,
          compactLog: run.compactLog,
          failingSteps: meta.failingSteps ?? [],
          annotations: meta.annotations ?? [],
          changedFiles: meta.changedFiles ?? [],
          fileCandidates: meta.fileCandidates ?? [],
          injectionDetected: incident?.injectionDetected ?? sanitization.injectionDetected,
          injectionMatches: incident?.injectionMatches ?? sanitization.matches,
          sanitizedUntrustedXml: sanitization.safeWrappedText,
        },
      };
    }

    case 'list_repo_files': {
      const input = ListRepoFilesInputSchema.parse(rawArgs);
      const run = await getScopedCiRun(db, input.workspaceId, input.ciRunId);
      if (!run) {
        return {
          ok: false,
          tier: 'read',
          toolName,
          data: { error: `CI run ${input.ciRunId} not found in workspace ${input.workspaceId}` },
        };
      }

      const meta = (run.rawMetadataJson ?? {}) as { treePaths?: string[] };
      const cachedRows = await db
        .select({ filePath: repoFileCache.filePath })
        .from(repoFileCache)
        .where(and(eq(repoFileCache.workspaceId, input.workspaceId), eq(repoFileCache.ciRunId, run.id)));

      const combined = Array.from(
        new Set([...(meta.treePaths ?? []), ...cachedRows.map((r) => r.filePath)]),
      ).sort();

      const prefix = input.pathPrefix?.replace(/\\/g, '/').replace(/^(?:\.\/|\/)+/, '');
      const filtered = prefix ? combined.filter((p) => p.startsWith(prefix)) : combined;
      const cap = input.limit ?? 60;

      return {
        ok: true,
        tier: 'read',
        toolName,
        data: {
          ciRunId: run.id,
          headSha: run.headSha,
          totalMatched: filtered.length,
          truncated: filtered.length > cap,
          files: filtered.slice(0, cap),
        },
      };
    }

    case 'read_repo_file': {
      const input = ReadRepoFileInputSchema.parse(rawArgs);
      const pathCheck = normalizeSafeRepoPath(input.filePath);
      if (!pathCheck.ok) {
        return {
          ok: false,
          tier: 'read',
          toolName,
          data: { error: pathCheck.reason, code: 'ERR_INVALID_FILE_PATH' },
        };
      }

      const run = await getScopedCiRun(db, input.workspaceId, input.ciRunId);
      if (!run) {
        return {
          ok: false,
          tier: 'read',
          toolName,
          data: { error: `CI run ${input.ciRunId} not found in workspace ${input.workspaceId}` },
        };
      }

      const meta = (run.rawMetadataJson ?? {}) as { treePaths?: string[] };
      const tree = meta.treePaths ?? [];
      if (tree.length > 0 && !tree.includes(pathCheck.path)) {
        const cachedHit = await db
          .select({ id: repoFileCache.id })
          .from(repoFileCache)
          .where(
            and(
              eq(repoFileCache.workspaceId, input.workspaceId),
              eq(repoFileCache.ciRunId, run.id),
              eq(repoFileCache.filePath, pathCheck.path),
            ),
          )
          .limit(1);
        if (cachedHit.length === 0) {
          return {
            ok: false,
            tier: 'read',
            toolName,
            data: {
              error: `File "${pathCheck.path}" is not in git tree at ${run.headSha.slice(0, 7)}.`,
              code: 'ERR_FILE_NOT_IN_TREE',
            },
          };
        }
      }

      try {
        const file = await getOrFetchRepoFile(db, {
          workspaceId: input.workspaceId,
          ciRunId: run.id,
          filePath: pathCheck.path,
          githubClient: ctx?.githubClient,
        });

        const lines = file.content.split(/\r?\n/);
        const startLine = Math.max(1, input.startLine ?? 1);
        const requestedEnd = input.endLine ?? startLine + MAX_READ_LINES - 1;
        const endLine = Math.min(lines.length, Math.min(requestedEnd, startLine + MAX_READ_LINES - 1));
        const numberedSlice = lines
          .slice(startLine - 1, endLine)
          .map((line, i) => `${startLine + i}: ${line}`)
          .join('\n');

        return {
          ok: true,
          tier: 'read',
          toolName,
          data: {
            ciRunId: run.id,
            refSha: file.refSha,
            filePath: pathCheck.path,
            startLine,
            endLine,
            totalLines: lines.length,
            cached: file.cached,
            truncatedToRange: endLine < lines.length || file.truncated,
            numberedContent: numberedSlice,
            rawContent: endLine - startLine + 1 === lines.length ? file.content : undefined,
          },
        };
      } catch (err) {
        return {
          ok: false,
          tier: 'read',
          toolName,
          data: {
            error: err instanceof Error ? err.message : 'Failed to fetch repository file.',
          },
        };
      }
    }

    case 'search_repo_code': {
      const input = SearchRepoCodeInputSchema.parse(rawArgs);
      const run = await getScopedCiRun(db, input.workspaceId, input.ciRunId);
      if (!run) {
        return {
          ok: false,
          tier: 'read',
          toolName,
          data: { error: `CI run ${input.ciRunId} not found in workspace ${input.workspaceId}` },
        };
      }

      const meta = (run.rawMetadataJson ?? {}) as {
        treePaths?: string[];
        fileCandidates?: Array<{ filePath: string }>;
        changedFiles?: Array<{ filename: string }>;
      };

      const existingCached = await db
        .select()
        .from(repoFileCache)
        .where(and(eq(repoFileCache.workspaceId, input.workspaceId), eq(repoFileCache.ciRunId, run.id)));

      const cachedPaths = new Set(existingCached.map((r) => r.filePath));
      if (existingCached.length < 5) {
        const candidates = [
          ...(meta.fileCandidates ?? []).map((c) => c.filePath),
          ...(meta.changedFiles ?? []).map((c) => c.filename),
          ...(meta.treePaths ?? []).filter((p) => p.endsWith('package.json') || p.endsWith('tsconfig.json')),
        ];
        const toHydrate = Array.from(new Set(candidates))
          .filter((p) => !cachedPaths.has(p))
          .slice(0, 5);

        for (const candidatePath of toHydrate) {
          await getOrFetchRepoFile(db, {
            workspaceId: input.workspaceId,
            ciRunId: run.id,
            filePath: candidatePath,
            githubClient: ctx?.githubClient,
          }).catch(() => null);
        }
      }

      const allCached = await db
        .select()
        .from(repoFileCache)
        .where(and(eq(repoFileCache.workspaceId, input.workspaceId), eq(repoFileCache.ciRunId, run.id)));

      const needle = input.query.toLowerCase();
      const prefix = input.pathPrefix?.replace(/\\/g, '/').replace(/^(?:\.\/|\/)+/, '');
      const matches: Array<{ filePath: string; line: number; text: string }> = [];

      for (const row of allCached) {
        if (prefix && !row.filePath.startsWith(prefix)) continue;
        const lines = row.content.split(/\r?\n/);
        for (let i = 0; i < lines.length; i += 1) {
          if (lines[i]!.toLowerCase().includes(needle)) {
            matches.push({
              filePath: row.filePath,
              line: i + 1,
              text: lines[i]!.trim().slice(0, 200),
            });
            if (matches.length >= 20) break;
          }
        }
        if (matches.length >= 20) break;
      }

      return {
        ok: true,
        tier: 'read',
        toolName,
        data: {
          query: input.query,
          searchedFiles: allCached.length,
          matchCount: matches.length,
          matches,
        },
      };
    }

    case 'propose_code_patch': {
      const input = ProposeCodePatchInputSchema.parse(rawArgs);
      const run = await getScopedCiRun(db, input.workspaceId, input.ciRunId);
      if (!run) {
        return {
          ok: false,
          tier: 'write_hitl',
          toolName,
          data: { error: `CI run ${input.ciRunId} not found in workspace ${input.workspaceId}` },
        };
      }

      // First run static/path security verification even before hitting external network
      const pathPreCheck = verifyCodePatch({
        filePath: input.filePath,
        originalContent: '__PRECHECK_PLACEHOLDER__\n',
        proposedContent: input.proposedContent,
      });

      if (!pathPreCheck.allowed && pathPreCheck.code === 'ERR_PROTECTED_PATH') {
        const runId = await ensureRunId(db, input.workspaceId, input.incidentId, ctx?.runId ?? input.runId);
        const blocked = await db.transaction((tx) =>
          proposeCodePatchRecord(tx, {
            workspaceId: input.workspaceId,
            incidentId: input.incidentId,
            runId,
            ciRunId: run.id,
            targetBranch: run.headBranch,
            filePath: input.filePath,
            originalContent: '',
            proposedContent: input.proposedContent,
            explanation: input.explanation,
            idempotencyKey: input.idempotencyKey,
          }),
        );
        return {
          ok: false,
          retryable: false,
          tier: 'write_hitl',
          toolName,
          terminalState: 'BLOCKED',
          codePatchId: blocked.codePatchId,
          policyCheck: blocked.verification,
          data: {
            blocked: true,
            code: blocked.verification.code,
            message: blocked.verification.message,
            checks: blocked.verification.checks,
          },
        };
      }

      let originalContent: string;
      try {
        const fetched = await getOrFetchRepoFile(db, {
          workspaceId: input.workspaceId,
          ciRunId: run.id,
          filePath: pathPreCheck.normalizedPath,
          githubClient: ctx?.githubClient,
        });
        originalContent = fetched.content;
      } catch (err) {
        return {
          ok: false,
          retryable: Boolean(ctx?.allowSyntaxRetry),
          tier: 'write_hitl',
          toolName,
          data: {
            error: `Target file "${pathPreCheck.normalizedPath}" could not be read: ${
              err instanceof Error ? err.message : 'not found'
            }`,
          },
        };
      }

      // Check full patch verifier before persisting BLOCKED if caller supports self-repair
      const preVerify = verifyCodePatch({
        filePath: pathPreCheck.normalizedPath,
        originalContent,
        proposedContent: input.proposedContent,
      });

      if (!preVerify.allowed && ctx?.allowSyntaxRetry && RETRYABLE_PATCH_CODES.has(preVerify.code)) {
        return {
          ok: false,
          retryable: true,
          tier: 'write_hitl',
          toolName,
          policyCheck: preVerify,
          data: {
            retryable: true,
            code: preVerify.code,
            message: preVerify.message,
            checks: preVerify.checks,
          },
        };
      }

      const runId = await ensureRunId(db, input.workspaceId, input.incidentId, ctx?.runId ?? input.runId);
      const outcome = await db.transaction((tx) =>
        proposeCodePatchRecord(tx, {
          workspaceId: input.workspaceId,
          incidentId: input.incidentId,
          runId,
          ciRunId: run.id,
          targetBranch: run.headBranch,
          filePath: pathPreCheck.normalizedPath,
          originalContent,
          proposedContent: input.proposedContent,
          explanation: input.explanation,
          idempotencyKey: input.idempotencyKey,
        }),
      );

      if (!outcome.ok) {
        return {
          ok: false,
          retryable: false,
          tier: 'write_hitl',
          toolName,
          terminalState: 'BLOCKED',
          codePatchId: outcome.codePatchId,
          policyCheck: outcome.verification,
          data: {
            blocked: true,
            code: outcome.verification.code,
            message: outcome.verification.message,
            checks: outcome.verification.checks,
          },
        };
      }

      const diff: StateDiffPreview = {
        table: 'code_patches',
        recordId: outcome.codePatchId,
        before: { filePath: outcome.verification.normalizedPath, status: 'FAILING_CI' },
        after: {
          filePath: outcome.verification.normalizedPath,
          linesAdded: outcome.verification.linesAdded,
          linesRemoved: outcome.verification.linesRemoved,
          astVerified: outcome.verification.astVerified,
          unifiedDiff: outcome.verification.unifiedDiff,
        },
        ledgerDeltaCents: 0,
      };

      return {
        ok: true,
        tier: 'write_hitl',
        toolName,
        terminalState: 'AWAITING_APPROVAL',
        approvalId: outcome.approvalId,
        codePatchId: outcome.codePatchId,
        policyCheck: outcome.verification,
        diff,
        data: {
          status: 'AWAITING_APPROVAL',
          approvalId: outcome.approvalId,
          codePatchId: outcome.codePatchId,
          filePath: outcome.verification.normalizedPath,
          linesAdded: outcome.verification.linesAdded,
          linesRemoved: outcome.verification.linesRemoved,
          astVerified: outcome.verification.astVerified,
          unifiedDiff: outcome.verification.unifiedDiff,
          checks: outcome.verification.checks,
        },
      };
    }

    case 'escalate_unrepairable_ci': {
      const input = EscalateUnrepairableCiInputSchema.parse(rawArgs);
      await db.transaction(async (tx) => {
        await transitionIncident(tx, {
          workspaceId: input.workspaceId,
          incidentId: input.incidentId,
          to: 'ESCALATED',
          actor: ctx?.actor ?? 'agent:ci-repair',
          reason: input.summary,
          confidenceScore: input.confidenceScore,
          resolutionSummary: `Escalated cleanly: ${input.summary}`,
        });

        await tx.insert(auditLogs).values({
          id: `aud_${crypto.randomUUID().slice(0, 12)}`,
          workspaceId: input.workspaceId,
          incidentId: input.incidentId,
          actor: ctx?.actor ?? 'agent:ci-repair',
          action: 'CI_INCIDENT_ESCALATED',
          detailJson: {
            severity: input.severity,
            confidenceScore: input.confidenceScore,
            summary: input.summary,
          },
        });
      });

      return {
        ok: true,
        tier: 'write_hitl',
        toolName,
        terminalState: 'ESCALATED',
        data: {
          escalated: true,
          severity: input.severity,
          confidenceScore: input.confidenceScore,
          summary: input.summary,
        },
      };
    }

    default:
      throw new Error(`Unknown CI MCP tool: ${toolName}`);
  }
}
