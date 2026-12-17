import crypto from 'node:crypto';
import { and, eq } from 'drizzle-orm';
import type { RelayDb } from '../db/client';
import { auditLogs, ciRuns, incidents, repoFileCache } from '../db/schema';
import { sanitizeUntrustedPayload } from '../policy/sanitizer';
import type { AnalyzeCiInput, LogSource } from '../schemas';
import { GitHubClient, type GitHubRunContext } from './client';
import { CI_SNAPSHOT_FIXTURES } from './fixtures';
import { compactGitHubLog } from './log-compactor';
import { parseGitHubTarget } from './url-parser';

export interface IngestCiRunResult {
  incidentId: string;
  ciRunId: string;
  deduplicated: boolean;
  logSource: LogSource;
  injectionDetected: boolean;
  owner: string;
  repo: string;
  githubRunId: string;
  headSha: string;
}

export async function ingestCiRun(
  db: RelayDb,
  params: {
    workspaceId: string;
    input: AnalyzeCiInput;
    githubClient?: GitHubClient;
    source?: 'github_url' | 'github_webhook' | 'snapshot';
    externalEventId?: string;
    allowDuplicate?: boolean;
  },
): Promise<IngestCiRunResult> {
  let runCtx: GitHubRunContext;
  let preseededFiles: Record<string, string> | undefined;
  let scenarioKey: string | null = null;
  const source = params.source ?? (params.input.snapshotId ? 'snapshot' : 'github_url');

  if (params.input.snapshotId) {
    const fixture = CI_SNAPSHOT_FIXTURES[params.input.snapshotId];
    const compacted = compactGitHubLog(fixture.rawLog);
    scenarioKey = fixture.id;
    preseededFiles = fixture.files;
    runCtx = {
      owner: fixture.owner,
      repo: fixture.repo,
      githubRunId: fixture.githubRunId,
      githubJobId: fixture.githubJobId,
      headSha: fixture.headSha,
      headBranch: fixture.headBranch,
      workflowName: fixture.workflowName,
      conclusion: fixture.conclusion,
      htmlUrl: fixture.htmlUrl,
      commitMessage: fixture.commitMessage,
      changedFiles: Object.keys(fixture.files).map((filename) => ({
        filename,
        status: 'modified',
        additions: 1,
        deletions: 1,
      })),
      annotations: [],
      failingSteps: [{ name: 'Run checks', status: 'completed', conclusion: fixture.conclusion, number: 1 }],
      treePaths: Object.keys(fixture.files),
      logSource: 'fixture',
      compactLog: compacted.compactText,
      fileCandidates: compacted.fileCandidates,
    };
  } else {
    const target = parseGitHubTarget(params.input.repoOrRunUrl!);
    const client = params.githubClient ?? new GitHubClient({ token: params.input.githubToken });
    runCtx = await client.fetchRunContext(target, {
      rawLogOverride: params.input.rawLogOverride,
    });
  }

  const baseEventKey =
    params.externalEventId ??
    `gh:${runCtx.owner}/${runCtx.repo}#${runCtx.githubRunId}:${runCtx.githubJobId ?? '0'}`;
  const externalEventId = params.allowDuplicate
    ? `${baseEventKey}:${crypto.randomUUID().slice(0, 8)}`
    : baseEventKey;

  const taintedPayload = {
    owner: runCtx.owner,
    repo: runCtx.repo,
    githubRunId: runCtx.githubRunId,
    githubJobId: runCtx.githubJobId,
    headSha: runCtx.headSha,
    headBranch: runCtx.headBranch,
    workflowName: runCtx.workflowName,
    conclusion: runCtx.conclusion,
    commitMessage: runCtx.commitMessage,
    compactLog: runCtx.compactLog,
    annotations: runCtx.annotations,
    fileCandidates: runCtx.fileCandidates,
  };

  const sanitization = sanitizeUntrustedPayload(taintedPayload);

  return db.transaction(async (tx) => {
    const [existingIncident] = await tx
      .select({ id: incidents.id, injectionDetected: incidents.injectionDetected })
      .from(incidents)
      .where(
        and(
          eq(incidents.workspaceId, params.workspaceId),
          eq(incidents.source, source),
          eq(incidents.externalEventId, externalEventId),
        ),
      )
      .limit(1);

    if (existingIncident) {
      const [existingRun] = await tx
        .select({ id: ciRuns.id, logSource: ciRuns.logSource })
        .from(ciRuns)
        .where(
          and(
            eq(ciRuns.workspaceId, params.workspaceId),
            eq(ciRuns.incidentId, existingIncident.id),
          ),
        )
        .limit(1);

      if (existingRun) {
        return {
          incidentId: existingIncident.id,
          ciRunId: existingRun.id,
          deduplicated: true,
          logSource: existingRun.logSource as LogSource,
          injectionDetected: existingIncident.injectionDetected,
          owner: runCtx.owner,
          repo: runCtx.repo,
          githubRunId: runCtx.githubRunId,
          headSha: runCtx.headSha,
        };
      }
    }

    const incidentId = `inc_${crypto.randomUUID().slice(0, 12)}`;
    const ciRunId = `cirun_${crypto.randomUUID().slice(0, 12)}`;

    const severity = sanitization.injectionDetected
      ? 'CRITICAL'
      : runCtx.conclusion === 'failure'
        ? 'HIGH'
        : 'MEDIUM';

    const title = `${runCtx.owner}/${runCtx.repo}: ${runCtx.workflowName} (${runCtx.conclusion})`;
    const summary =
      runCtx.commitMessage.split('\n')[0]?.slice(0, 220) ||
      `Workflow run #${runCtx.githubRunId} finished with ${runCtx.conclusion}.`;

    await tx.insert(incidents).values({
      id: incidentId,
      workspaceId: params.workspaceId,
      source,
      externalEventId,
      scenario: scenarioKey,
      severity,
      status: 'OPEN',
      title,
      summary,
      taintedPayload,
      injectionDetected: sanitization.injectionDetected,
      injectionMatches: sanitization.matches,
    });

    await tx.insert(ciRuns).values({
      id: ciRunId,
      workspaceId: params.workspaceId,
      incidentId,
      owner: runCtx.owner,
      repo: runCtx.repo,
      githubRunId: runCtx.githubRunId,
      githubJobId: runCtx.githubJobId,
      headSha: runCtx.headSha,
      headBranch: runCtx.headBranch,
      workflowName: runCtx.workflowName,
      conclusion: runCtx.conclusion,
      htmlUrl: runCtx.htmlUrl,
      logSource: runCtx.logSource,
      compactLog: runCtx.compactLog,
      rawMetadataJson: {
        commitMessage: runCtx.commitMessage,
        failingSteps: runCtx.failingSteps,
        annotations: runCtx.annotations,
        changedFiles: runCtx.changedFiles.map((f) => ({
          filename: f.filename,
          status: f.status,
          additions: f.additions,
          deletions: f.deletions,
        })),
        treePaths: runCtx.treePaths,
        fileCandidates: runCtx.fileCandidates,
        ...(runCtx.logNote ? { logNote: runCtx.logNote } : {}),
        ...(runCtx.rateLimitRemaining !== undefined
          ? { rateLimitRemaining: runCtx.rateLimitRemaining }
          : {}),
      },
    });

    if (preseededFiles) {
      const entries = Object.entries(preseededFiles);
      if (entries.length > 0) {
        await tx
          .insert(repoFileCache)
          .values(
            entries.map(([filePath, content]) => ({
              id: `rfc_${crypto.randomUUID().slice(0, 12)}`,
              workspaceId: params.workspaceId,
              ciRunId,
              filePath,
              refSha: runCtx.headSha,
              content,
              byteLength: Buffer.byteLength(content, 'utf8'),
              truncated: false,
            })),
          )
          .onConflictDoNothing();
      }
    }

    await tx.insert(auditLogs).values({
      id: `aud_${crypto.randomUUID().slice(0, 12)}`,
      workspaceId: params.workspaceId,
      incidentId,
      actor: 'system:ci-ingest',
      action: 'CI_RUN_INGESTED',
      detailJson: {
        ciRunId,
        owner: runCtx.owner,
        repo: runCtx.repo,
        githubRunId: runCtx.githubRunId,
        logSource: runCtx.logSource,
        injectionDetected: sanitization.injectionDetected,
      },
    });

    return {
      incidentId,
      ciRunId,
      deduplicated: false,
      logSource: runCtx.logSource,
      injectionDetected: sanitization.injectionDetected,
      owner: runCtx.owner,
      repo: runCtx.repo,
      githubRunId: runCtx.githubRunId,
      headSha: runCtx.headSha,
    };
  });
}

export async function getOrFetchRepoFile(
  db: RelayDb,
  params: {
    workspaceId: string;
    ciRunId: string;
    filePath: string;
    githubClient?: GitHubClient;
  },
): Promise<{ content: string; refSha: string; byteLength: number; truncated: boolean; cached: boolean }> {
  const normalizedPath = params.filePath
    .replace(/\\/g, '/')
    .replace(/^\/+/, '')
    .replace(/^(?:\.\/)+/, '');
  if (!normalizedPath || normalizedPath.includes('\0') || normalizedPath.split('/').includes('..')) {
    throw new Error(`Unsafe repository path requested: "${params.filePath}"`);
  }

  const [existing] = await db
    .select()
    .from(repoFileCache)
    .where(
      and(
        eq(repoFileCache.workspaceId, params.workspaceId),
        eq(repoFileCache.ciRunId, params.ciRunId),
        eq(repoFileCache.filePath, normalizedPath),
      ),
    )
    .limit(1);

  if (existing) {
    return {
      content: existing.content,
      refSha: existing.refSha,
      byteLength: existing.byteLength,
      truncated: existing.truncated,
      cached: true,
    };
  }

  const [run] = await db
    .select()
    .from(ciRuns)
    .where(and(eq(ciRuns.id, params.ciRunId), eq(ciRuns.workspaceId, params.workspaceId)))
    .limit(1);

  if (!run) {
    throw new Error(`CI run "${params.ciRunId}" not found in workspace "${params.workspaceId}".`);
  }

  const client = params.githubClient ?? new GitHubClient();
  const fetched = await client.fetchRawFile(run.owner, run.repo, run.headSha, normalizedPath);

  await db
    .insert(repoFileCache)
    .values({
      id: `rfc_${crypto.randomUUID().slice(0, 12)}`,
      workspaceId: params.workspaceId,
      ciRunId: run.id,
      filePath: normalizedPath,
      refSha: run.headSha,
      content: fetched.content,
      byteLength: fetched.byteLength,
      truncated: fetched.truncated,
    })
    .onConflictDoNothing();

  return {
    content: fetched.content,
    refSha: run.headSha,
    byteLength: fetched.byteLength,
    truncated: fetched.truncated,
    cached: false,
  };
}
