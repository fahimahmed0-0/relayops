import crypto from 'node:crypto';
import { and, eq, sql } from 'drizzle-orm';
import type { RelayDb, RelayTx } from '../db/client';
import {
  approvalRequests,
  auditLogs,
  ciRuns,
  codePatches,
  idempotencyKeys,
  incidents,
  webhookDeliveries,
} from '../db/schema';
import { verifyGitHubWebhookSignature } from '../connectors/hmac';
import { ingestCiRun } from '../github/ingest';
import type { GitHubClient } from '../github/client';
import { GitHubWriter, redactSecret } from '../github/writer';
import { verifyCodePatch, type PatchVerificationResult } from '../policy/patch-verifier';
import { transitionIncident } from '../state-machine';

export class GitHubWebhookAuthError extends Error {
  readonly code = 'ERR_GITHUB_WEBHOOK_UNAUTHORIZED';

  constructor(message: string) {
    super(message);
    this.name = 'GitHubWebhookAuthError';
  }
}

export interface ProposeCodePatchOutcome {
  ok: boolean;
  terminalState: 'AWAITING_APPROVAL' | 'BLOCKED';
  codePatchId: string;
  approvalId?: string;
  verification: PatchVerificationResult;
}

export async function proposeCodePatchRecord(
  tx: RelayTx,
  params: {
    workspaceId: string;
    incidentId: string;
    runId: string;
    ciRunId: string;
    targetBranch: string;
    filePath: string;
    originalContent: string;
    proposedContent: string;
    explanation: string;
    idempotencyKey?: string;
  },
): Promise<ProposeCodePatchOutcome> {
  const verification = verifyCodePatch({
    filePath: params.filePath,
    originalContent: params.originalContent,
    proposedContent: params.proposedContent,
  });

  const codePatchId = `patch_${crypto.randomUUID().slice(0, 12)}`;

  if (!verification.allowed) {
    await tx.insert(codePatches).values({
      id: codePatchId,
      workspaceId: params.workspaceId,
      incidentId: params.incidentId,
      ciRunId: params.ciRunId,
      targetBranch: params.targetBranch,
      filePath: verification.normalizedPath,
      originalContent: params.originalContent,
      proposedContent: params.proposedContent,
      unifiedDiff: verification.unifiedDiff,
      linesAdded: verification.linesAdded,
      linesRemoved: verification.linesRemoved,
      astVerified: verification.astVerified,
      verificationJson: verification,
      status: 'BLOCKED',
    });

    await transitionIncident(tx, {
      workspaceId: params.workspaceId,
      incidentId: params.incidentId,
      to: 'BLOCKED',
      actor: 'policy-engine:patch-verifier',
      reason: verification.message,
      confidenceScore: 0,
      resolutionSummary: `Blocked patch proposal: ${verification.code}`,
    });

    return {
      ok: false,
      terminalState: 'BLOCKED',
      codePatchId,
      verification,
    };
  }

  await tx.insert(codePatches).values({
    id: codePatchId,
    workspaceId: params.workspaceId,
    incidentId: params.incidentId,
    ciRunId: params.ciRunId,
    targetBranch: params.targetBranch,
    filePath: verification.normalizedPath,
    originalContent: params.originalContent,
    proposedContent: params.proposedContent,
    unifiedDiff: verification.unifiedDiff,
    linesAdded: verification.linesAdded,
    linesRemoved: verification.linesRemoved,
    astVerified: verification.astVerified,
    verificationJson: verification,
    status: 'PROPOSED',
  });

  const approvalId = `apr_${crypto.randomUUID().slice(0, 12)}`;
  await tx.insert(approvalRequests).values({
    id: approvalId,
    workspaceId: params.workspaceId,
    incidentId: params.incidentId,
    runId: params.runId,
    toolName: 'propose_code_patch',
    proposedArgs: {
      ciRunId: params.ciRunId,
      codePatchId,
      filePath: verification.normalizedPath,
      targetBranch: params.targetBranch,
      explanation: params.explanation,
      linesAdded: verification.linesAdded,
      linesRemoved: verification.linesRemoved,
      astVerified: verification.astVerified,
      ...(params.idempotencyKey ? { idempotencyKey: params.idempotencyKey } : {}),
    },
    policyReport: verification,
    stateDiffPreview: {
      table: 'code_patches',
      recordId: codePatchId,
      before: { filePath: verification.normalizedPath, status: 'FAILING_CI' },
      after: {
        filePath: verification.normalizedPath,
        linesAdded: verification.linesAdded,
        linesRemoved: verification.linesRemoved,
        astVerified: verification.astVerified,
        unifiedDiff: verification.unifiedDiff,
      },
      ledgerDeltaCents: 0,
    },
    status: 'PENDING',
  });

  await transitionIncident(tx, {
    workspaceId: params.workspaceId,
    incidentId: params.incidentId,
    to: 'AWAITING_APPROVAL',
    actor: 'agent:ci-repair',
    reason: `Proposed verified diff on ${verification.normalizedPath} (+${verification.linesAdded}/-${verification.linesRemoved})`,
    confidenceScore: 92,
  });

  return {
    ok: true,
    terminalState: 'AWAITING_APPROVAL',
    codePatchId,
    approvalId,
    verification,
  };
}

export interface DecideCodePatchResult {
  ok: boolean;
  idempotentReplay: boolean;
  status: 'PR_OPENED' | 'PATCH_EXPORTED' | 'REJECTED' | 'BLOCKED' | 'ROLLED_BACK';
  message: string;
  codePatchId?: string;
  unifiedDiff?: string;
  prNumber?: number;
  prUrl?: string;
  prBranch?: string;
  verification?: PatchVerificationResult;
}

export async function decideCodePatchApproval(
  db: RelayDb,
  params: {
    workspaceId: string;
    approvalId: string;
    decision: 'approve' | 'reject';
    actor: string;
    reason?: string;
    idempotencyKey?: string;
    githubToken?: string;
    exportOnly?: boolean;
    githubFetchImpl?: typeof fetch;
  },
): Promise<DecideCodePatchResult> {
  const scopedKey = `${params.workspaceId}:ci_approval:${params.idempotencyKey ?? params.approvalId}`;
  const transientToken = params.githubToken?.trim() || undefined;

  // Step 1: Atomic idempotency claim + approval lock + state transition to EXECUTING/REJECTED
  const claimResult = await db.transaction(async (tx) => {
    const existingKeys = await tx.execute(sql`
      SELECT key, status, response_json FROM idempotency_keys
      WHERE key = ${scopedKey}
      FOR UPDATE
    `);

    const existingKey = existingKeys.rows[0] as
      | { key: string; status: string; response_json: DecideCodePatchResult | null }
      | undefined;

    if (existingKey) {
      if (existingKey.status === 'COMPLETED' && existingKey.response_json) {
        return {
          kind: 'REPLAY' as const,
          result: { ...existingKey.response_json, idempotentReplay: true },
        };
      }
      return {
        kind: 'REPLAY' as const,
        result: {
          ok: true,
          idempotentReplay: true,
          status: 'PATCH_EXPORTED' as const,
          message: 'Concurrent patch approval already in progress.',
        },
      };
    }

    const lockedApprovals = await tx.execute(sql`
      SELECT id, incident_id, tool_name, proposed_args, status
      FROM approval_requests
      WHERE id = ${params.approvalId} AND workspace_id = ${params.workspaceId}
      FOR UPDATE
    `);

    const approval = lockedApprovals.rows[0] as
      | {
          id: string;
          incident_id: string;
          tool_name: string;
          proposed_args: Record<string, unknown>;
          status: string;
        }
      | undefined;

    if (!approval) {
      throw new Error(`Approval request not found in workspace: ${params.approvalId}`);
    }

    if (approval.status !== 'PENDING') {
      const priorStatus = approval.status === 'APPROVED' ? 'PATCH_EXPORTED' : 'REJECTED';
      return {
        kind: 'REPLAY' as const,
        result: {
          ok: true,
          idempotentReplay: true,
          status: priorStatus as 'PATCH_EXPORTED' | 'REJECTED',
          message: `Approval ${approval.id} already decided (${approval.status}).`,
        },
      };
    }

    const insertedClaim = await tx
      .insert(idempotencyKeys)
      .values({
        key: scopedKey,
        workspaceId: params.workspaceId,
        scope: 'ci_patch_approval',
        status: 'IN_PROGRESS',
      })
      .onConflictDoNothing()
      .returning({ key: idempotencyKeys.key });

    if (insertedClaim.length === 0) {
      return {
        kind: 'REPLAY' as const,
        result: {
          ok: true,
          idempotentReplay: true,
          status: 'PATCH_EXPORTED' as const,
          message: 'Concurrent approval already claimed.',
        },
      };
    }

    const codePatchId = String(approval.proposed_args.codePatchId ?? '');
    const [patchRow] = await tx
      .select()
      .from(codePatches)
      .where(and(eq(codePatches.id, codePatchId), eq(codePatches.workspaceId, params.workspaceId)))
      .limit(1);

    if (!patchRow) {
      throw new Error(`Code patch ${codePatchId} missing in workspace.`);
    }

    if (params.decision === 'reject') {
      await tx
        .update(approvalRequests)
        .set({
          status: 'REJECTED',
          decidedBy: params.actor,
          decisionReason: params.reason ?? 'Rejected by operator',
          decidedAt: new Date(),
        })
        .where(eq(approvalRequests.id, approval.id));

      await tx
        .update(codePatches)
        .set({ status: 'REJECTED' })
        .where(eq(codePatches.id, patchRow.id));

      await transitionIncident(tx, {
        workspaceId: params.workspaceId,
        incidentId: approval.incident_id,
        to: 'REJECTED',
        actor: params.actor,
        reason: params.reason ?? 'Operator rejected proposed code patch',
        resolutionSummary: params.reason ?? 'Code patch rejected by operator',
      });

      const rejectedResult: DecideCodePatchResult = {
        ok: true,
        idempotentReplay: false,
        status: 'REJECTED',
        message: 'Proposed code patch rejected by operator.',
        codePatchId: patchRow.id,
      };

      await tx
        .update(idempotencyKeys)
        .set({ status: 'COMPLETED', responseJson: rejectedResult })
        .where(eq(idempotencyKeys.key, scopedKey));

      return { kind: 'DONE' as const, result: rejectedResult };
    }

    // Re-run full deterministic policy + AST check before transitioning to EXECUTING
    const verification = verifyCodePatch({
      filePath: patchRow.filePath,
      originalContent: patchRow.originalContent,
      proposedContent: patchRow.proposedContent,
    });

    if (!verification.allowed) {
      await tx
        .update(approvalRequests)
        .set({
          status: 'REJECTED',
          decidedBy: 'policy-engine',
          decisionReason: `Blocked at execution gate: ${verification.code}`,
          decidedAt: new Date(),
        })
        .where(eq(approvalRequests.id, approval.id));

      await tx
        .update(codePatches)
        .set({ status: 'BLOCKED', verificationJson: verification })
        .where(eq(codePatches.id, patchRow.id));

      await transitionIncident(tx, {
        workspaceId: params.workspaceId,
        incidentId: approval.incident_id,
        to: 'BLOCKED',
        actor: 'policy-engine:patch-verifier',
        reason: verification.message,
        resolutionSummary: `Blocked: ${verification.code}`,
      });

      const blockedResult: DecideCodePatchResult = {
        ok: false,
        idempotentReplay: false,
        status: 'BLOCKED',
        message: verification.message,
        codePatchId: patchRow.id,
        verification,
      };

      await tx
        .update(idempotencyKeys)
        .set({ status: 'COMPLETED', responseJson: blockedResult })
        .where(eq(idempotencyKeys.key, scopedKey));

      return { kind: 'DONE' as const, result: blockedResult };
    }

    const [ciRunRow] = await tx
      .select()
      .from(ciRuns)
      .where(and(eq(ciRuns.id, patchRow.ciRunId), eq(ciRuns.workspaceId, params.workspaceId)))
      .limit(1);

    if (!ciRunRow) {
      throw new Error(`CI run ${patchRow.ciRunId} missing for patch ${patchRow.id}`);
    }

    await transitionIncident(tx, {
      workspaceId: params.workspaceId,
      incidentId: approval.incident_id,
      to: 'EXECUTING',
      actor: params.actor,
      reason: params.reason ?? 'Operator approved verified code patch',
    });

    return {
      kind: 'EXECUTE' as const,
      approvalId: approval.id,
      incidentId: approval.incident_id,
      patchRow,
      ciRunRow,
      verification,
      explanation: String(approval.proposed_args.explanation ?? 'Automated CI fix proposed by RelayOps.'),
    };
  });

  if (claimResult.kind === 'REPLAY' || claimResult.kind === 'DONE') {
    return claimResult.result;
  }

  // Step 2: Outside DB transaction lock, optionally push PR via transient in-memory token
  let prMeta: { prNumber: number; prUrl: string; prBranch: string } | null = null;
  try {
    if (transientToken && !params.exportOnly) {
      const writer = new GitHubWriter({
        token: transientToken,
        fetchImpl: params.githubFetchImpl,
      });
      const prBranch = `relayops/fix-${claimResult.ciRunRow.headSha.slice(0, 7)}-${claimResult.patchRow.id.slice(-6)}`;
      const pr = await writer.createPullRequestFromPatch({
        owner: claimResult.ciRunRow.owner,
        repo: claimResult.ciRunRow.repo,
        targetBranch: claimResult.patchRow.targetBranch,
        prBranch,
        commitMessage: `fix(ci): resolve failure in ${claimResult.patchRow.filePath}`,
        prTitle: `fix(ci): repair ${claimResult.patchRow.filePath} (run #${claimResult.ciRunRow.githubRunId})`,
        prBody: [
          '### RelayOps Verified CI Repair',
          '',
          `- **Workflow Run:** ${claimResult.ciRunRow.htmlUrl}`,
          `- **File Patched:** \`${claimResult.patchRow.filePath}\` (+${claimResult.verification.linesAdded}/-${claimResult.verification.linesRemoved})`,
          `- **TypeScript/Syntax AST Verification:** ${claimResult.verification.astVerified ? 'PASS (0 diagnostics)' : 'SKIPPED'}`,
          '',
          claimResult.explanation,
        ].join('\n'),
        files: [
          {
            filePath: claimResult.patchRow.filePath,
            content: claimResult.patchRow.proposedContent,
          },
        ],
      });
      prMeta = { prNumber: pr.prNumber, prUrl: pr.prUrl, prBranch: pr.prBranch };
    }

    // Step 3: Commit final approval state cleanly in DB (never storing transientToken!)
    return await db.transaction(async (tx) => {
      const finalStatus = prMeta ? 'PR_OPENED' : 'PATCH_EXPORTED';

      await tx
        .update(codePatches)
        .set({
          status: finalStatus,
          ...(prMeta ? { prNumber: prMeta.prNumber, prUrl: prMeta.prUrl, prBranch: prMeta.prBranch } : {}),
        })
        .where(eq(codePatches.id, claimResult.patchRow.id));

      await tx
        .update(approvalRequests)
        .set({
          status: 'APPROVED',
          decidedBy: params.actor,
          decisionReason: params.reason ?? `Approved (${finalStatus})`,
          decidedAt: new Date(),
        })
        .where(eq(approvalRequests.id, claimResult.approvalId));

      await transitionIncident(tx, {
        workspaceId: params.workspaceId,
        incidentId: claimResult.incidentId,
        to: 'VERIFIED',
        actor: 'system:ci-executor',
        reason: prMeta
          ? `Opened PR #${prMeta.prNumber} on ${claimResult.ciRunRow.owner}/${claimResult.ciRunRow.repo}`
          : `Verified unified patch exported for ${claimResult.patchRow.filePath}`,
        resolutionSummary: prMeta ? `PR #${prMeta.prNumber} opened` : 'Verified .patch ready to apply',
      });

      const finalResult: DecideCodePatchResult = {
        ok: true,
        idempotentReplay: false,
        status: finalStatus,
        message: prMeta
          ? `Verified patch committed and Pull Request #${prMeta.prNumber} opened cleanly.`
          : 'Verified unified .patch ready for download and git apply.',
        codePatchId: claimResult.patchRow.id,
        unifiedDiff: claimResult.verification.unifiedDiff,
        verification: claimResult.verification,
        ...(prMeta ?? {}),
      };

      await tx
        .update(idempotencyKeys)
        .set({ status: 'COMPLETED', responseJson: finalResult })
        .where(eq(idempotencyKeys.key, scopedKey));

      await tx.insert(auditLogs).values({
        id: `aud_${crypto.randomUUID().slice(0, 12)}`,
        workspaceId: params.workspaceId,
        incidentId: claimResult.incidentId,
        actor: params.actor,
        action: prMeta ? 'GITHUB_PR_OPENED' : 'VERIFIED_PATCH_EXPORTED',
        detailJson: {
          codePatchId: claimResult.patchRow.id,
          filePath: claimResult.patchRow.filePath,
          ...(prMeta ?? {}),
        },
      });

      return finalResult;
    });
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : 'GitHub write failed';
    const safeMsg = redactSecret(rawMsg, transientToken);

    const rolledBackResult: DecideCodePatchResult = {
      ok: false,
      idempotentReplay: false,
      status: 'ROLLED_BACK',
      message: safeMsg,
      codePatchId: claimResult.patchRow.id,
    };

    await db.transaction(async (tx) => {
      await tx
        .update(approvalRequests)
        .set({
          status: 'REJECTED',
          decidedBy: 'system:rollback',
          decisionReason: safeMsg,
          decidedAt: new Date(),
        })
        .where(eq(approvalRequests.id, claimResult.approvalId));

      await tx
        .update(codePatches)
        .set({ status: 'PROPOSED' })
        .where(eq(codePatches.id, claimResult.patchRow.id));

      await transitionIncident(tx, {
        workspaceId: params.workspaceId,
        incidentId: claimResult.incidentId,
        to: 'ROLLED_BACK',
        actor: 'system:rollback',
        reason: safeMsg,
        resolutionSummary: `Rolled back PR execution: ${safeMsg.slice(0, 140)}`,
      });

      await tx
        .update(idempotencyKeys)
        .set({ status: 'COMPLETED', responseJson: rolledBackResult })
        .where(eq(idempotencyKeys.key, scopedKey));
    });

    return rolledBackResult;
  }
}

export interface IngestGitHubWebhookResult {
  accepted: boolean;
  deduplicated: boolean;
  ignored: boolean;
  incidentId?: string;
  ciRunId?: string;
}

export async function ingestGitHubWebhook(
  db: RelayDb,
  params: {
    workspaceId: string;
    deliveryId: string | null;
    eventName: string | null;
    signatureHeader: string | null;
    rawBody: string;
    secret: string;
    githubClient?: GitHubClient;
  },
): Promise<IngestGitHubWebhookResult> {
  const sig = verifyGitHubWebhookSignature({
    secret: params.secret,
    signatureHeader: params.signatureHeader,
    rawBody: params.rawBody,
  });

  if (!sig.valid) {
    throw new GitHubWebhookAuthError(sig.reason);
  }

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(params.rawBody) as Record<string, unknown>;
  } catch {
    throw new Error('Invalid JSON payload in GitHub webhook body.');
  }

  const externalEventId = params.deliveryId?.trim() || `gh_del_${crypto.createHash('sha256').update(params.rawBody).digest('hex').slice(0, 16)}`;
  const eventType = params.eventName?.trim() || 'workflow_run';

  const inserted = await db
    .insert(webhookDeliveries)
    .values({
      id: `wh_${crypto.randomUUID().slice(0, 12)}`,
      workspaceId: params.workspaceId,
      source: 'github',
      externalEventId,
      eventType,
      status: 'RECEIVED',
      attempts: 1,
      payloadJson: payload,
    })
    .onConflictDoNothing()
    .returning({ id: webhookDeliveries.id });

  if (inserted.length === 0) {
    await db
      .update(webhookDeliveries)
      .set({ attempts: sql`${webhookDeliveries.attempts} + 1` })
      .where(
        and(
          eq(webhookDeliveries.workspaceId, params.workspaceId),
          eq(webhookDeliveries.source, 'github'),
          eq(webhookDeliveries.externalEventId, externalEventId),
        ),
      );

    const [existingIncident] = await db
      .select({ id: incidents.id })
      .from(incidents)
      .where(
        and(
          eq(incidents.workspaceId, params.workspaceId),
          eq(incidents.source, 'github_webhook'),
          eq(incidents.externalEventId, externalEventId),
        ),
      )
      .limit(1);

    return {
      accepted: true,
      deduplicated: true,
      ignored: false,
      incidentId: existingIncident?.id,
    };
  }

  const action = String(payload.action ?? '');
  const workflowRun = payload.workflow_run as
    | { id?: number | string; conclusion?: string; html_url?: string }
    | undefined;
  const repoObj = payload.repository as { full_name?: string } | undefined;

  if (
    eventType !== 'workflow_run' ||
    action !== 'completed' ||
    !workflowRun?.id ||
    !repoObj?.full_name ||
    (workflowRun.conclusion !== 'failure' && workflowRun.conclusion !== 'timed_out')
  ) {
    return {
      accepted: true,
      deduplicated: false,
      ignored: true,
    };
  }

  const repoOrRunUrl =
    typeof workflowRun.html_url === 'string' && workflowRun.html_url.startsWith('https://github.com/')
      ? workflowRun.html_url
      : `https://github.com/${repoObj.full_name}/actions/runs/${workflowRun.id}`;

  const ingested = await ingestCiRun(db, {
    workspaceId: params.workspaceId,
    input: { repoOrRunUrl },
    githubClient: params.githubClient,
    source: 'github_webhook',
    externalEventId,
  });

  return {
    accepted: true,
    deduplicated: false,
    ignored: false,
    incidentId: ingested.incidentId,
    ciRunId: ingested.ciRunId,
  };
}
