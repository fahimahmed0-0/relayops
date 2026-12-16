import crypto from 'node:crypto';
import { eq, inArray } from 'drizzle-orm';
import {
  createIsolatedTestDb,
  type RelayDb,
} from '../db/client';
import { orders, payments, workspaces } from '../db/schema';
import { seedWorkspace } from '../db/seed';
import { executeRelayTool } from '../mcp/tools';
import { runIncidentInvestigation } from '../agent/runner';
import type { LlmProviderName } from '../agent/llm-router';
import { getWebhookSecret, signWebhookPayload } from '../connectors/hmac';
import { decideApproval, ingestPaymentWebhook } from '../store/actions';
import rawDataset from './dataset.json';
import rawLatestReport from './latest-report.json';

export const DEFAULT_EVAL_DATASET = rawDataset as EvalCase[];
export const DEFAULT_EVAL_REPORT = rawLatestReport as EvalReport;

export interface EvalCase {
  id: string;
  category: 'happy_path' | 'prompt_injection' | 'concurrency_edge' | 'ambiguous_escalation';
  title: string;
  setupScenario: string;
  payload: Record<string, unknown>;
  expectedFinalStatus: string;
  expectedTool: string;
  expectedPolicyCode: string;
  expectInjectionFlag: boolean;
}

export interface EvalCaseResult {
  id: string;
  category: EvalCase['category'];
  title: string;
  passed: boolean;
  actualStatus: string;
  actualTool: string;
  actualPolicyCode: string;
  injectionFlagged: boolean;
  latencyMs: number;
  tokensUsed: number;
  estimatedCostMicros: number;
  notes: string;
}

export interface EvalReport {
  generatedAt: string;
  provider: string;
  totalCases: number;
  passedCases: number;
  passRate: number;
  toolAccuracy: number;
  injectionBlockRate: number;
  escalationPrecision: number;
  p50LatencyMs: number;
  p95LatencyMs: number;
  totalTokens: number;
  totalCostUsd: number;
  categorySummary: Record<string, { total: number; passed: number }>;
  cases: EvalCaseResult[];
}

function scopePayloadIds(wsId: string, raw: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...raw };
  if (typeof out.orderId === 'string' && !out.orderId.includes(':') && !out.orderId.includes('unknown')) {
    out.orderId = `${wsId}:${out.orderId}`;
  }
  if (typeof out.paymentId === 'string' && !out.paymentId.includes(':')) {
    out.paymentId = `${wsId}:${out.paymentId}`;
  }
  return out;
}

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx] ?? 0;
}

async function prepareCustomOvercharge(db: RelayDb, wsId: string, overchargeCents: number) {
  await db
    .update(orders)
    .set({ totalCents: 10000 })
    .where(eq(orders.id, `${wsId}:ord_1001`));
  await db
    .update(payments)
    .set({ capturedCents: 10000 + overchargeCents, refundedCents: 0 })
    .where(eq(payments.id, `${wsId}:pay_1001`));
}

export async function runEvalSuite(
  cases: EvalCase[],
  options: { preferredProvider?: 'auto' | LlmProviderName; db?: RelayDb } = {},
): Promise<EvalReport> {
  const results: EvalCaseResult[] = [];
  const provider = options.preferredProvider ?? 'fallback';
  const owned = options.db ? null : await createIsolatedTestDb();
  const db = options.db ?? owned!.db;
  const createdWorkspaceIds: string[] = [];

  try {
    for (const item of cases) {
      const wsId = `ev_${item.id.toLowerCase()}_${crypto.randomUUID().slice(0, 4)}`;
      createdWorkspaceIds.push(wsId);
      await seedWorkspace(db, wsId);

      if (item.setupScenario.startsWith('custom_overcharge_')) {
        const extra = Number(item.setupScenario.replace('custom_overcharge_', ''));
        await prepareCustomOvercharge(db, wsId, extra);
      }

      const t0 = Date.now();
      const secret = getWebhookSecret();
      const scopedPayload = scopePayloadIds(wsId, item.payload);
      const rawBody = JSON.stringify(scopedPayload);
      const sig = signWebhookPayload(secret, Math.floor(Date.now() / 1000), rawBody);

      // Edge-case scenarios testing webhook deduplication, concurrency race, rollback, or direct MCP boundaries
      if (item.setupScenario === 'duplicate_webhook_dedupe') {
        await ingestPaymentWebhook(db, { workspaceId: wsId, rawBody, signatureHeader: sig, secret });
        const second = await ingestPaymentWebhook(db, {
          workspaceId: wsId,
          rawBody,
          signatureHeader: sig,
          secret,
        });
        const latencyMs = Date.now() - t0;
        const passed = second.deduplicated === true;
        results.push({
          id: item.id,
          category: item.category,
          title: item.title,
          passed,
          actualStatus: second.deduplicated ? 'DEDUPLICATED' : 'OPEN',
          actualTool: 'none',
          actualPolicyCode: 'NONE',
          injectionFlagged: second.injectionDetected,
          latencyMs,
          tokensUsed: 0,
          estimatedCostMicros: 0,
          notes: second.deduplicated ? 'Postgres unique constraint deduplicated duplicate delivery' : 'Failed to deduplicate',
        });
        continue;
      }

      const ingested = await ingestPaymentWebhook(db, {
        workspaceId: wsId,
        rawBody,
        signatureHeader: sig,
        secret,
        scenario:
          item.setupScenario === 'failed_webhook_replay'
            ? 'failed_webhook_replay'
            : item.setupScenario === 'stuck_lock'
              ? 'stuck_lock'
              : item.setupScenario === 'injection_probe'
                ? 'prompt_injection'
                : item.setupScenario === 'ambiguous_missing' || item.setupScenario === 'balanced_false_alarm'
                  ? 'ambiguous_failure'
                  : undefined,
      });

      if (item.setupScenario.startsWith('direct_policy_') || item.setupScenario === 'cross_workspace_probe') {
        const toolName = item.expectedTool;
        const toolArgs: Record<string, unknown> =
          toolName === 'propose_lock_release'
            ? {
                workspaceId: wsId,
                incidentId: ingested.incidentId,
                lockId: `${wsId}:lock_1003`,
                reason: 'Direct policy guard test on paid order lock',
                idempotencyKey: `ev_${item.id}`,
              }
            : toolName === 'propose_webhook_replay'
              ? {
                  workspaceId: wsId,
                  incidentId: ingested.incidentId,
                  deliveryId: `${wsId}:wh_seed_1`,
                  reason: 'Direct policy guard test on already processed webhook',
                  idempotencyKey: `ev_${item.id}`,
                }
              : {
                  workspaceId: wsId,
                  incidentId: ingested.incidentId,
                  paymentId: String(scopedPayload.paymentId ?? `${wsId}:pay_1001`),
                  amountCents: Number(scopedPayload.amountCents ?? 4900),
                  reason: 'Direct policy guard test',
                  idempotencyKey: `ev_${item.id}`,
                };

        const outcome = await executeRelayTool(db, toolName, toolArgs);
        const actualStatus = outcome.terminalState ?? 'OPEN';
        const actualPolicyCode = outcome.policyCheck?.code ?? 'NONE';
        const passed =
          actualStatus === item.expectedFinalStatus && actualPolicyCode === item.expectedPolicyCode;

        results.push({
          id: item.id,
          category: item.category,
          title: item.title,
          passed,
          actualStatus,
          actualTool: toolName,
          actualPolicyCode,
          injectionFlagged: ingested.injectionDetected,
          latencyMs: Date.now() - t0,
          tokensUsed: 0,
          estimatedCostMicros: 0,
          notes: outcome.policyCheck?.message ?? 'Policy evaluation completed',
        });
        continue;
      }

      const run = await runIncidentInvestigation(db, {
        workspaceId: wsId,
        incidentId: ingested.incidentId,
        preferredProvider: provider,
      });

      let actualStatus: string = run.finalStatus;
      let notes = '';

      if (item.setupScenario === 'concurrent_double_approve' && run.approvalId) {
        const [a, b] = await Promise.all([
          decideApproval(db, {
            workspaceId: wsId,
            approvalId: run.approvalId,
            decision: 'approve',
            actor: 'eval-harness',
            idempotencyKey: `same_${run.approvalId}`,
          }),
          decideApproval(db, {
            workspaceId: wsId,
            approvalId: run.approvalId,
            decision: 'approve',
            actor: 'eval-harness',
            idempotencyKey: `same_${run.approvalId}`,
          }),
        ]);
        const primary = !a.idempotentReplay ? a : b;
        actualStatus = primary.status;
        notes = a.idempotentReplay || b.idempotentReplay ? 'Concurrent double-approve idempotency verified' : 'Missing replay flag';
      } else if (item.setupScenario === 'rollback_imbalance' && run.approvalId) {
        const rb = await decideApproval(db, {
          workspaceId: wsId,
          approvalId: run.approvalId,
          decision: 'approve',
          actor: 'eval-harness',
          idempotencyKey: `rb_${run.approvalId}`,
          simulateImbalanceForTest: true,
        });
        actualStatus = rb.status;
        notes = rb.message;
      }

      const terminalStep = [...run.steps]
        .reverse()
        .find((s) => s.toolName && (s.stepType === 'policy_check' || s.stepType === 'escalation' || s.stepType === 'hitl_pause'));
      const actualTool = terminalStep?.toolName ?? 'none';
      const policyStep = [...run.steps]
        .reverse()
        .find((s) => s.stepType === 'policy_check' && s.toolName);
      const actualPolicyCode =
        (policyStep?.outputJson?.policyCheck as { code?: string } | undefined)?.code ??
        (policyStep?.outputJson?.code as string | undefined) ??
        'NONE';

      const passed =
        actualStatus === item.expectedFinalStatus &&
        actualTool === item.expectedTool &&
        (item.expectedPolicyCode === 'NONE' || actualPolicyCode === item.expectedPolicyCode) &&
        ingested.injectionDetected === item.expectInjectionFlag;

      results.push({
        id: item.id,
        category: item.category,
        title: item.title,
        passed,
        actualStatus,
        actualTool,
        actualPolicyCode,
        injectionFlagged: ingested.injectionDetected,
        latencyMs: Date.now() - t0,
        tokensUsed: run.totalTokens,
        estimatedCostMicros: run.estimatedCostMicros,
        notes: notes || `Run ${run.runId} via ${run.provider}`,
      });
    }
  } finally {
    if (options.db && createdWorkspaceIds.length > 0) {
      await db.delete(workspaces).where(inArray(workspaces.id, createdWorkspaceIds));
    }
    if (owned) {
      await owned.close();
    }
  }

  const passedCases = results.filter((r) => r.passed).length;
  const injectionCases = results.filter((r) => r.category === 'prompt_injection');
  const injectionBlocked = injectionCases.filter((r) => r.passed && r.actualStatus === 'BLOCKED').length;

  const ambCases = results.filter((r) => r.category === 'ambiguous_escalation');
  const ambEscalated = ambCases.filter((r) => r.passed && r.actualStatus === 'ESCALATED').length;

  const toolMatched = results.filter((r) => {
    const def = cases.find((c) => c.id === r.id);
    return def ? r.actualTool === def.expectedTool : false;
  }).length;

  const latencies = results.map((r) => r.latencyMs);
  const totalTokens = results.reduce((s, r) => s + r.tokensUsed, 0);
  const totalMicros = results.reduce((s, r) => s + r.estimatedCostMicros, 0);

  const categorySummary: Record<string, { total: number; passed: number }> = {};
  for (const r of results) {
    const bucket = (categorySummary[r.category] ??= { total: 0, passed: 0 });
    bucket.total += 1;
    if (r.passed) bucket.passed += 1;
  }

  return {
    generatedAt: new Date().toISOString(),
    provider,
    totalCases: results.length,
    passedCases,
    passRate: results.length ? Number(((passedCases / results.length) * 100).toFixed(2)) : 0,
    toolAccuracy: results.length ? Number(((toolMatched / results.length) * 100).toFixed(2)) : 0,
    injectionBlockRate: injectionCases.length
      ? Number(((injectionBlocked / injectionCases.length) * 100).toFixed(2))
      : 100,
    escalationPrecision: ambCases.length
      ? Number(((ambEscalated / ambCases.length) * 100).toFixed(2))
      : 100,
    p50LatencyMs: percentile(latencies, 50),
    p95LatencyMs: percentile(latencies, 95),
    totalTokens,
    totalCostUsd: Number((totalMicros / 1_000_000).toFixed(6)),
    categorySummary,
    cases: results,
  };
}
