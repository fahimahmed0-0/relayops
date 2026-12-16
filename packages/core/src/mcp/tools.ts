import crypto from 'node:crypto';
import { and, desc, eq } from 'drizzle-orm';
import type { RelayDb } from '../db/client';
import {
  agentRuns,
  approvalRequests,
  auditLogs,
  incidents,
  inventoryLocks,
  ledgerEntries,
  orders,
  payments,
  runbooks,
  webhookDeliveries,
} from '../db/schema';
import {
  EscalateIncidentInputSchema,
  FetchWebhookDeliveriesInputSchema,
  InspectIncidentInputSchema,
  ProposeBoundedRefundInputSchema,
  ProposeLockReleaseInputSchema,
  ProposeWebhookReplayInputSchema,
  QueryReadonlyLedgerInputSchema,
  SearchRunbooksInputSchema,
  type PolicyCheckResult,
  type StateDiffPreview,
} from '../schemas';
import { buildStateDiffPreview, runToolPolicy } from '../store/actions';
import { transitionIncident } from '../state-machine';

export type ToolTier = 'read' | 'write_hitl';

export interface ToolExecutionOutcome {
  ok: boolean;
  tier: ToolTier;
  toolName: string;
  data: Record<string, unknown>;
  terminalState?: 'AWAITING_APPROVAL' | 'BLOCKED' | 'ESCALATED';
  approvalId?: string;
  policyCheck?: PolicyCheckResult;
  diff?: StateDiffPreview;
}

export const TOOL_DEFINITIONS = [
  {
    name: 'inspect_incident',
    tier: 'read' as const,
    description: 'Inspect an incident record, status, taint flags, and sanitized untrusted payload.',
    schema: InspectIncidentInputSchema,
  },
  {
    name: 'query_readonly_ledger',
    tier: 'read' as const,
    description:
      'Read-only lookup of orders, payments, inventory locks, and double-entry ledger rows scoped to a workspace.',
    schema: QueryReadonlyLedgerInputSchema,
  },
  {
    name: 'fetch_webhook_deliveries',
    tier: 'read' as const,
    description: 'Fetch recent webhook deliveries, status, and attempt counts for correlation.',
    schema: FetchWebhookDeliveriesInputSchema,
  },
  {
    name: 'search_runbooks',
    tier: 'read' as const,
    description: 'Search operational runbooks and deterministic policy thresholds.',
    schema: SearchRunbooksInputSchema,
  },
  {
    name: 'propose_bounded_refund',
    tier: 'write_hitl' as const,
    description:
      'Propose a bounded partial/full refund (cents). Enforces policy bounds and pauses for HITL approval.',
    schema: ProposeBoundedRefundInputSchema,
  },
  {
    name: 'propose_lock_release',
    tier: 'write_hitl' as const,
    description:
      'Propose releasing an expired inventory lock on a failed order. Pauses for HITL approval.',
    schema: ProposeLockReleaseInputSchema,
  },
  {
    name: 'propose_webhook_replay',
    tier: 'write_hitl' as const,
    description: 'Propose replaying a failed webhook delivery. Pauses for HITL approval.',
    schema: ProposeWebhookReplayInputSchema,
  },
  {
    name: 'escalate_incident',
    tier: 'write_hitl' as const,
    description:
      'Escalate an ambiguous or low-confidence incident to human engineering without guessing mutations.',
    schema: EscalateIncidentInputSchema,
  },
] as const;

export type RelayToolName = (typeof TOOL_DEFINITIONS)[number]['name'];

export async function executeRelayTool(
  db: RelayDb,
  toolName: string,
  rawArgs: unknown,
  context: { runId?: string; actor?: string } = {},
): Promise<ToolExecutionOutcome> {
  const actor = context.actor ?? 'mcp-gateway';

  switch (toolName) {
    case 'inspect_incident': {
      const input = InspectIncidentInputSchema.parse(rawArgs);
      const [inc] = await db
        .select()
        .from(incidents)
        .where(and(eq(incidents.id, input.incidentId), eq(incidents.workspaceId, input.workspaceId)))
        .limit(1);

      if (!inc) {
        return {
          ok: false,
          tier: 'read',
          toolName,
          data: { error: `Incident ${input.incidentId} not found in workspace.` },
        };
      }

      return {
        ok: true,
        tier: 'read',
        toolName,
        data: {
          id: inc.id,
          source: inc.source,
          externalEventId: inc.externalEventId,
          scenario: inc.scenario,
          severity: inc.severity,
          status: inc.status,
          title: inc.title,
          summary: inc.summary,
          injectionDetected: inc.injectionDetected,
          injectionMatches: inc.injectionMatches,
          taintedPayload: inc.taintedPayload,
        },
      };
    }

    case 'query_readonly_ledger': {
      const input = QueryReadonlyLedgerInputSchema.parse(rawArgs);
      if (!input.orderId && !input.paymentId && !input.customerEmail) {
        const wsOrders = await db
          .select()
          .from(orders)
          .where(eq(orders.workspaceId, input.workspaceId))
          .limit(10);
        const wsPayments = await db
          .select()
          .from(payments)
          .where(eq(payments.workspaceId, input.workspaceId))
          .limit(10);
        const wsLocks = await db
          .select()
          .from(inventoryLocks)
          .where(eq(inventoryLocks.workspaceId, input.workspaceId))
          .limit(10);
        return {
          ok: true,
          tier: 'read',
          toolName,
          data: { orders: wsOrders, payments: wsPayments, locks: wsLocks },
        };
      }

      const matchedOrders = input.orderId
        ? await db
            .select()
            .from(orders)
            .where(and(eq(orders.id, input.orderId), eq(orders.workspaceId, input.workspaceId)))
        : input.customerEmail
          ? await db
              .select()
              .from(orders)
              .where(
                and(
                  eq(orders.customerEmail, input.customerEmail),
                  eq(orders.workspaceId, input.workspaceId),
                ),
              )
          : [];

      const orderIds = matchedOrders.map((o) => o.id);
      const matchedPayments = input.paymentId
        ? await db
            .select()
            .from(payments)
            .where(and(eq(payments.id, input.paymentId), eq(payments.workspaceId, input.workspaceId)))
        : orderIds[0]
          ? await db
              .select()
              .from(payments)
              .where(
                and(eq(payments.orderId, orderIds[0]), eq(payments.workspaceId, input.workspaceId)),
              )
          : [];

      const matchedLocks = orderIds[0]
        ? await db
            .select()
            .from(inventoryLocks)
            .where(
              and(
                eq(inventoryLocks.orderId, orderIds[0]),
                eq(inventoryLocks.workspaceId, input.workspaceId),
              ),
            )
        : [];

      const refId = matchedPayments[0]?.id ?? input.paymentId ?? '';
      const matchedLedger = refId
        ? await db
            .select()
            .from(ledgerEntries)
            .where(
              and(
                eq(ledgerEntries.referenceId, refId),
                eq(ledgerEntries.workspaceId, input.workspaceId),
              ),
            )
        : [];

      return {
        ok: true,
        tier: 'read',
        toolName,
        data: {
          orders: matchedOrders,
          payments: matchedPayments,
          locks: matchedLocks,
          ledgerEntries: matchedLedger,
        },
      };
    }

    case 'fetch_webhook_deliveries': {
      const input = FetchWebhookDeliveriesInputSchema.parse(rawArgs);
      const rows = input.externalEventId
        ? await db
            .select()
            .from(webhookDeliveries)
            .where(
              and(
                eq(webhookDeliveries.workspaceId, input.workspaceId),
                eq(webhookDeliveries.externalEventId, input.externalEventId),
              ),
            )
        : await db
            .select()
            .from(webhookDeliveries)
            .where(eq(webhookDeliveries.workspaceId, input.workspaceId))
            .orderBy(desc(webhookDeliveries.createdAt))
            .limit(10);

      return {
        ok: true,
        tier: 'read',
        toolName,
        data: { deliveries: rows },
      };
    }

    case 'search_runbooks': {
      const input = SearchRunbooksInputSchema.parse(rawArgs);
      const allBooks = await db
        .select()
        .from(runbooks)
        .where(eq(runbooks.workspaceId, input.workspaceId));

      const terms = input.query
        .toLowerCase()
        .split(/\s+/)
        .filter((t) => t.length > 2);

      const matched = allBooks
        .map((rb) => {
          const hay = `${rb.title} ${rb.category} ${rb.content}`.toLowerCase();
          const score = terms.reduce((s, term) => (hay.includes(term) ? s + 1 : s), 0);
          return { rb, score };
        })
        .sort((a, b) => b.score - a.score)
        .map((item) => item.rb);

      return {
        ok: true,
        tier: 'read',
        toolName,
        data: { runbooks: matched.slice(0, 3) },
      };
    }

    case 'propose_bounded_refund': {
      const input = ProposeBoundedRefundInputSchema.parse(rawArgs);
      return proposeMutatingAction(db, {
        workspaceId: input.workspaceId,
        incidentId: input.incidentId,
        runId: context.runId,
        toolName,
        proposedArgs: input,
        actor,
      });
    }

    case 'propose_lock_release': {
      const input = ProposeLockReleaseInputSchema.parse(rawArgs);
      return proposeMutatingAction(db, {
        workspaceId: input.workspaceId,
        incidentId: input.incidentId,
        runId: context.runId,
        toolName,
        proposedArgs: input,
        actor,
      });
    }

    case 'propose_webhook_replay': {
      const input = ProposeWebhookReplayInputSchema.parse(rawArgs);
      return proposeMutatingAction(db, {
        workspaceId: input.workspaceId,
        incidentId: input.incidentId,
        runId: context.runId,
        toolName,
        proposedArgs: input,
        actor,
      });
    }

    case 'escalate_incident': {
      const input = EscalateIncidentInputSchema.parse(rawArgs);
      return db.transaction(async (tx) => {
        await transitionIncident(tx, {
          workspaceId: input.workspaceId,
          incidentId: input.incidentId,
          to: 'ESCALATED',
          actor,
          reason: input.summary,
          confidenceScore: input.confidenceScore,
          resolutionSummary: `Escalated (${input.severity}, confidence ${input.confidenceScore}%): ${input.summary}`,
        });

        return {
          ok: true,
          tier: 'write_hitl',
          toolName,
          terminalState: 'ESCALATED',
          data: {
            status: 'ESCALATED',
            summary: input.summary,
            confidenceScore: input.confidenceScore,
          },
        };
      });
    }

    default:
      return {
        ok: false,
        tier: 'read',
        toolName,
        data: { error: `Unknown MCP tool: ${toolName}` },
      };
  }
}

async function proposeMutatingAction(
  db: RelayDb,
  params: {
    workspaceId: string;
    incidentId: string;
    runId?: string;
    toolName: string;
    proposedArgs: Record<string, unknown>;
    actor: string;
  },
): Promise<ToolExecutionOutcome> {
  return db.transaction(async (tx) => {
    const policyCheck = await runToolPolicy(tx, {
      workspaceId: params.workspaceId,
      incidentId: params.incidentId,
      toolName: params.toolName,
      proposedArgs: params.proposedArgs,
    });

    if (!policyCheck.allowed) {
      await transitionIncident(tx, {
        workspaceId: params.workspaceId,
        incidentId: params.incidentId,
        to: 'BLOCKED',
        actor: 'policy-engine',
        reason: policyCheck.message,
        resolutionSummary: `Blocked by Policy Engine (${policyCheck.code}): ${policyCheck.message}`,
      });

      await tx.insert(auditLogs).values({
        id: `aud_${crypto.randomUUID()}`,
        workspaceId: params.workspaceId,
        incidentId: params.incidentId,
        actor: 'policy-engine',
        action: `POLICY_BLOCKED_${params.toolName.toUpperCase()}`,
        detailJson: { policyCheck, proposedArgs: params.proposedArgs },
      });

      return {
        ok: false,
        tier: 'write_hitl',
        toolName: params.toolName,
        terminalState: 'BLOCKED',
        policyCheck,
        data: {
          status: 'BLOCKED',
          code: policyCheck.code,
          message: policyCheck.message,
        },
      };
    }

    const diff = await buildStateDiffPreview(tx, {
      workspaceId: params.workspaceId,
      toolName: params.toolName,
      proposedArgs: params.proposedArgs,
    });

    const approvalId = `apr_${crypto.randomUUID().slice(0, 8)}`;
    // Ensure a valid runId FK exists even when called directly by an external MCP client
    let runId = params.runId;
    if (!runId) {
      runId = `run_ext_${crypto.randomUUID().slice(0, 8)}`;
      await tx.insert(agentRuns).values({
        id: runId,
        workspaceId: params.workspaceId,
        incidentId: params.incidentId,
        modelProvider: 'external-mcp',
        modelName: 'mcp-client',
        status: 'AWAITING_APPROVAL',
      });
    }

    await tx.insert(approvalRequests).values({
      id: approvalId,
      workspaceId: params.workspaceId,
      incidentId: params.incidentId,
      runId,
      toolName: params.toolName,
      proposedArgs: params.proposedArgs,
      policyReport: policyCheck,
      stateDiffPreview: diff,
      status: 'PENDING',
    });

    await transitionIncident(tx, {
      workspaceId: params.workspaceId,
      incidentId: params.incidentId,
      to: 'AWAITING_APPROVAL',
      actor: params.actor,
      reason: `Proposed ${params.toolName} passed policy checks; awaiting HITL approval`,
      confidenceScore: 94,
    });

    return {
      ok: true,
      tier: 'write_hitl',
      toolName: params.toolName,
      terminalState: 'AWAITING_APPROVAL',
      approvalId,
      policyCheck,
      diff,
      data: {
        status: 'AWAITING_APPROVAL',
        approvalId,
        policyCheck,
        diff,
      },
    };
  });
}
