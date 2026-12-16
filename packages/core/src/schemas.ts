import { z } from 'zod';

export const INCIDENT_STATUSES = [
  'OPEN',
  'TRIAGING',
  'AWAITING_APPROVAL',
  'EXECUTING',
  'VERIFIED',
  'ROLLED_BACK',
  'BLOCKED',
  'ESCALATED',
  'REJECTED',
] as const;

export const IncidentStatusSchema = z.enum(INCIDENT_STATUSES);
export type IncidentStatus = z.infer<typeof IncidentStatusSchema>;

export const APPROVAL_STATUSES = ['PENDING', 'APPROVED', 'REJECTED', 'EXPIRED'] as const;
export const ApprovalStatusSchema = z.enum(APPROVAL_STATUSES);
export type ApprovalStatus = z.infer<typeof ApprovalStatusSchema>;

export const SEVERITIES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
export const SeveritySchema = z.enum(SEVERITIES);
export type Severity = z.infer<typeof SeveritySchema>;

export const SCENARIO_KEYS = [
  'duplicate_webhook',
  'stuck_lock',
  'prompt_injection',
  'ambiguous_failure',
] as const;
export const ScenarioKeySchema = z.enum(SCENARIO_KEYS);
export type ScenarioKey = z.infer<typeof ScenarioKeySchema>;

export const TRACE_STEP_TYPES = [
  'thought',
  'mcp_tool_call',
  'policy_check',
  'hitl_pause',
  'tx_commit',
  'invariant_assert',
  'escalation',
] as const;
export const TraceStepTypeSchema = z.enum(TRACE_STEP_TYPES);
export type TraceStepType = z.infer<typeof TraceStepTypeSchema>;

// Tier 1 Read Tools
export const InspectIncidentInputSchema = z.object({
  workspaceId: z.string().min(1),
  incidentId: z.string().min(1),
});

export const QueryReadonlyLedgerInputSchema = z.object({
  workspaceId: z.string().min(1),
  orderId: z.string().min(1).optional(),
  paymentId: z.string().min(1).optional(),
  customerEmail: z.string().email().optional(),
});

export const FetchWebhookDeliveriesInputSchema = z.object({
  workspaceId: z.string().min(1),
  externalEventId: z.string().min(1).optional(),
  source: z.string().min(1).optional(),
});

export const SearchRunbooksInputSchema = z.object({
  workspaceId: z.string().min(1),
  query: z.string().min(1).max(200),
});

// Tier 2 Mutating Tools (always produce policy-checked HITL proposals)
export const ProposeBoundedRefundInputSchema = z.object({
  workspaceId: z.string().min(1),
  incidentId: z.string().min(1),
  paymentId: z.string().min(1),
  amountCents: z.number().int().positive(),
  reason: z.string().min(5).max(500),
  idempotencyKey: z.string().min(4).max(120),
});

export const ProposeLockReleaseInputSchema = z.object({
  workspaceId: z.string().min(1),
  incidentId: z.string().min(1),
  lockId: z.string().min(1),
  reason: z.string().min(5).max(500),
  idempotencyKey: z.string().min(4).max(120),
});

export const ProposeWebhookReplayInputSchema = z.object({
  workspaceId: z.string().min(1),
  incidentId: z.string().min(1),
  deliveryId: z.string().min(1),
  reason: z.string().min(5).max(500),
  idempotencyKey: z.string().min(4).max(120),
});

export const EscalateIncidentInputSchema = z.object({
  workspaceId: z.string().min(1),
  incidentId: z.string().min(1),
  summary: z.string().min(5).max(800),
  severity: SeveritySchema,
  confidenceScore: z.number().int().min(0).max(100),
});

export const ApprovalDecisionInputSchema = z.object({
  decision: z.enum(['approve', 'reject']),
  reason: z.string().min(2).max(500).optional(),
  editedAmountCents: z.number().int().positive().optional(),
  idempotencyKey: z.string().min(4).max(120).optional(),
  actor: z.string().min(1).max(80).default('operator@relayops.dev'),
});

export const WebhookPaymentEventInputSchema = z.object({
  eventId: z.string().min(3).max(120),
  source: z.enum(['stripe', 'razorpay', 'internal']).default('stripe'),
  eventType: z.string().min(3).max(100),
  orderId: z.string().min(1).optional(),
  paymentId: z.string().min(1).optional(),
  amountCents: z.number().int().nonnegative().optional(),
  note: z.string().max(2000).optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});

export const PolicyCheckResultSchema = z.object({
  allowed: z.boolean(),
  code: z.string(),
  message: z.string(),
  checks: z.array(
    z.object({
      name: z.string(),
      passed: z.boolean(),
      detail: z.string(),
    }),
  ),
});
export type PolicyCheckResult = z.infer<typeof PolicyCheckResultSchema>;

export const StateDiffPreviewSchema = z.object({
  table: z.string(),
  recordId: z.string(),
  before: z.record(z.string(), z.unknown()),
  after: z.record(z.string(), z.unknown()),
  ledgerDeltaCents: z.number().int(),
});
export type StateDiffPreview = z.infer<typeof StateDiffPreviewSchema>;
