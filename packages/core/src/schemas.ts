import { z } from 'zod';

export type ToolTier = 'read' | 'write_hitl';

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
  githubToken: z.string().trim().min(8).max(300).optional(),
  exportOnly: z.boolean().optional(),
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

// Option A: Real GitHub CI & PR Repair Contracts
export const LOG_SOURCES = ['github_api', 'check_annotations', 'user_paste', 'fixture'] as const;
export const LogSourceSchema = z.enum(LOG_SOURCES);
export type LogSource = z.infer<typeof LogSourceSchema>;

export const CODE_PATCH_STATUSES = [
  'PROPOSED',
  'APPROVED',
  'PR_OPENED',
  'PATCH_EXPORTED',
  'REJECTED',
  'BLOCKED',
] as const;
export const CodePatchStatusSchema = z.enum(CODE_PATCH_STATUSES);
export type CodePatchStatus = z.infer<typeof CodePatchStatusSchema>;

export const CI_SNAPSHOT_KEYS = [
  'ts_missing_guard',
  'vitest_regression',
  'ci_prompt_injection',
] as const;
export const CiSnapshotKeySchema = z.enum(CI_SNAPSHOT_KEYS);
export type CiSnapshotKey = z.infer<typeof CiSnapshotKeySchema>;

export const ParsedGitHubTargetSchema = z.object({
  owner: z.string().min(1),
  repo: z.string().min(1),
  runId: z.string().regex(/^\d+$/).optional(),
  jobId: z.string().regex(/^\d+$/).optional(),
  kind: z.enum(['repo', 'run', 'job']),
  canonicalUrl: z.string().url(),
});
export type ParsedGitHubTarget = z.infer<typeof ParsedGitHubTargetSchema>;

export const AnalyzeCiInputSchema = z
  .object({
    repoOrRunUrl: z.string().trim().min(1).max(300).optional(),
    snapshotId: CiSnapshotKeySchema.optional(),
    rawLogOverride: z.string().max(120_000).optional(),
    githubToken: z.string().trim().min(8).max(300).optional(),
  })
  .refine((v) => Boolean(v.repoOrRunUrl || v.snapshotId), {
    message: 'Provide either repoOrRunUrl or snapshotId.',
  });
export type AnalyzeCiInput = z.infer<typeof AnalyzeCiInputSchema>;

// Option A Phase 3: Real Repository & CI MCP v2 Tool Schemas
export const InspectCiRunInputSchema = z.object({
  workspaceId: z.string().min(1),
  ciRunId: z.string().min(1),
});

export const ListRepoFilesInputSchema = z.object({
  workspaceId: z.string().min(1),
  ciRunId: z.string().min(1),
  pathPrefix: z.string().max(200).optional(),
  limit: z.number().int().min(1).max(120).optional(),
});

export const ReadRepoFileInputSchema = z.object({
  workspaceId: z.string().min(1),
  ciRunId: z.string().min(1),
  filePath: z.string().min(1).max(260),
  startLine: z.number().int().min(1).optional(),
  endLine: z.number().int().min(1).optional(),
});

export const SearchRepoCodeInputSchema = z.object({
  workspaceId: z.string().min(1),
  ciRunId: z.string().min(1),
  query: z.string().min(1).max(200),
  pathPrefix: z.string().max(200).optional(),
});

export const ProposeCodePatchInputSchema = z.object({
  workspaceId: z.string().min(1),
  incidentId: z.string().min(1),
  runId: z.string().min(1).optional(),
  ciRunId: z.string().min(1),
  filePath: z.string().min(1).max(260),
  proposedContent: z.string().min(1).max(120_000),
  explanation: z.string().min(5).max(1000),
  idempotencyKey: z.string().min(4).max(120).optional(),
});

export const EscalateUnrepairableCiInputSchema = z.object({
  workspaceId: z.string().min(1),
  incidentId: z.string().min(1),
  summary: z.string().min(5).max(1000),
  severity: SeveritySchema,
  confidenceScore: z.number().int().min(0).max(100),
});

// Phase 4: Zero-Key Live Security, Supply-Chain & Production Audit Contracts
export const FINDING_CATEGORIES = [
  'bundle_secret',
  'exposed_file',
  'http_header',
  'cors',
  'supply_chain_cve',
  'slopsquat_pkg',
  'ast_security',
  'workflow_risk',
  'meta_seo',
] as const;
export const FindingCategorySchema = z.enum(FINDING_CATEGORIES);
export type FindingCategory = z.infer<typeof FindingCategorySchema>;

export const AUDIT_SNAPSHOT_KEYS = [
  'leaked_bundle_saas',
  'vulnerable_slopsquat_repo',
  'clean_hardened_app',
] as const;
export const AuditSnapshotKeySchema = z.enum(AUDIT_SNAPSHOT_KEYS);
export type AuditSnapshotKey = z.infer<typeof AuditSnapshotKeySchema>;

export const AuditScanInputSchema = z
  .object({
    targetUrl: z.string().trim().min(1).max(300).optional(),
    repoOrUrl: z.string().trim().min(1).max(300).optional(),
    snapshotId: AuditSnapshotKeySchema.optional(),
    githubToken: z.string().trim().min(8).max(300).optional(),
  })
  .refine((v) => Boolean(v.targetUrl || v.repoOrUrl || v.snapshotId), {
    message: 'Provide at least targetUrl, repoOrUrl, or snapshotId.',
  });
export type AuditScanInput = z.infer<typeof AuditScanInputSchema>;

// Phase 5: Audit MCP v2 Tool Schemas
export const AuditProjectToolInputSchema = z
  .object({
    workspaceId: z.string().min(1),
    targetUrl: z.string().trim().min(1).max(300).optional(),
    repoOrUrl: z.string().trim().min(1).max(300).optional(),
    snapshotId: AuditSnapshotKeySchema.optional(),
  })
  .refine((v) => Boolean(v.targetUrl || v.repoOrUrl || v.snapshotId), {
    message: 'Provide targetUrl, repoOrUrl, or snapshotId.',
  });

export const ScanLiveUrlToolInputSchema = z.object({
  targetUrl: z.string().trim().min(1).max(300),
});

export const CheckNpmSupplyChainToolInputSchema = z.object({
  packageJsonText: z.string().min(2).max(120_000),
  lockfilePresent: z.boolean().optional(),
  knownWorkspacePackageNames: z.array(z.string()).optional(),
});

export interface EmittedTraceStep {
  id: string;
  seq: number;
  stepType: TraceStepType;
  title: string;
  toolName?: string;
  inputJson?: Record<string, unknown>;
  outputJson?: Record<string, unknown>;
  passed: boolean;
  latencyMs: number;
}
