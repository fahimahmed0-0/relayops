import {
  boolean,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
} from 'drizzle-orm/pg-core';

export const workspaces = pgTable('workspaces', {
  id: text('id').primaryKey(),
  label: text('label').notNull().default('sandbox'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  lastActiveAt: timestamp('last_active_at', { withTimezone: true }).notNull().defaultNow(),
});

export const webhookDeliveries = pgTable(
  'webhook_deliveries',
  {
    id: text('id').primaryKey(),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id, { onDelete: 'cascade' }),
    source: text('source').notNull(),
    externalEventId: text('external_event_id').notNull(),
    eventType: text('event_type').notNull(),
    status: text('status').notNull(),
    attempts: integer('attempts').notNull().default(1),
    payloadJson: jsonb('payload_json').notNull(),
    errorMessage: text('error_message'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('webhook_deliveries_ws_source_event_idx').on(
      table.workspaceId,
      table.source,
      table.externalEventId,
    ),
  ],
);

export const incidents = pgTable(
  'incidents',
  {
    id: text('id').primaryKey(),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id, { onDelete: 'cascade' }),
    source: text('source').notNull(),
    externalEventId: text('external_event_id').notNull(),
    scenario: text('scenario'),
    severity: text('severity').notNull(),
    status: text('status').notNull(),
    title: text('title').notNull(),
    summary: text('summary').notNull(),
    taintedPayload: jsonb('tainted_payload').notNull(),
    injectionDetected: boolean('injection_detected').notNull().default(false),
    injectionMatches: jsonb('injection_matches').notNull().default([]),
    confidenceScore: integer('confidence_score'),
    resolutionSummary: text('resolution_summary'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('incidents_ws_source_event_idx').on(
      table.workspaceId,
      table.source,
      table.externalEventId,
    ),
  ],
);

export const agentRuns = pgTable('agent_runs', {
  id: text('id').primaryKey(),
  workspaceId: text('workspace_id')
    .notNull()
    .references(() => workspaces.id, { onDelete: 'cascade' }),
  incidentId: text('incident_id')
    .notNull()
    .references(() => incidents.id, { onDelete: 'cascade' }),
  modelProvider: text('model_provider').notNull(),
  modelName: text('model_name').notNull(),
  promptVersion: text('prompt_version').notNull().default('v1'),
  totalTokens: integer('total_tokens').notNull().default(0),
  estimatedCostMicros: integer('estimated_cost_micros').notNull().default(0),
  durationMs: integer('duration_ms').notNull().default(0),
  status: text('status').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const traceSteps = pgTable('trace_steps', {
  id: text('id').primaryKey(),
  workspaceId: text('workspace_id')
    .notNull()
    .references(() => workspaces.id, { onDelete: 'cascade' }),
  runId: text('run_id')
    .notNull()
    .references(() => agentRuns.id, { onDelete: 'cascade' }),
  incidentId: text('incident_id')
    .notNull()
    .references(() => incidents.id, { onDelete: 'cascade' }),
  seq: integer('seq').notNull(),
  stepType: text('step_type').notNull(),
  title: text('title').notNull(),
  toolName: text('tool_name'),
  inputJson: jsonb('input_json'),
  outputJson: jsonb('output_json'),
  passed: boolean('passed').notNull().default(true),
  latencyMs: integer('latency_ms').notNull().default(0),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const approvalRequests = pgTable('approval_requests', {
  id: text('id').primaryKey(),
  workspaceId: text('workspace_id')
    .notNull()
    .references(() => workspaces.id, { onDelete: 'cascade' }),
  incidentId: text('incident_id')
    .notNull()
    .references(() => incidents.id, { onDelete: 'cascade' }),
  runId: text('run_id')
    .notNull()
    .references(() => agentRuns.id, { onDelete: 'cascade' }),
  toolName: text('tool_name').notNull(),
  proposedArgs: jsonb('proposed_args').notNull(),
  policyReport: jsonb('policy_report').notNull(),
  stateDiffPreview: jsonb('state_diff_preview').notNull(),
  status: text('status').notNull().default('PENDING'),
  decidedBy: text('decided_by'),
  decisionReason: text('decision_reason'),
  decidedAt: timestamp('decided_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const idempotencyKeys = pgTable('idempotency_keys', {
  key: text('key').primaryKey(),
  workspaceId: text('workspace_id')
    .notNull()
    .references(() => workspaces.id, { onDelete: 'cascade' }),
  scope: text('scope').notNull(),
  status: text('status').notNull(),
  responseJson: jsonb('response_json'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const auditLogs = pgTable('audit_logs', {
  id: text('id').primaryKey(),
  workspaceId: text('workspace_id')
    .notNull()
    .references(() => workspaces.id, { onDelete: 'cascade' }),
  incidentId: text('incident_id'),
  actor: text('actor').notNull(),
  action: text('action').notNull(),
  detailJson: jsonb('detail_json').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const runbooks = pgTable('runbooks', {
  id: text('id').primaryKey(),
  workspaceId: text('workspace_id')
    .notNull()
    .references(() => workspaces.id, { onDelete: 'cascade' }),
  slug: text('slug').notNull(),
  title: text('title').notNull(),
  category: text('category').notNull(),
  content: text('content').notNull(),
  policyRules: jsonb('policy_rules').notNull(),
});

// Option A: Real GitHub CI & PR Repair Tables
export const ciRuns = pgTable('ci_runs', {
  id: text('id').primaryKey(),
  workspaceId: text('workspace_id')
    .notNull()
    .references(() => workspaces.id, { onDelete: 'cascade' }),
  incidentId: text('incident_id')
    .notNull()
    .references(() => incidents.id, { onDelete: 'cascade' }),
  owner: text('owner').notNull(),
  repo: text('repo').notNull(),
  githubRunId: text('github_run_id').notNull(),
  githubJobId: text('github_job_id'),
  headSha: text('head_sha').notNull(),
  headBranch: text('head_branch').notNull(),
  workflowName: text('workflow_name').notNull(),
  conclusion: text('conclusion').notNull(),
  htmlUrl: text('html_url').notNull(),
  logSource: text('log_source').notNull(),
  compactLog: text('compact_log').notNull(),
  rawMetadataJson: jsonb('raw_metadata_json').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const repoFileCache = pgTable(
  'repo_file_cache',
  {
    id: text('id').primaryKey(),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id, { onDelete: 'cascade' }),
    ciRunId: text('ci_run_id')
      .notNull()
      .references(() => ciRuns.id, { onDelete: 'cascade' }),
    filePath: text('file_path').notNull(),
    refSha: text('ref_sha').notNull(),
    content: text('content').notNull(),
    byteLength: integer('byte_length').notNull(),
    truncated: boolean('truncated').notNull().default(false),
    fetchedAt: timestamp('fetched_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('repo_file_cache_run_path_idx').on(table.ciRunId, table.filePath),
  ],
);

export const codePatches = pgTable('code_patches', {
  id: text('id').primaryKey(),
  workspaceId: text('workspace_id')
    .notNull()
    .references(() => workspaces.id, { onDelete: 'cascade' }),
  incidentId: text('incident_id')
    .notNull()
    .references(() => incidents.id, { onDelete: 'cascade' }),
  ciRunId: text('ci_run_id')
    .notNull()
    .references(() => ciRuns.id, { onDelete: 'cascade' }),
  targetBranch: text('target_branch').notNull(),
  filePath: text('file_path').notNull(),
  originalContent: text('original_content').notNull(),
  proposedContent: text('proposed_content').notNull(),
  unifiedDiff: text('unified_diff').notNull(),
  linesAdded: integer('lines_added').notNull().default(0),
  linesRemoved: integer('lines_removed').notNull().default(0),
  astVerified: boolean('ast_verified').notNull().default(false),
  verificationJson: jsonb('verification_json').notNull(),
  status: text('status').notNull().default('PROPOSED'),
  prNumber: integer('pr_number'),
  prUrl: text('pr_url'),
  prBranch: text('pr_branch'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

// Phase 4: Live App & Supply-Chain Audit Scans + Findings
export const auditScans = pgTable(
  'audit_scans',
  {
    id: text('id').primaryKey(),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id, { onDelete: 'cascade' }),
    incidentId: text('incident_id').references(() => incidents.id, { onDelete: 'set null' }),
    reportSlug: text('report_slug').notNull(),
    targetUrl: text('target_url'),
    repoOwner: text('repo_owner'),
    repoName: text('repo_name'),
    headSha: text('head_sha'),
    ciRunId: text('ci_run_id'),
    score: integer('score').notNull().default(100),
    grade: text('grade').notNull().default('A'),
    status: text('status').notNull().default('RUNNING'),
    llmUsed: boolean('llm_used').notNull().default(false),
    aiSummary: text('ai_summary'),
    ideFixPrompt: text('ide_fix_prompt').notNull().default(''),
    metadataJson: jsonb('metadata_json').notNull().default({}),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [uniqueIndex('audit_scans_report_slug_idx').on(table.reportSlug)],
);

export const auditFindings = pgTable('audit_findings', {
  id: text('id').primaryKey(),
  workspaceId: text('workspace_id')
    .notNull()
    .references(() => workspaces.id, { onDelete: 'cascade' }),
  scanId: text('scan_id')
    .notNull()
    .references(() => auditScans.id, { onDelete: 'cascade' }),
  category: text('category').notNull(),
  severity: text('severity').notNull(),
  title: text('title').notNull(),
  evidence: text('evidence').notNull(),
  filePath: text('file_path'),
  lineNumber: integer('line_number'),
  cveId: text('cve_id'),
  packageName: text('package_name'),
  deductionPoints: integer('deduction_points').notNull().default(0),
  fixGuidance: text('fix_guidance').notNull(),
  patchable: boolean('patchable').notNull().default(false),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});
