import { sql } from 'drizzle-orm';
import type { RelayDb } from './client';

// Idempotent DDL for zero-config PGlite local dev & integration tests.
// Production Neon uses drizzle-kit push directly from schema.ts.
export const SCHEMA_DDL_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL DEFAULT 'sandbox',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_active_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    external_event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 1,
    payload_json JSONB NOT NULL,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE UNIQUE INDEX IF NOT EXISTS webhook_deliveries_ws_source_event_idx
    ON webhook_deliveries (workspace_id, source, external_event_id);`,
  `CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    external_event_id TEXT NOT NULL,
    scenario TEXT,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    tainted_payload JSONB NOT NULL,
    injection_detected BOOLEAN NOT NULL DEFAULT FALSE,
    injection_matches JSONB NOT NULL DEFAULT '[]'::jsonb,
    confidence_score INTEGER,
    resolution_summary TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE UNIQUE INDEX IF NOT EXISTS incidents_ws_source_event_idx
    ON incidents (workspace_id, source, external_event_id);`,
  `CREATE TABLE IF NOT EXISTS agent_runs (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    model_provider TEXT NOT NULL,
    model_name TEXT NOT NULL,
    prompt_version TEXT NOT NULL DEFAULT 'v1',
    total_tokens INTEGER NOT NULL DEFAULT 0,
    estimated_cost_micros INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE TABLE IF NOT EXISTS trace_steps (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    run_id TEXT NOT NULL REFERENCES agent_runs(id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    step_type TEXT NOT NULL,
    title TEXT NOT NULL,
    tool_name TEXT,
    input_json JSONB,
    output_json JSONB,
    passed BOOLEAN NOT NULL DEFAULT TRUE,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE TABLE IF NOT EXISTS approval_requests (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    run_id TEXT NOT NULL REFERENCES agent_runs(id) ON DELETE CASCADE,
    tool_name TEXT NOT NULL,
    proposed_args JSONB NOT NULL,
    policy_report JSONB NOT NULL,
    state_diff_preview JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    decided_by TEXT,
    decision_reason TEXT,
    decided_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE TABLE IF NOT EXISTS idempotency_keys (
    key TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    scope TEXT NOT NULL,
    status TEXT NOT NULL,
    response_json JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    incident_id TEXT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE TABLE IF NOT EXISTS runbooks (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    slug TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    content TEXT NOT NULL,
    policy_rules JSONB NOT NULL
  );`,
  `CREATE TABLE IF NOT EXISTS ci_runs (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    owner TEXT NOT NULL,
    repo TEXT NOT NULL,
    github_run_id TEXT NOT NULL,
    github_job_id TEXT,
    head_sha TEXT NOT NULL,
    head_branch TEXT NOT NULL,
    workflow_name TEXT NOT NULL,
    conclusion TEXT NOT NULL,
    html_url TEXT NOT NULL,
    log_source TEXT NOT NULL,
    compact_log TEXT NOT NULL,
    raw_metadata_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE TABLE IF NOT EXISTS repo_file_cache (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    ci_run_id TEXT NOT NULL REFERENCES ci_runs(id) ON DELETE CASCADE,
    file_path TEXT NOT NULL,
    ref_sha TEXT NOT NULL,
    content TEXT NOT NULL,
    byte_length INTEGER NOT NULL,
    truncated BOOLEAN NOT NULL DEFAULT FALSE,
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE UNIQUE INDEX IF NOT EXISTS repo_file_cache_run_path_idx
    ON repo_file_cache (ci_run_id, file_path);`,
  `CREATE TABLE IF NOT EXISTS code_patches (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    ci_run_id TEXT NOT NULL REFERENCES ci_runs(id) ON DELETE CASCADE,
    target_branch TEXT NOT NULL,
    file_path TEXT NOT NULL,
    original_content TEXT NOT NULL,
    proposed_content TEXT NOT NULL,
    unified_diff TEXT NOT NULL,
    lines_added INTEGER NOT NULL DEFAULT 0,
    lines_removed INTEGER NOT NULL DEFAULT 0,
    ast_verified BOOLEAN NOT NULL DEFAULT FALSE,
    verification_json JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'PROPOSED',
    pr_number INTEGER,
    pr_url TEXT,
    pr_branch TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE TABLE IF NOT EXISTS audit_scans (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
    report_slug TEXT NOT NULL,
    target_url TEXT,
    repo_owner TEXT,
    repo_name TEXT,
    head_sha TEXT,
    ci_run_id TEXT,
    score INTEGER NOT NULL DEFAULT 100,
    grade TEXT NOT NULL DEFAULT 'A',
    status TEXT NOT NULL DEFAULT 'RUNNING',
    llm_used BOOLEAN NOT NULL DEFAULT FALSE,
    ai_summary TEXT,
    ide_fix_prompt TEXT NOT NULL DEFAULT '',
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
  `CREATE UNIQUE INDEX IF NOT EXISTS audit_scans_report_slug_idx
    ON audit_scans (report_slug);`,
  `CREATE TABLE IF NOT EXISTS audit_findings (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    scan_id TEXT NOT NULL REFERENCES audit_scans(id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    evidence TEXT NOT NULL,
    file_path TEXT,
    line_number INTEGER,
    cve_id TEXT,
    package_name TEXT,
    deduction_points INTEGER NOT NULL DEFAULT 0,
    fix_guidance TEXT NOT NULL,
    patchable BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );`,
];

export async function ensureSchema(db: RelayDb): Promise<void> {
  for (const stmt of SCHEMA_DDL_STATEMENTS) {
    await db.execute(sql.raw(stmt));
  }
}
