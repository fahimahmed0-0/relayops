'use client';

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import {
  AlertOctagon,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Cpu,
  Download,
  ExternalLink,
  GitPullRequest,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { ensureGsap, Flip, prefersReducedMotion, scrambleTelemetry } from '@/lib/gsap';
import { AuditCoverageMatrix } from './AuditCoverageMatrix';
import { AuditRail, type AuditSnapshotKey } from './AuditRail';
import { CopyPromptButton } from './CopyPromptButton';
import { DiffLines } from './DiffLines';
import { TopBar } from './TopBar';

interface IncidentRow {
  id: string;
  source: string;
  externalEventId: string;
  scenario: string | null;
  severity: string;
  status: string;
  title: string;
  summary: string;
  injectionDetected: boolean;
  injectionMatches: string[];
  confidenceScore: number | null;
  resolutionSummary: string | null;
  createdAt: string;
}

interface AgentRunRow {
  id: string;
  incidentId: string;
  modelProvider: string;
  modelName: string;
  durationMs: number;
  status: string;
}

interface TraceStepRow {
  id: string;
  incidentId?: string;
  runId?: string;
  seq: number;
  stepType: string;
  title: string;
  toolName: string | null;
  inputJson: Record<string, unknown> | null;
  outputJson: Record<string, unknown> | null;
  passed: boolean;
  latencyMs: number;
}

interface ApprovalRow {
  id: string;
  incidentId: string;
  toolName: string;
  proposedArgs: Record<string, unknown>;
  policyReport: {
    allowed: boolean;
    code: string;
    message: string;
    checks: Array<{ name: string; passed: boolean; detail: string }>;
  };
  stateDiffPreview: {
    table: string;
    recordId: string;
    before: Record<string, unknown>;
    after: Record<string, unknown>;
  };
  status: string;
  decidedBy: string | null;
  decisionReason: string | null;
}

interface ScanRow {
  id: string;
  incidentId: string | null;
  reportSlug: string;
  targetUrl: string | null;
  repoOwner: string | null;
  repoName: string | null;
  headSha: string | null;
  score: number;
  grade: string;
  status: string;
  llmUsed: boolean;
  aiSummary: string | null;
  ideFixPrompt: string;
  metadataJson: Record<string, unknown>;
  createdAt: string;
}

interface FindingRow {
  id: string;
  scanId: string;
  category: string;
  severity: string;
  title: string;
  evidence: string;
  filePath: string | null;
  lineNumber: number | null;
  cveId: string | null;
  packageName: string | null;
  deductionPoints: number;
  fixGuidance: string;
  patchable: boolean;
}

interface PatchRow {
  id: string;
  incidentId: string;
  filePath: string;
  unifiedDiff: string;
  linesAdded: number;
  linesRemoved: number;
  astVerified: boolean;
  status: string;
  prNumber: number | null;
  prUrl: string | null;
  prBranch: string | null;
}

interface ControlRoomPayload {
  workspaceId: string;
  engine: string;
  llmProvider: string;
  llmModel: string;
  incidents: IncidentRow[];
  runs: AgentRunRow[];
  steps: TraceStepRow[];
  approvals: ApprovalRow[];
  scans: ScanRow[];
  findings: FindingRow[];
  patches: PatchRow[];
}

function statusBadgeStyle(status: string): string {
  switch (status) {
    case 'VERIFIED':
      return 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300';
    case 'AWAITING_APPROVAL':
      return 'border-amber-500/40 bg-amber-500/15 text-amber-300';
    case 'BLOCKED':
    case 'ROLLED_BACK':
    case 'REJECTED':
      return 'border-rose-500/40 bg-rose-500/15 text-rose-300';
    case 'ESCALATED':
      return 'border-orange-500/40 bg-orange-500/15 text-orange-300';
    default:
      return 'border-[#4f7cff]/45 bg-[#4f7cff]/15 text-[#b9c8ff]';
  }
}

function severityPillClass(sev: string): string {
  switch (sev) {
    case 'CRITICAL':
      return 'bg-rose-600 text-white';
    case 'HIGH':
      return 'bg-amber-600 text-white';
    case 'MEDIUM':
      return 'bg-[#4f7cff] text-white';
    default:
      return 'bg-[#0b0d12]/10 text-[#0b0d12]';
  }
}

function gradeAccentClass(grade: string): string {
  if (grade === 'A' || grade === 'B') return 'text-emerald-700 border-emerald-600/30 bg-emerald-500/10';
  if (grade === 'C') return 'text-amber-700 border-amber-600/30 bg-amber-500/10';
  return 'text-rose-700 border-rose-600/30 bg-rose-500/10';
}

export function ControlRoom() {
  const [data, setData] = useState<ControlRoomPayload | null>(null);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [liveSteps, setLiveSteps] = useState<TraceStepRow[]>([]);
  const [streamingId, setStreamingId] = useState<string | null>(null);
  const [runningAudit, setRunningAudit] = useState(false);
  const [runningSnapshot, setRunningSnapshot] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [provider, setProvider] = useState('auto');
  const [deciding, setDeciding] = useState(false);
  const [githubPat, setGithubPat] = useState('');
  const [resetting, setResetting] = useState(false);
  const [expandedSteps, setExpandedSteps] = useState<Record<string, boolean>>({});
  const [showPromptPreview, setShowPromptPreview] = useState(false);
  const [decisionNote, setDecisionNote] = useState<string | null>(null);

  const listContainerRef = useRef<HTMLDivElement | null>(null);
  const flipStateRef = useRef<Flip.FlipState | null>(null);
  const statusBadgeRef = useRef<HTMLSpanElement | null>(null);
  const prevStatusRef = useRef<string | null>(null);
  const traceSpineRef = useRef<HTMLDivElement | null>(null);

  const loadWorkspace = useCallback(async () => {
    const res = await fetch('/api/incidents', { cache: 'no-store' });
    if (!res.ok) {
      try {
        const errJson = (await res.json()) as { error?: string };
        if (errJson.error) setErrorMsg(errJson.error);
      } catch (parseErr) {
        console.warn(
          'Failed to parse /api/incidents error response:',
          parseErr instanceof Error ? parseErr.message : 'unknown error',
        );
      }
      return null;
    }
    const json = (await res.json()) as ControlRoomPayload;
    if (listContainerRef.current && !prefersReducedMotion()) {
      ensureGsap();
      flipStateRef.current = Flip.getState(
        listContainerRef.current.querySelectorAll('[data-flip-card]'),
      );
    }
    setData(json);
    setSelectedIncidentId((prev) => {
      if (prev && json.incidents.some((inc) => inc.id === prev)) return prev;
      return json.incidents[0]?.id ?? null;
    });
    return json;
  }, []);

  useEffect(() => {
    void loadWorkspace();
  }, [loadWorkspace]);

  useLayoutEffect(() => {
    if (!flipStateRef.current || prefersReducedMotion()) return;
    const st = flipStateRef.current;
    flipStateRef.current = null;
    Flip.from(st, { duration: 0.35, ease: 'power3.out', absolute: false });
  }, [data?.incidents]);

  const selectedIncident = useMemo(
    () => data?.incidents.find((i) => i.id === selectedIncidentId) ?? data?.incidents[0] ?? null,
    [data?.incidents, selectedIncidentId],
  );

  const selectedScan = useMemo(
    () =>
      selectedIncident
        ? data?.scans.find((s) => s.incidentId === selectedIncident.id) ?? null
        : data?.scans[0] ?? null,
    [data?.scans, selectedIncident],
  );

  const selectedFindings = useMemo(() => {
    if (!selectedScan) return [];
    const order: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
    return (data?.findings ?? [])
      .filter((f) => f.scanId === selectedScan.id)
      .sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
  }, [data?.findings, selectedScan]);

  const selectedRun = useMemo(
    () => (selectedIncident ? data?.runs.find((r) => r.incidentId === selectedIncident.id) ?? null : null),
    [data?.runs, selectedIncident],
  );

  const selectedApproval = useMemo(
    () =>
      selectedIncident
        ? data?.approvals.find((a) => a.incidentId === selectedIncident.id) ?? null
        : null,
    [data?.approvals, selectedIncident],
  );

  const selectedPatch = useMemo(
    () =>
      selectedIncident ? data?.patches.find((p) => p.incidentId === selectedIncident.id) ?? null : null,
    [data?.patches, selectedIncident],
  );

  const activeSteps = useMemo(() => {
    if (!selectedIncident) return [];
    if (streamingId === selectedIncident.id && liveSteps.length > 0) return liveSteps;
    return (data?.steps ?? []).filter((s) => s.incidentId === selectedIncident.id);
  }, [data?.steps, liveSteps, selectedIncident, streamingId]);

  useEffect(() => {
    const nextStatus = selectedIncident?.status ?? null;
    if (nextStatus && prevStatusRef.current && prevStatusRef.current !== nextStatus) {
      scrambleTelemetry(statusBadgeRef.current, nextStatus);
    }
    prevStatusRef.current = nextStatus;
  }, [selectedIncident?.status]);

  useEffect(() => {
    if (!traceSpineRef.current || prefersReducedMotion() || activeSteps.length === 0) return;
    const ctx = ensureGsap().context(() => {
      ensureGsap().fromTo(
        '.trace-node-card',
        { y: 10, opacity: 0 },
        { y: 0, opacity: 1, duration: 0.28, stagger: 0.04, ease: 'power3.out' },
      );
      ensureGsap().fromTo(
        '.trace-rail-line',
        { scaleY: 0, transformOrigin: 'top center' },
        { scaleY: 1, duration: 0.45, ease: 'power2.out' },
      );
    }, traceSpineRef);
    return () => ctx.revert();
  }, [selectedIncident?.id, activeSteps.length]);

  const executeAudit = async (payload: {
    targetUrl?: string;
    repoOrUrl?: string;
    githubToken?: string;
    snapshotId?: AuditSnapshotKey;
  }) => {
    setErrorMsg(null);
    setDecisionNote(null);
    setRunningAudit(true);
    setRunningSnapshot(payload.snapshotId ?? null);
    const hasPrivateToken = Boolean(payload.githubToken?.trim());

    try {
      const res = await fetch('/api/audit/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...payload, provider, async: !hasPrivateToken }),
      });

      const json = (await res.json()) as {
        error?: string;
        code?: string;
        scanId?: string;
        incidentId?: string;
        streamUrl?: string;
      };

      if (!res.ok || !json.incidentId) {
        setErrorMsg(json.error ?? 'Audit could not start.');
        setRunningAudit(false);
        setRunningSnapshot(null);
        await loadWorkspace();
        return;
      }

      if (hasPrivateToken || !json.streamUrl) {
        setSelectedIncidentId(json.incidentId);
        setRunningAudit(false);
        setRunningSnapshot(null);
        await loadWorkspace();
        return;
      }

      setLiveSteps([]);
      setStreamingId(json.incidentId);
      setSelectedIncidentId(json.incidentId);
      await loadWorkspace();

      const es = new EventSource(json.streamUrl);
      es.addEventListener('step', (ev) => {
        const parsed = JSON.parse((ev as MessageEvent).data) as TraceStepRow;
        setLiveSteps((prev) => (prev.some((s) => s.id === parsed.id) ? prev : [...prev, parsed]));
      });
      es.addEventListener('done', async () => {
        es.close();
        setStreamingId(null);
        setRunningAudit(false);
        setRunningSnapshot(null);
        await loadWorkspace();
      });
      es.addEventListener('error', async () => {
        es.close();
        setStreamingId(null);
        setRunningAudit(false);
        setRunningSnapshot(null);
        await loadWorkspace();
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Network error running audit.');
      setRunningAudit(false);
      setRunningSnapshot(null);
    }
  };

  const handleDecision = async (decision: 'approve' | 'reject', forceExportOnly = false) => {
    if (!selectedApproval || deciding) return;
    setDeciding(true);
    setDecisionNote(null);
    try {
      const res = await fetch(`/api/approvals/${selectedApproval.id}/decide`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          decision,
          idempotencyKey: `ui_${selectedApproval.id}_${decision}`,
          ...(githubPat.trim() && !forceExportOnly ? { githubToken: githubPat.trim() } : { exportOnly: true }),
          reason:
            decision === 'approve'
              ? forceExportOnly || !githubPat.trim()
                ? 'Approved verified .patch export from Audit Room'
                : 'Approved real GitHub PR creation from Audit Room'
              : 'Rejected proposed patch from Audit Room',
        }),
      });
      const out = (await res.json()) as {
        message?: string;
        prUrl?: string;
        prNumber?: number;
        status?: string;
      };
      setGithubPat(''); // Wipe transient PAT immediately from React memory
      setDecisionNote(out.message ?? `Decision completed (${out.status ?? res.status})`);
      await loadWorkspace();
    } finally {
      setDeciding(false);
    }
  };

  const handleReset = async () => {
    setResetting(true);
    setErrorMsg(null);
    setDecisionNote(null);
    try {
      await fetch('/api/sandbox/reset', { method: 'POST' });
      setLiveSteps([]);
      setSelectedIncidentId(null);
      await loadWorkspace();
    } finally {
      setResetting(false);
    }
  };

  const verifiedCount = (data?.scans ?? []).filter((s) => s.status === 'COMPLETED').length;
  const criticalTotal = (data?.findings ?? []).filter((f) => f.severity === 'CRITICAL').length;

  return (
    <div className="min-h-screen bg-[#08090f] bg-coord-grid">
      <TopBar
        workspaceId={data?.workspaceId}
        dbEngine={data?.engine}
        llmProvider={data?.llmProvider}
        selectedProvider={provider}
        onProviderChange={setProvider}
        onResetSandbox={handleReset}
        resetting={resetting}
      />

      <AuditRail
        running={runningAudit}
        runningSnapshot={runningSnapshot}
        errorMsg={errorMsg}
        onRunTarget={(params) => void executeAudit(params)}
        onRunSnapshot={(key) => void executeAudit({ snapshotId: key })}
      />

      <main className="mx-auto max-w-[1440px] px-4 py-6 sm:px-6">
        <div className="mb-6 flex flex-wrap items-end justify-between gap-4 border-b border-white/10 pb-5">
          <div>
            <p className="font-mono-tabular text-[11px] uppercase tracking-[0.16em] text-[#939bb0]">
              01 · Pre-Launch Verification Control Room
            </p>
            <h1 className="mt-1.5 text-3xl font-semibold tracking-tight text-white sm:text-4xl">
              Audit{' '}
              <span className="font-serif-editorial font-normal italic text-[#b9c8ff]">
                before
              </span>{' '}
              you ship
            </h1>
          </div>

          <div className="grid grid-cols-3 divide-x divide-white/10 rounded-xl border border-white/10 bg-[#0d1018] font-mono-tabular">
            <div className="px-4 py-2.5">
              <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
                Scans Run
              </span>
              <span className="mt-0.5 block text-lg font-semibold text-white">{verifiedCount}</span>
            </div>
            <div className="px-4 py-2.5">
              <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
                Critical Risks
              </span>
              <span className="mt-0.5 block text-lg font-semibold text-rose-400">
                {criticalTotal}
              </span>
            </div>
            <div className="px-4 py-2.5">
              <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
                AI Key Req
              </span>
              <span className="mt-0.5 block text-lg font-semibold text-emerald-300">0%</span>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left Queue: Audit & Incident Ledger */}
          <section className="min-w-0 lg:col-span-4" aria-label="Audit Run Queue">
            <div className="rounded-xl border border-white/10 bg-[#0d1018]">
              <div className="flex items-center justify-between border-b border-white/10 px-4 py-3">
                <span className="font-mono-tabular text-xs font-medium uppercase tracking-wider text-white">
                  Audit Queue
                </span>
                <span className="font-mono-tabular text-[11px] text-[#939bb0]">
                  {data?.incidents.length ?? 0} total
                </span>
              </div>

              <div ref={listContainerRef} className="divide-y divide-white/[0.07]">
                {(!data || data.incidents.length === 0) && (
                  <div className="px-4 py-10 text-center">
                    <p className="text-sm text-[#939bb0]">No audits run yet.</p>
                    <p className="mt-1 text-xs text-[#939bb0]/70">
                      Paste any live URL or GitHub repo above, or launch a preset snapshot.
                    </p>
                  </div>
                )}

                {(data?.incidents ?? []).map((inc) => {
                  const active = inc.id === selectedIncident?.id;
                  const linkedScan = data?.scans.find((s) => s.incidentId === inc.id);
                  return (
                    <button
                      key={inc.id}
                      type="button"
                      data-flip-card={inc.id}
                      data-testid={`incident-row-${inc.id}`}
                      onClick={() => setSelectedIncidentId(inc.id)}
                      className={`w-full px-4 py-3.5 text-left transition-colors ${
                        active
                          ? 'bg-[#131722] ring-1 ring-inset ring-[#4f7cff]/60'
                          : 'hover:bg-white/[0.025]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono-tabular text-[11px] text-[#939bb0]">
                          {linkedScan ? linkedScan.reportSlug : inc.id.slice(0, 12)}
                        </span>
                        <div className="flex items-center gap-1.5">
                          {linkedScan && linkedScan.status === 'COMPLETED' && (
                            <span className="rounded bg-white/10 px-1.5 py-0.5 font-mono-tabular text-[10px] font-semibold text-white">
                              {linkedScan.score}/100 {linkedScan.grade}
                            </span>
                          )}
                          {linkedScan && linkedScan.status === 'FAILED' && (
                            <span className="rounded bg-rose-500/20 px-1.5 py-0.5 font-mono-tabular text-[10px] font-semibold text-rose-300">
                              HALTED
                            </span>
                          )}
                          <span
                            className={`rounded-full border px-2 py-0.5 font-mono-tabular text-[10px] font-medium ${statusBadgeStyle(inc.status)}`}
                          >
                            {inc.status}
                          </span>
                        </div>
                      </div>

                      <p className="mt-1.5 line-clamp-1 text-sm font-medium text-white">
                        {inc.title}
                      </p>
                      <div className="mt-2 flex flex-wrap items-center gap-2 font-mono-tabular text-[10px] text-[#939bb0]">
                        <span className="uppercase">{inc.source}</span>
                        {linkedScan && (
                          <span className="text-emerald-300">
                            {linkedScan.llmUsed ? '· AI Summary Added' : '· Zero-Key Engine'}
                          </span>
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          </section>

          {/* Right Pane: Brutal Audit Dossier, Diff Gate & SSE Telemetry */}
          <section className="min-w-0 space-y-5 lg:col-span-8" aria-label="Audit Dossier & Trace">
            {!selectedIncident ? (
              <div className="flex min-h-[420px] flex-col items-center justify-center rounded-xl border border-dashed border-white/15 bg-[#0d1018]/60 p-8 text-center">
                <Terminal className="h-8 w-8 text-[#4f7cff]" />
                <h2 className="mt-3 text-lg font-medium text-white">Ready for live verification</h2>
                <p className="mt-1.5 max-w-md text-xs leading-relaxed text-[#939bb0]">
                  Enter any live web URL or GitHub repo above—or pick Preset 01–03—to run SSRF-safe JS bundle secret checks, npm/OSV.dev supply-chain checks, and TypeScript AST security scans.
                </p>
              </div>
            ) : (
              <>
                {/* Paper Audit Report Card */}
                {selectedScan && (
                  <div
                    data-testid="audit-dossier"
                    className="rounded-xl border border-white/15 bg-[#f4f5f8] p-5 text-[#0b0d12] shadow-xl"
                  >
                    <div className="flex flex-col gap-3 border-b border-[#0b0d12]/12 pb-4 sm:flex-row sm:flex-wrap sm:items-start sm:justify-between">
                      <div className="min-w-0 w-full sm:w-auto sm:flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono-tabular text-[11px] font-semibold uppercase tracking-wider text-[#4f7cff]">
                            Verified Audit Dossier
                          </span>
                          <span className="rounded-full bg-[#0b0d12]/10 px-2 py-0.5 font-mono-tabular text-[10px] font-medium text-[#0b0d12]">
                            {selectedScan.llmUsed ? '10% AI Enriched' : '100% Zero-Key Deterministic'}
                          </span>
                        </div>
                        <h2 className="mt-1 break-all text-lg font-semibold tracking-tight text-[#0b0d12] sm:text-xl">
                          {selectedScan.targetUrl ||
                            `${selectedScan.repoOwner}/${selectedScan.repoName}`}
                        </h2>
                        <p className="mt-0.5 font-mono-tabular text-[11px] text-[#525866]">
                          Report ID: {selectedScan.reportSlug}
                          {selectedScan.headSha ? ` · SHA ${selectedScan.headSha.slice(0, 7)}` : ''}
                        </p>
                      </div>

                      <div className="flex items-center gap-3">
                        <div
                          data-testid="audit-score-badge"
                          className={`rounded-xl border px-3.5 py-2 text-right font-mono-tabular ${
                            selectedScan.status === 'FAILED'
                              ? 'border-rose-600/35 bg-rose-500/10 text-rose-700'
                              : selectedScan.status !== 'COMPLETED'
                                ? 'border-[#0b0d12]/15 bg-white text-[#525866]'
                                : gradeAccentClass(selectedScan.grade)
                          }`}
                        >
                          <span className="block text-[10px] uppercase tracking-wider opacity-75">
                            {selectedScan.status === 'FAILED' ? 'Scan Status' : 'Launch Score'}
                          </span>
                          <span className="text-2xl font-bold leading-none">
                            {selectedScan.status === 'FAILED' ? (
                              'HALTED'
                            ) : selectedScan.status !== 'COMPLETED' ? (
                              'SCANNING'
                            ) : (
                              <>
                                {selectedScan.score}
                                <span className="text-sm font-medium opacity-75">/100</span> ·{' '}
                                {selectedScan.grade}
                              </>
                            )}
                          </span>
                        </div>

                        <span
                          ref={statusBadgeRef}
                          data-testid="incident-status-badge"
                          className="rounded-full bg-[#0b0d12] px-3 py-1 font-mono-tabular text-xs font-medium text-white"
                        >
                          {selectedIncident.status}
                        </span>
                      </div>
                    </div>

                    {/* Quick Action Bar: Shareable Proof Link & 1-Click Cursor Fix Prompt */}
                    <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-b border-[#0b0d12]/10 pb-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <CopyPromptButton text={selectedScan.ideFixPrompt || selectedIncident.title} />
                        <button
                          type="button"
                          onClick={() => setShowPromptPreview((v) => !v)}
                          className="rounded-lg border border-[#0b0d12]/15 px-2.5 py-1.5 font-mono-tabular text-[11px] text-[#525866] hover:text-[#0b0d12]"
                        >
                          {showPromptPreview ? 'Hide Prompt' : 'Preview Prompt'}
                        </button>
                      </div>

                      <Link
                        href={`/report/${selectedScan.reportSlug}`}
                        data-testid="share-report-link"
                        className="inline-flex items-center gap-1.5 rounded-lg bg-[#0b0d12] px-3 py-1.5 font-mono-tabular text-[11px] font-medium text-white hover:bg-[#1b2232]"
                      >
                        <span>Share Public Report</span>
                        <ExternalLink className="h-3 w-3" />
                      </Link>
                    </div>

                    {showPromptPreview && selectedScan.ideFixPrompt && (
                      <pre className="mt-3 max-h-48 overflow-auto rounded-lg border border-[#0b0d12]/15 bg-white p-3 font-mono-tabular text-[11px] whitespace-pre-wrap text-[#0b0d12]">
                        {selectedScan.ideFixPrompt}
                      </pre>
                    )}

                    {selectedScan.aiSummary && (
                      <div className="mt-3 rounded-lg border border-[#4f7cff]/30 bg-[#4f7cff]/10 p-3 text-xs text-[#0b0d12]">
                        <span className="block font-mono-tabular text-[10px] font-semibold uppercase tracking-wider text-[#2e57d1]">
                          Optional AI Launch Priority Summary
                        </span>
                        <p className="mt-1 whitespace-pre-line leading-relaxed">
                          {selectedScan.aiSummary}
                        </p>
                      </div>
                    )}

                    {/* Verified Checks Matrix OR Halted Failure Banner */}
                    <AuditCoverageMatrix
                      status={selectedScan.status}
                      metadataJson={selectedScan.metadataJson}
                    />

                    {/* Verified Findings List */}
                    <div className="mt-4 space-y-2">
                      {selectedScan.status === 'FAILED' ? null : selectedFindings.length === 0 ? (
                        selectedScan.status === 'COMPLETED' ? (
                          <div className="flex items-center gap-2 rounded-lg border border-emerald-600/25 bg-emerald-500/10 p-3 text-xs text-emerald-900">
                            <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                            <span>Zero security or supply-chain findings detected in this scan.</span>
                          </div>
                        ) : null
                      ) : (
                        selectedFindings.map((f) => (
                          <div
                            key={f.id}
                            className="rounded-lg border border-[#0b0d12]/12 bg-white p-3"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-2">
                                <span
                                  className={`rounded px-1.5 py-0.5 font-mono-tabular text-[10px] font-semibold ${severityPillClass(f.severity)}`}
                                >
                                  {f.severity}
                                </span>
                                <span className="text-sm font-medium text-[#0b0d12]">
                                  {f.title}
                                </span>
                              </div>
                              <span className="font-mono-tabular text-[11px] text-rose-700">
                                -{f.deductionPoints} pts
                              </span>
                            </div>
                            <p className="mt-1.5 break-all font-mono-tabular text-[11px] text-[#525866]">
                              {f.evidence}
                              {f.filePath
                                ? ` · ${f.filePath}${f.lineNumber ? `:${f.lineNumber}` : ''}`
                                : ''}
                            </p>
                            <p className="mt-1 text-xs text-[#0b0d12]/85">
                              <strong className="font-medium">Fix:</strong> {f.fixGuidance}
                            </p>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}

                {/* HITL Code Diff & Real GitHub PR Gate */}
                {selectedApproval && selectedPatch && (
                  <div
                    data-testid="approval-sheet"
                    className="rounded-xl border border-amber-500/35 bg-[#f4f5f8] p-5 text-[#0b0d12]"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#0b0d12]/12 pb-3">
                      <div>
                        <span className="font-mono-tabular text-[10px] font-semibold uppercase tracking-[0.16em] text-amber-700">
                          Human-in-the-Loop Patch &amp; AST Gate
                        </span>
                        <h3 className="mt-1 text-base font-semibold text-[#0b0d12]">
                          Proposed fix for{' '}
                          <code className="font-mono-tabular text-sm">{selectedPatch.filePath}</code>
                        </h3>
                        <p className="mt-0.5 font-mono-tabular text-[11px] text-[#525866]">
                          +{selectedPatch.linesAdded}/-{selectedPatch.linesRemoved} lines · TS AST:{' '}
                          {selectedPatch.astVerified ? '0 syntax errors' : 'N/A'} · Status:{' '}
                          {selectedPatch.status}
                        </p>
                      </div>

                      <a
                        href={`/api/patches/${selectedPatch.id}/download`}
                        data-testid="download-patch-link"
                        className="inline-flex items-center gap-1.5 rounded-lg border border-[#0b0d12]/20 bg-white px-3 py-1.5 font-mono-tabular text-xs font-medium text-[#0b0d12] hover:bg-[#ebedf2]"
                      >
                        <Download className="h-3.5 w-3.5" />
                        <span>Download .patch</span>
                      </a>
                    </div>

                    <div className="mt-3">
                      <DiffLines unifiedDiff={selectedPatch.unifiedDiff} />
                    </div>

                    <div className="mt-3 grid gap-1.5 sm:grid-cols-2">
                      {selectedApproval.policyReport.checks.map((chk) => (
                        <div
                          key={chk.name}
                          className="flex items-start gap-2 rounded-lg border border-[#0b0d12]/10 bg-white px-2.5 py-1.5 text-[11px]"
                        >
                          {chk.passed ? (
                            <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
                          ) : (
                            <AlertOctagon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-600" />
                          )}
                          <div>
                            <span className="block font-mono-tabular font-semibold text-[#0b0d12]">
                              {chk.name}
                            </span>
                            <span className="block text-[#525866]">{chk.detail}</span>
                          </div>
                        </div>
                      ))}
                    </div>

                    {selectedPatch.prUrl && (
                      <div className="mt-3 flex items-center justify-between rounded-lg border border-emerald-600/30 bg-emerald-500/10 p-3 font-mono-tabular text-xs text-emerald-950">
                        <span className="inline-flex items-center gap-2 font-semibold">
                          <GitPullRequest className="h-4 w-4 text-emerald-700" />
                          Opened Real PR #{selectedPatch.prNumber}
                        </span>
                        <a
                          href={selectedPatch.prUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 underline"
                        >
                          View on GitHub <ExternalLink className="h-3 w-3" />
                        </a>
                      </div>
                    )}

                    {decisionNote && (
                      <div className="mt-3 rounded-lg border border-[#0b0d12]/15 bg-white px-3 py-2 font-mono-tabular text-xs text-[#0b0d12]">
                        {decisionNote}
                      </div>
                    )}

                    {selectedApproval.status === 'PENDING' && (
                      <div className="mt-4 flex flex-wrap items-center gap-2.5 border-t border-[#0b0d12]/10 pt-3">
                        <input
                          type="password"
                          aria-label="Optional GitHub PAT"
                          placeholder="Optional GitHub PAT for PR creation (in-memory only · never stored)"
                          value={githubPat}
                          onChange={(e) => setGithubPat(e.target.value)}
                          className="min-w-0 basis-full rounded-lg border border-[#0b0d12]/20 bg-white px-3 py-2 font-mono-tabular text-xs text-[#0b0d12] placeholder:text-[#667085] outline-none sm:basis-auto sm:flex-1 sm:min-w-[260px]"
                        />

                        {githubPat.trim() && (
                          <button
                            type="button"
                            disabled={deciding}
                            onClick={() => void handleDecision('approve', false)}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-[#4f7cff] px-3.5 py-2 font-mono-tabular text-xs font-semibold text-white hover:bg-[#3f6ae8] disabled:opacity-50"
                          >
                            <GitPullRequest className="h-3.5 w-3.5" />
                            <span>{deciding ? 'Creating PR…' : 'Open Real GitHub PR'}</span>
                          </button>
                        )}

                        <button
                          type="button"
                          data-testid="approve-execute-btn"
                          disabled={deciding}
                          onClick={() => void handleDecision('approve', true)}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-[#0b0d12] px-3.5 py-2 font-mono-tabular text-xs font-semibold text-white hover:bg-[#1e2433] disabled:opacity-50"
                        >
                          <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                          <span>{deciding ? 'Approving…' : 'Approve & Export .patch'}</span>
                        </button>

                        <button
                          type="button"
                          disabled={deciding}
                          onClick={() => void handleDecision('reject', true)}
                          className="rounded-lg border border-rose-600/35 px-3 py-2 font-mono-tabular text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50"
                        >
                          Reject
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {/* Kinetic Live SSE Telemetry Timeline */}
                <div className="rounded-xl border border-white/10 bg-[#0d1018] p-5">
                  <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Cpu className="h-4 w-4 text-[#4f7cff]" />
                      <h3 className="font-mono-tabular text-xs font-medium uppercase tracking-wider text-white">
                        Live Audit Telemetry Spine
                      </h3>
                    </div>
                    {selectedRun && (
                      <div className="flex items-center gap-3 font-mono-tabular text-[11px] text-[#939bb0]">
                        <span>
                          engine:{' '}
                          <strong className="text-white">
                            {selectedRun.modelProvider}/{selectedRun.modelName}
                          </strong>
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <Clock className="h-3 w-3" />
                          {selectedRun.durationMs}ms
                        </span>
                      </div>
                    )}
                  </div>

                  <div ref={traceSpineRef} className="relative pl-6">
                    <div
                      aria-hidden="true"
                      className="trace-rail-line absolute bottom-3 left-2 top-2 w-px bg-gradient-to-b from-[#4f7cff] via-white/25 to-emerald-400/50"
                    />

                    {activeSteps.length === 0 ? (
                      <p className="py-4 font-mono-tabular text-xs text-[#939bb0]">
                        {runningAudit ? 'Streaming live verification steps…' : 'No trace steps recorded.'}
                      </p>
                    ) : (
                      <div className="space-y-3">
                        {activeSteps.map((step) => {
                          const open = Boolean(expandedSteps[step.id]);
                          return (
                            <div
                              key={step.id}
                              className="trace-node-card relative rounded-lg border border-white/10 bg-[#08090f] p-3"
                            >
                              <span
                                aria-hidden="true"
                                className={`absolute -left-[21px] top-4 h-2.5 w-2.5 rounded-full border-2 border-[#08090f] ${
                                  step.passed ? 'bg-emerald-400' : 'bg-rose-500'
                                }`}
                              />

                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                                  <span className="shrink-0 rounded bg-white/[0.06] px-1.5 py-0.5 font-mono-tabular text-[10px] uppercase text-[#b9c8ff]">
                                    {step.stepType}
                                  </span>
                                  <span className="min-w-0 break-words text-sm font-medium text-white">
                                    {step.title}
                                  </span>
                                </div>

                                <div className="flex items-center gap-2 font-mono-tabular text-[11px] text-[#939bb0]">
                                  {!step.passed && (
                                    <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
                                  )}
                                  <span>{step.latencyMs}ms</span>
                                  <button
                                    type="button"
                                    onClick={() =>
                                      setExpandedSteps((prev) => ({
                                        ...prev,
                                        [step.id]: !open,
                                      }))
                                    }
                                    className="rounded p-0.5 hover:bg-white/10 hover:text-white"
                                    aria-label="Inspect step payload"
                                  >
                                    {open ? (
                                      <ChevronDown className="h-3.5 w-3.5" />
                                    ) : (
                                      <ChevronRight className="h-3.5 w-3.5" />
                                    )}
                                  </button>
                                </div>
                              </div>

                              {open && (
                                <pre className="mt-2.5 max-h-56 overflow-auto rounded border border-white/10 bg-[#05060a] p-2.5 font-mono-tabular text-[11px] text-[#939bb0]">
                                  {JSON.stringify(
                                    { input: step.inputJson, output: step.outputJson },
                                    null,
                                    2,
                                  )}
                                </pre>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                </div>
              </>
            )}
          </section>
        </div>
      </main>
    </div>
  );
}
