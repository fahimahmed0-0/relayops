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
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { ensureGsap, Flip, prefersReducedMotion, scrambleTelemetry } from '@/lib/gsap';
import { TopBar } from './TopBar';
import { SimulateRail, type ScenarioSpec } from './SimulateRail';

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
  totalTokens: number;
  estimatedCostMicros: number;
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
    ledgerDeltaCents: number;
  };
  status: string;
  decidedBy: string | null;
  decisionReason: string | null;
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
}

const STATUS_STYLE: Record<string, string> = {
  OPEN: 'border-white/20 bg-white/[0.06] text-white',
  TRIAGING: 'border-[#4f7cff]/50 bg-[#4f7cff]/15 text-[#9fb8ff]',
  AWAITING_APPROVAL: 'border-amber-400/45 bg-amber-400/12 text-amber-300',
  EXECUTING: 'border-[#4f7cff]/50 bg-[#4f7cff]/15 text-[#9fb8ff]',
  VERIFIED: 'border-emerald-400/45 bg-emerald-500/12 text-emerald-300',
  BLOCKED: 'border-rose-500/45 bg-rose-500/15 text-rose-300',
  ROLLED_BACK: 'border-rose-500/45 bg-rose-500/15 text-rose-300',
  ESCALATED: 'border-amber-300/40 bg-amber-300/10 text-amber-200',
  REJECTED: 'border-white/25 bg-white/[0.06] text-[#939bb0]',
};

function formatDollars(cents: unknown): string {
  if (typeof cents !== 'number') return String(cents);
  return `$${(cents / 100).toFixed(2)}`;
}

export function ControlRoom() {
  const [data, setData] = useState<ControlRoomPayload | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [filterStatus, setFilterStatus] = useState<string>('ALL');
  const [selectedProvider, setSelectedProvider] = useState<string>('auto');
  const [runningScenario, setRunningScenario] = useState<string | null>(null);
  const [liveSteps, setLiveSteps] = useState<TraceStepRow[]>([]);
  const [expandedStepIds, setExpandedStepIds] = useState<Record<string, boolean>>({});
  const [editedAmountDollars, setEditedAmountDollars] = useState<string>('');
  const [deciding, setDeciding] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [bannerMessage, setBannerMessage] = useState<string | null>(null);

  const queueRef = useRef<HTMLDivElement | null>(null);
  const flipStateRef = useRef<Flip.FlipState | null>(null);
  const statusBadgeRef = useRef<HTMLSpanElement | null>(null);
  const spineRef = useRef<SVGLineElement | null>(null);
  const traceContainerRef = useRef<HTMLDivElement | null>(null);
  const eventSourceRef = useRef<EventSource | null>(null);

  const fetchState = useCallback(async (focusIncidentId?: string) => {
    const res = await fetch('/api/incidents', { cache: 'no-store' });
    if (!res.ok) return;
    const json = (await res.json()) as ControlRoomPayload;
    if (queueRef.current && !prefersReducedMotion()) {
      ensureGsap();
      flipStateRef.current = Flip.getState(queueRef.current.querySelectorAll('[data-flip-id]'));
    }
    setData(json);
    setSelectedId((prev) => {
      if (focusIncidentId) return focusIncidentId;
      if (prev && json.incidents.some((i) => i.id === prev)) return prev;
      return json.incidents[0]?.id ?? null;
    });
  }, []);

  useEffect(() => {
    void fetchState();
    return () => {
      eventSourceRef.current?.close();
    };
  }, [fetchState]);

  useLayoutEffect(() => {
    if (flipStateRef.current && !prefersReducedMotion()) {
      Flip.from(flipStateRef.current, {
        duration: 0.4,
        ease: 'power3.out',
        absolute: false,
      });
      flipStateRef.current = null;
    }
  }, [data?.incidents, filterStatus]);

  const activeIncident = useMemo(
    () => data?.incidents.find((i) => i.id === selectedId) ?? data?.incidents[0] ?? null,
    [data?.incidents, selectedId],
  );

  const activeApproval = useMemo(
    () => data?.approvals.find((a) => a.incidentId === activeIncident?.id) ?? null,
    [data?.approvals, activeIncident?.id],
  );

  const activeRun = useMemo(
    () => data?.runs.find((r) => r.incidentId === activeIncident?.id) ?? null,
    [data?.runs, activeIncident?.id],
  );

  const displayedSteps = useMemo(() => {
    if (!activeIncident) return [];
    if (liveSteps.length > 0 && runningScenario) return liveSteps;
    return (data?.steps ?? []).filter((s) => s.incidentId === activeIncident.id);
  }, [activeIncident, data?.steps, liveSteps, runningScenario]);

  useEffect(() => {
    if (activeIncident && statusBadgeRef.current) {
      scrambleTelemetry(statusBadgeRef.current, activeIncident.status);
    }
  }, [activeIncident?.id, activeIncident?.status]);

  useEffect(() => {
    if (activeApproval?.toolName === 'propose_bounded_refund') {
      const amt = Number(activeApproval.proposedArgs.amountCents ?? 0);
      setEditedAmountDollars((amt / 100).toFixed(2));
    } else {
      setEditedAmountDollars('');
    }
  }, [activeApproval?.id, activeApproval?.toolName, activeApproval?.proposedArgs]);

  useEffect(() => {
    if (prefersReducedMotion() || displayedSteps.length === 0) return;
    ensureGsap();
    if (spineRef.current) {
      const gsap = ensureGsap();
      gsap.fromTo(
        spineRef.current,
        { strokeDashoffset: 400 },
        { strokeDashoffset: 0, duration: 0.7, ease: 'power2.out' },
      );
    }
    if (traceContainerRef.current) {
      const nodes = traceContainerRef.current.querySelectorAll('[data-trace-node]');
      if (nodes.length > 0) {
        ensureGsap().fromTo(
          nodes[nodes.length - 1]!,
          { y: 10, opacity: 0 },
          { y: 0, opacity: 1, duration: 0.35, ease: 'expo.out' },
        );
      }
    }
  }, [displayedSteps.length]);

  const handleSimulate = async (scenario: ScenarioSpec['key']) => {
    setBannerMessage(null);
    setRunningScenario(scenario);
    setLiveSteps([]);
    eventSourceRef.current?.close();

    try {
      const res = await fetch('/api/sandbox/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario, provider: selectedProvider }),
      });

      const json = (await res.json()) as {
        incidentId?: string;
        streamUrl?: string;
        error?: string;
      };

      if (!res.ok || !json.incidentId || !json.streamUrl) {
        setBannerMessage(json.error ?? 'Failed to start simulation.');
        setRunningScenario(null);
        return;
      }

      setSelectedId(json.incidentId);
      await fetchState(json.incidentId);

      const es = new EventSource(json.streamUrl);
      eventSourceRef.current = es;

      es.addEventListener('step', (evt) => {
        const step = JSON.parse((evt as MessageEvent).data) as TraceStepRow;
        setLiveSteps((prev) => [...prev, step]);
      });

      es.addEventListener('done', async () => {
        es.close();
        setRunningScenario(null);
        setLiveSteps([]);
        await fetchState(json.incidentId);
      });

      es.addEventListener('error', async () => {
        es.close();
        setRunningScenario(null);
        await fetchState(json.incidentId);
      });
    } catch {
      setBannerMessage('Network error while simulating incident.');
      setRunningScenario(null);
    }
  };

  const handleDecision = async (decision: 'approve' | 'reject') => {
    if (!activeApproval || deciding) return;
    setDeciding(true);
    setBannerMessage(null);
    try {
      const parsedCents = Math.round(Number(editedAmountDollars) * 100);
      const useEdited =
        decision === 'approve' &&
        activeApproval.toolName === 'propose_bounded_refund' &&
        Number.isFinite(parsedCents) &&
        parsedCents > 0 &&
        parsedCents !== Number(activeApproval.proposedArgs.amountCents);

      const res = await fetch(`/api/approvals/${activeApproval.id}/decide`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          decision,
          idempotencyKey: `ui_${activeApproval.id}_${decision}`,
          ...(useEdited ? { editedAmountCents: parsedCents } : {}),
        }),
      });
      const out = (await res.json()) as { status?: string; message?: string; error?: string };
      setBannerMessage(out.message ?? out.error ?? `Decision recorded (${out.status ?? res.status})`);
      await fetchState(activeIncident?.id);
    } finally {
      setDeciding(false);
    }
  };

  const handleReset = async () => {
    setResetting(true);
    setBannerMessage(null);
    eventSourceRef.current?.close();
    setLiveSteps([]);
    setRunningScenario(null);
    try {
      await fetch('/api/sandbox/reset', { method: 'POST' });
      setSelectedId(null);
      await fetchState();
    } finally {
      setResetting(false);
    }
  };

  const filteredIncidents = useMemo(() => {
    const list = data?.incidents ?? [];
    if (filterStatus === 'ALL') return list;
    return list.filter((i) => i.status === filterStatus);
  }, [data?.incidents, filterStatus]);

  return (
    <div className="min-h-screen bg-[#08090f] bg-coord-grid">
      <TopBar
        workspaceId={data?.workspaceId}
        dbEngine={data?.engine}
        llmProvider={data?.llmProvider}
        selectedProvider={selectedProvider}
        onProviderChange={setSelectedProvider}
        onResetSandbox={handleReset}
        resetting={resetting}
      />

      {/* Compact Editorial Hero Header */}
      <section className="border-b border-white/10 bg-[#08090f]/80">
        <div className="mx-auto flex max-w-[1440px] flex-col justify-between gap-4 px-4 py-7 sm:px-6 lg:flex-row lg:items-end">
          <div>
            <p className="font-mono-tabular text-[11px] uppercase tracking-[0.18em] text-[#939bb0]">
              Verifiable AI Operations &amp; Incident Control Plane
            </p>
            <h1 className="mt-2 text-3xl font-semibold tracking-tight text-white sm:text-4xl">
              Operational{' '}
              <span className="font-serif-editorial font-normal italic text-[#b9c8ff]">
                verification
              </span>
              , not blind autonomy.
            </h1>
          </div>

          <div className="flex flex-wrap items-center gap-4 font-mono-tabular text-xs text-[#939bb0]">
            <div>
              <span className="block text-[10px] uppercase tracking-wider text-white/45">
                Incidents
              </span>
              <span className="text-sm text-white">{data?.incidents.length ?? 0}</span>
            </div>
            <div className="h-6 w-px bg-white/10" />
            <div>
              <span className="block text-[10px] uppercase tracking-wider text-white/45">
                Pending HITL
              </span>
              <span className="text-sm text-amber-300">
                {(data?.approvals ?? []).filter((a) => a.status === 'PENDING').length}
              </span>
            </div>
            <div className="h-6 w-px bg-white/10" />
            <div>
              <span className="block text-[10px] uppercase tracking-wider text-white/45">
                MCP Endpoint
              </span>
              <span className="text-sm text-emerald-300">/api/mcp</span>
            </div>
          </div>
        </div>
      </section>

      <SimulateRail runningScenario={runningScenario} onSimulate={handleSimulate} />

      {bannerMessage && (
        <div className="mx-auto max-w-[1440px] px-4 pt-4 sm:px-6">
          <div
            role="status"
            className="flex items-center justify-between rounded-lg border border-white/15 bg-[#0d1018] px-4 py-2.5 font-mono-tabular text-xs text-white"
          >
            <span>{bannerMessage}</span>
            <Link
              href="/store"
              className="text-[#7da2ff] underline-offset-4 hover:underline"
            >
              Inspect SQL Ledger →
            </Link>
          </div>
        </div>
      )}

      {/* Master-Detail Control Plane Grid */}
      <main className="mx-auto max-w-[1440px] px-4 py-6 sm:px-6">
        <div className="grid grid-cols-1 overflow-hidden rounded-xl border border-white/10 bg-[#0d1018] lg:grid-cols-[360px_minmax(0,1fr)]">
          {/* Left Rail: Incident Queue */}
          <aside className="border-b border-white/10 lg:border-r lg:border-b-0">
            <div className="border-b border-white/10 px-4 py-3">
              <div className="flex items-center justify-between">
                <h2 className="font-mono-tabular text-[11px] uppercase tracking-[0.14em] text-[#939bb0]">
                  Incident Queue
                </h2>
                <span className="font-mono-tabular text-[11px] text-white/60">
                  {filteredIncidents.length}
                </span>
              </div>
              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {['ALL', 'AWAITING_APPROVAL', 'VERIFIED', 'BLOCKED', 'ESCALATED'].map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setFilterStatus(st)}
                    className={`rounded-full border px-2 py-0.5 font-mono-tabular text-[10px] transition-colors ${
                      filterStatus === st
                        ? 'border-white bg-white text-[#08090f]'
                        : 'border-white/10 text-[#939bb0] hover:border-white/25 hover:text-white'
                    }`}
                  >
                    {st === 'AWAITING_APPROVAL' ? 'HITL' : st}
                  </button>
                ))}
              </div>
            </div>

            <div ref={queueRef} className="divide-y divide-white/[0.07]">
              {filteredIncidents.length === 0 ? (
                <div className="p-6 text-center">
                  <p className="text-sm font-medium text-white">No incidents yet</p>
                  <p className="mt-1 text-xs text-[#939bb0]">
                    Click any scenario button above to trigger a signed webhook and stream the agent trace.
                  </p>
                </div>
              ) : (
                filteredIncidents.map((inc) => {
                  const selected = inc.id === activeIncident?.id;
                  return (
                    <button
                      key={inc.id}
                      data-flip-id={inc.id}
                      type="button"
                      onClick={() => setSelectedId(inc.id)}
                      className={`block w-full px-4 py-3.5 text-left transition-colors ${
                        selected ? 'bg-white/[0.06]' : 'hover:bg-white/[0.03]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono-tabular text-[11px] text-[#939bb0]">
                          {inc.id} · {inc.source}
                        </span>
                        <span
                          className={`rounded-full border px-2 py-0.5 font-mono-tabular text-[10px] ${
                            STATUS_STYLE[inc.status] ?? STATUS_STYLE.OPEN
                          }`}
                        >
                          {inc.status}
                        </span>
                      </div>
                      <p className="mt-1.5 text-sm font-medium text-white">{inc.title}</p>
                      {inc.injectionDetected && (
                        <span className="mt-1.5 inline-flex items-center gap-1 font-mono-tabular text-[10px] text-rose-300">
                          <ShieldAlert className="h-3 w-3" />
                          TAINTED_INPUT ({inc.injectionMatches.join(', ')})
                        </span>
                      )}
                    </button>
                  );
                })
              )}
            </div>
          </aside>

          {/* Right Canvas: Kinetic Trace Timeline + Paper Approval Sheet */}
          <section className="min-w-0 p-5 sm:p-6">
            {!activeIncident ? (
              <div className="flex min-h-[420px] flex-col items-center justify-center border border-dashed border-white/10 p-8 text-center">
                <Terminal className="h-7 w-7 text-[#4f7cff]" />
                <h3 className="mt-3 text-lg font-medium text-white">
                  Control Room Standing By
                </h3>
                <p className="mt-1.5 max-w-md text-sm text-[#939bb0]">
                  Trigger one of the 4 sandbox incidents above. Every MCP tool call, policy check,
                  and Postgres invariant assertion streams here in real time.
                </p>
              </div>
            ) : (
              <div className="space-y-6">
                {/* Active Incident Header */}
                <div className="flex flex-wrap items-start justify-between gap-4 border-b border-white/10 pb-5">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono-tabular text-xs text-[#939bb0]">
                        {activeIncident.id}
                      </span>
                      <span
                        ref={statusBadgeRef}
                        data-testid="incident-status-badge"
                        className={`rounded-full border px-2.5 py-0.5 font-mono-tabular text-[11px] font-medium ${
                          STATUS_STYLE[activeIncident.status] ?? STATUS_STYLE.OPEN
                        }`}
                      >
                        {activeIncident.status}
                      </span>
                      {activeIncident.injectionDetected && (
                        <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 font-mono-tabular text-[11px] text-rose-300">
                          <AlertOctagon className="h-3 w-3" />
                          TAINTED_INPUT
                        </span>
                      )}
                    </div>
                    <h2 className="mt-2 text-xl font-semibold tracking-tight text-white">
                      {activeIncident.title}
                    </h2>
                    <p className="mt-1 text-sm text-[#939bb0]">{activeIncident.summary}</p>
                    {activeIncident.resolutionSummary && (
                      <p className="mt-2 font-mono-tabular text-xs text-white/85">
                        Resolution: {activeIncident.resolutionSummary}
                      </p>
                    )}
                  </div>

                  {activeRun && (
                    <div className="grid grid-cols-3 gap-4 rounded-lg border border-white/10 bg-[#08090f] px-4 py-2.5 font-mono-tabular text-xs">
                      <div>
                        <span className="block text-[10px] text-[#939bb0]">Model</span>
                        <span className="text-white">{activeRun.modelProvider}</span>
                      </div>
                      <div>
                        <span className="block text-[10px] text-[#939bb0]">Tokens</span>
                        <span className="text-white">{activeRun.totalTokens}</span>
                      </div>
                      <div>
                        <span className="block text-[10px] text-[#939bb0]">Latency</span>
                        <span className="text-white">{activeRun.durationMs}ms</span>
                      </div>
                    </div>
                  )}
                </div>

                {/* Kinetic Execution Trace Spine */}
                <div>
                  <div className="mb-3 flex items-center justify-between">
                    <h3 className="font-mono-tabular text-[11px] uppercase tracking-[0.14em] text-[#939bb0]">
                      Execution &amp; Policy Trace ({displayedSteps.length} steps)
                    </h3>
                    {runningScenario && (
                      <span className="inline-flex items-center gap-1.5 font-mono-tabular text-[11px] text-[#7da2ff]">
                        <Clock className="h-3 w-3 animate-spin" />
                        SSE Streaming Live…
                      </span>
                    )}
                  </div>

                  <div ref={traceContainerRef} className="relative pl-7">
                    <svg
                      aria-hidden="true"
                      className="pointer-events-none absolute top-2 left-[10px] h-[calc(100%-16px)] w-[2px]"
                    >
                      <line
                        ref={spineRef}
                        x1="1"
                        y1="0"
                        x2="1"
                        y2="100%"
                        stroke="rgba(79, 124, 255, 0.45)"
                        strokeWidth="2"
                        strokeDasharray="400"
                      />
                    </svg>

                    <ol className="space-y-2.5">
                      {displayedSteps.map((step) => {
                        const expanded = Boolean(expandedStepIds[step.id]);
                        return (
                          <li
                            key={step.id}
                            data-trace-node
                            className="relative rounded-lg border border-white/10 bg-[#08090f] px-3.5 py-2.5"
                          >
                            <span
                              aria-hidden="true"
                              className={`absolute top-4 -left-[22px] h-2.5 w-2.5 rounded-full border border-[#08090f] ${
                                !step.passed
                                  ? 'bg-rose-500'
                                  : step.stepType === 'hitl_pause'
                                    ? 'bg-amber-400'
                                    : step.stepType === 'mcp_tool_call'
                                      ? 'bg-[#4f7cff]'
                                      : 'bg-emerald-400'
                              }`}
                            />
                            <button
                              type="button"
                              onClick={() =>
                                setExpandedStepIds((p) => ({ ...p, [step.id]: !p[step.id] }))
                              }
                              className="flex w-full items-start justify-between gap-2 text-left sm:items-center"
                            >
                              <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
                                {expanded ? (
                                  <ChevronDown className="h-3.5 w-3.5 shrink-0 text-[#939bb0]" />
                                ) : (
                                  <ChevronRight className="h-3.5 w-3.5 shrink-0 text-[#939bb0]" />
                                )}
                                <span className="font-mono-tabular text-[10px] uppercase tracking-wider text-[#939bb0]">
                                  {String(step.seq).padStart(2, '0')} · {step.stepType}
                                </span>
                                <span className="text-xs font-medium text-white">
                                  {step.title}
                                </span>
                              </div>
                              <div className="flex shrink-0 items-center gap-2 font-mono-tabular text-[11px]">
                                <span className="text-[#939bb0]">{step.latencyMs}ms</span>
                                <span
                                  className={
                                    step.passed ? 'text-emerald-400' : 'text-rose-400'
                                  }
                                >
                                  {step.passed ? 'PASS' : 'BLOCK'}
                                </span>
                              </div>
                            </button>

                            {expanded && (
                              <div className="mt-2.5 grid gap-2 border-t border-white/10 pt-2.5 font-mono-tabular text-[11px] sm:grid-cols-2">
                                <div>
                                  <span className="block text-[10px] uppercase text-[#939bb0]">
                                    Input Args
                                  </span>
                                  <pre className="mt-1 overflow-x-auto rounded bg-black/40 p-2 text-white/80">
                                    {JSON.stringify(step.inputJson ?? {}, null, 2)}
                                  </pre>
                                </div>
                                <div>
                                  <span className="block text-[10px] uppercase text-[#939bb0]">
                                    Observation
                                  </span>
                                  <pre className="mt-1 overflow-x-auto rounded bg-black/40 p-2 text-white/80">
                                    {JSON.stringify(step.outputJson ?? {}, null, 2)}
                                  </pre>
                                </div>
                              </div>
                            )}
                          </li>
                        );
                      })}
                    </ol>
                  </div>
                </div>

                {/* High-Contrast Paper Approval Sheet (Portfolio Signature Contrast) */}
                {activeApproval && (
                  <div
                    data-testid="approval-sheet"
                    className="rounded-xl border border-black/10 bg-[#f4f5f8] p-5 text-[#0b0d12]"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-black/10 pb-3.5">
                      <div>
                        <span className="font-mono-tabular text-[10px] uppercase tracking-[0.16em] text-[#4f7cff]">
                          Human-in-the-Loop Mutation Gate · {activeApproval.id}
                        </span>
                        <h3 className="mt-1 text-lg font-semibold tracking-tight">
                          Proposed Tool: <code>{activeApproval.toolName}</code>
                        </h3>
                      </div>
                      <span className="rounded-full border border-black/15 bg-white px-3 py-1 font-mono-tabular text-xs font-medium">
                        {activeApproval.status}
                      </span>
                    </div>

                    <div className="mt-4 grid gap-4 md:grid-cols-2">
                      {/* SQL Row Diff */}
                      <div className="rounded-lg border border-black/10 bg-white p-4">
                        <span className="font-mono-tabular text-[10px] uppercase tracking-[0.14em] text-[#525866]">
                          Atomic State Diff ({activeApproval.stateDiffPreview.table} ·{' '}
                          {activeApproval.stateDiffPreview.recordId})
                        </span>
                        <div className="mt-3 grid grid-cols-1 gap-3 font-mono-tabular text-xs sm:grid-cols-2">
                          <div className="min-w-0 rounded border border-black/10 bg-[#f8f9fb] p-2.5">
                            <span className="block text-[10px] uppercase text-[#525866]">
                              Before
                            </span>
                            <pre className="mt-1 whitespace-pre-wrap break-words text-[#0b0d12]">
                              {JSON.stringify(activeApproval.stateDiffPreview.before, null, 2)}
                            </pre>
                          </div>
                          <div className="min-w-0 rounded border border-emerald-600/30 bg-emerald-50 p-2.5">
                            <span className="block text-[10px] uppercase text-emerald-700">
                              Proposed After
                            </span>
                            <pre className="mt-1 whitespace-pre-wrap break-words text-emerald-950">
                              {JSON.stringify(activeApproval.stateDiffPreview.after, null, 2)}
                            </pre>
                          </div>
                        </div>
                        <p className="mt-2.5 font-mono-tabular text-[11px] text-[#525866]">
                          Post-commit Ledger Net Delta:{' '}
                          <strong className="text-emerald-700">
                            {formatDollars(activeApproval.stateDiffPreview.ledgerDeltaCents)} (Balanced)
                          </strong>
                        </p>
                      </div>

                      {/* Deterministic Policy Checks */}
                      <div className="rounded-lg border border-black/10 bg-white p-4">
                        <span className="font-mono-tabular text-[10px] uppercase tracking-[0.14em] text-[#525866]">
                          Deterministic Policy Checks ({activeApproval.policyReport.code})
                        </span>
                        <ul className="mt-3 space-y-2">
                          {activeApproval.policyReport.checks.map((chk) => (
                            <li
                              key={chk.name}
                              className="flex items-start gap-2 font-mono-tabular text-xs"
                            >
                              {chk.passed ? (
                                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
                              ) : (
                                <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-600" />
                              )}
                              <div>
                                <span className="font-medium text-[#0b0d12]">{chk.name}</span>
                                <span className="block text-[11px] text-[#525866]">
                                  {chk.detail}
                                </span>
                              </div>
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>

                    {activeApproval.status === 'PENDING' ? (
                      <div className="mt-4 flex flex-wrap items-end justify-between gap-3 border-t border-black/10 pt-4">
                        {activeApproval.toolName === 'propose_bounded_refund' ? (
                          <label className="block font-mono-tabular text-xs text-[#525866]">
                            <span className="block text-[10px] uppercase tracking-wider">
                              Bounded Refund Override (USD)
                            </span>
                            <input
                              type="number"
                              step="0.01"
                              min="0.01"
                              value={editedAmountDollars}
                              onChange={(e) => setEditedAmountDollars(e.target.value)}
                              className="mt-1 w-40 rounded-lg border border-black/20 bg-white px-3 py-1.5 text-sm text-[#0b0d12] outline-none focus:border-[#4f7cff]"
                            />
                          </label>
                        ) : (
                          <div className="flex items-center gap-2 font-mono-tabular text-xs text-[#525866]">
                            <Cpu className="h-4 w-4 text-[#4f7cff]" />
                            <span>Executes inside ACID Postgres transaction + invariant check</span>
                          </div>
                        )}

                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            disabled={deciding}
                            onClick={() => handleDecision('reject')}
                            className="rounded-full border border-black/20 bg-white px-4 py-2 text-xs font-medium text-[#0b0d12] transition-colors hover:bg-black/5 disabled:opacity-50"
                          >
                            Reject
                          </button>
                          <button
                            type="button"
                            disabled={deciding}
                            data-testid="approve-execute-btn"
                            onClick={() => handleDecision('approve')}
                            className="inline-flex items-center gap-1.5 rounded-full bg-[#0b0d12] px-5 py-2 text-xs font-medium text-white transition-colors hover:bg-[#1e2433] disabled:opacity-50"
                          >
                            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                            <span>{deciding ? 'Executing Tx…' : 'Approve & Execute'}</span>
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="mt-4 flex items-center justify-between border-t border-black/10 pt-3 font-mono-tabular text-xs text-[#525866]">
                        <span>
                          Decision: <strong>{activeApproval.status}</strong> by{' '}
                          {activeApproval.decidedBy} — {activeApproval.decisionReason}
                        </span>
                        <Link
                          href="/store"
                          className="font-medium text-[#4f7cff] hover:underline"
                        >
                          Verify in SQL Store →
                        </Link>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </section>
        </div>
      </main>
    </div>
  );
}
