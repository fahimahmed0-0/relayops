'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  CheckCircle2,
  Download,
  ExternalLink,
  FileCode2,
  FileText,
  Lock,
  ShieldAlert,
} from 'lucide-react';
import { DiffLines } from '@/components/DiffLines';
import { TopBar } from '@/components/TopBar';

interface ScanItem {
  id: string;
  incidentId: string;
  reportSlug: string;
  targetUrl: string | null;
  repoOwner: string | null;
  repoName: string | null;
  headSha: string | null;
  score: number;
  grade: string;
  status: string;
  llmUsed: string | null;
  createdAt: string;
}

interface FindingItem {
  id: string;
  scanId: string;
  severity: string;
  category: string;
  title: string;
}

interface PatchItem {
  id: string;
  incidentId: string;
  targetBranch: string;
  filePath: string;
  unifiedDiff: string;
  linesAdded: number;
  linesRemoved: number;
  astVerified: boolean;
  status: string;
  prNumber: number | null;
  prUrl: string | null;
  createdAt: string;
}

interface AuditLogItem {
  id: string;
  incidentId: string | null;
  actor: string;
  action: string;
  detailJson?: Record<string, unknown>;
  createdAt: string;
}

interface LedgerPayload {
  workspaceId: string;
  engine: string;
  llmProvider: string;
  scans: ScanItem[];
  findings: FindingItem[];
  patches: PatchItem[];
  auditLogs: AuditLogItem[];
}

export default function ScanLedgerPage() {
  const [data, setData] = useState<LedgerPayload | null>(null);
  const [expandedPatchId, setExpandedPatchId] = useState<string | null>(null);
  const [resetting, setResetting] = useState(false);

  const loadLedger = useCallback(async () => {
    const res = await fetch('/api/incidents', { cache: 'no-store' });
    if (res.ok) {
      setData((await res.json()) as LedgerPayload);
    }
  }, []);

  useEffect(() => {
    void loadLedger();
  }, [loadLedger]);

  const handleReset = async () => {
    setResetting(true);
    try {
      await fetch('/api/sandbox/reset', { method: 'POST' });
      await loadLedger();
    } finally {
      setResetting(false);
    }
  };

  const scans = data?.scans ?? [];
  const findings = data?.findings ?? [];
  const patches = data?.patches ?? [];
  const logs = data?.auditLogs ?? [];
  const criticalHighCount = findings.filter(
    (f) => f.severity === 'CRITICAL' || f.severity === 'HIGH',
  ).length;

  return (
    <div className="min-h-screen bg-[#08090f] bg-coord-grid">
      <TopBar
        workspaceId={data?.workspaceId}
        dbEngine={data?.engine}
        llmProvider={data?.llmProvider}
        onResetSandbox={handleReset}
        resetting={resetting}
      />

      <main
        data-testid="runs-ledger-page"
        className="mx-auto max-w-[1440px] space-y-6 px-4 py-8 sm:px-6"
      >
        <div className="flex flex-wrap items-end justify-between gap-4 border-b border-white/10 pb-5">
          <div>
            <p className="font-mono-tabular text-[11px] uppercase tracking-[0.16em] text-[#4f7cff]">
              02 · Scan Ledger &amp; Patch Registry
            </p>
            <h1 className="mt-1.5 text-3xl font-semibold tracking-tight text-white">
              Workspace{' '}
              <span className="font-serif-editorial font-normal italic text-[#b9c8ff]">
                audit
              </span>{' '}
              history
            </h1>
          </div>

          <Link
            href="/"
            className="rounded-full bg-[#f4f5f8] px-4 py-2 font-mono-tabular text-xs font-medium text-[#0b0d12] hover:bg-white"
          >
            + New Audit Scan
          </Link>
        </div>

        {/* Summary KPI Strip */}
        <div className="grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-white/10 bg-white/10 lg:grid-cols-4">
          <div className="bg-[#0d1018] p-5 font-mono-tabular">
            <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
              Workspace Scans
            </span>
            <span className="mt-1 block text-3xl font-semibold text-white">{scans.length}</span>
            <span className="mt-1 block text-xs text-[#939bb0]">Scoped to session cookie</span>
          </div>
          <div className="bg-[#0d1018] p-5 font-mono-tabular">
            <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
              Critical / High Findings
            </span>
            <span
              className={`mt-1 block text-3xl font-semibold ${
                criticalHighCount > 0 ? 'text-rose-300' : 'text-emerald-300'
              }`}
            >
              {criticalHighCount}
            </span>
            <span className="mt-1 block text-xs text-[#939bb0]">
              {findings.length} total reported
            </span>
          </div>
          <div className="bg-[#0d1018] p-5 font-mono-tabular">
            <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
              AST-Verified Patches
            </span>
            <span className="mt-1 block text-3xl font-semibold text-white">{patches.length}</span>
            <span className="mt-1 block text-xs text-[#939bb0]">Downloadable or PR-ready</span>
          </div>
          <div className="bg-[#0d1018] p-5 font-mono-tabular">
            <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
              Audit Events
            </span>
            <span className="mt-1 block text-3xl font-semibold text-white">{logs.length}</span>
            <span className="mt-1 block text-xs text-emerald-300">Append-only SQL ledger</span>
          </div>
        </div>

        {/* Scans Table */}
        <section className="overflow-hidden rounded-2xl border border-white/15 bg-[#f4f5f8] text-[#0b0d12]">
          <div className="flex items-center justify-between border-b border-[#0b0d12]/10 px-6 py-4">
            <h2 className="flex items-center gap-2 text-base font-semibold">
              <FileText className="h-4 w-4 text-[#4f7cff]" />
              <span>Executed Security Scans</span>
            </h2>
            <span className="font-mono-tabular text-xs text-[#495164]">{scans.length} rows</span>
          </div>

          {scans.length === 0 ? (
            <div className="p-8 text-center font-mono-tabular text-xs text-[#495164]">
              No scans recorded in this workspace yet. Run a live URL audit or snapshot preset from
              the Audit Room.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono-tabular text-xs">
                <thead className="border-b border-[#0b0d12]/10 bg-white/70 text-[10px] uppercase text-[#495164]">
                  <tr>
                    <th className="px-5 py-3">Target</th>
                    <th className="px-5 py-3">Score / Grade</th>
                    <th className="px-5 py-3">Findings</th>
                    <th className="px-5 py-3">Status</th>
                    <th className="px-5 py-3">Created</th>
                    <th className="px-5 py-3 text-right">Shareable Report</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#0b0d12]/10 bg-white">
                  {scans.map((scan) => {
                    const scanFindings = findings.filter((f) => f.scanId === scan.id);
                    return (
                      <tr key={scan.id} className="hover:bg-[#f4f5f8]/70">
                        <td className="px-5 py-3.5 font-sans text-sm font-medium text-[#0b0d12]">
                          <div>{scan.targetUrl ?? `${scan.repoOwner}/${scan.repoName}`}</div>
                          {scan.targetUrl && scan.repoOwner && scan.repoName && (
                            <div className="font-mono-tabular text-[11px] text-[#495164]">
                              {scan.repoOwner}/{scan.repoName}
                            </div>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-5 py-3.5 font-semibold">
                          {scan.status === 'FAILED' ? (
                            <span className="inline-block rounded-full bg-rose-100 px-2.5 py-0.5 text-[11px] text-rose-800">
                              HALTED
                            </span>
                          ) : (
                            <span
                              className={`inline-block rounded-full px-2.5 py-0.5 text-[11px] ${
                                scan.score >= 85
                                  ? 'bg-emerald-100 text-emerald-800'
                                  : scan.score >= 65
                                    ? 'bg-amber-100 text-amber-800'
                                    : 'bg-rose-100 text-rose-800'
                              }`}
                            >
                              {scan.score}/100 · {scan.grade}
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-5 py-3.5 text-[#495164]">
                          {scan.status === 'FAILED' ? (
                            <span className="inline-flex items-center gap-1 text-rose-700">
                              <ShieldAlert className="h-3.5 w-3.5" /> Halted
                            </span>
                          ) : scanFindings.length === 0 ? (
                            <span className="inline-flex items-center gap-1 text-emerald-700">
                              <CheckCircle2 className="h-3.5 w-3.5" /> Clean
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-rose-700">
                              <ShieldAlert className="h-3.5 w-3.5" /> {scanFindings.length}
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-5 py-3.5 text-[#0b0d12]">{scan.status}</td>
                        <td className="whitespace-nowrap px-5 py-3.5 text-[#495164]">
                          {new Date(scan.createdAt).toLocaleTimeString()}
                        </td>
                        <td className="whitespace-nowrap px-5 py-3.5 text-right">
                          <Link
                            href={`/report/${scan.reportSlug}`}
                            data-testid="ledger-report-link"
                            className="inline-flex items-center gap-1 rounded-lg border border-[#0b0d12]/15 bg-[#f4f5f8] px-3 py-1.5 text-[11px] font-medium text-[#0b0d12] hover:bg-[#ebedf2]"
                          >
                            <span>/report/{scan.reportSlug}</span>
                            <ExternalLink className="h-3 w-3" />
                          </Link>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Code Patches */}
        <section className="overflow-hidden rounded-2xl border border-white/10 bg-[#0d1018] text-white">
          <div className="flex items-center justify-between border-b border-white/10 px-6 py-4">
            <h2 className="flex items-center gap-2 text-base font-semibold">
              <FileCode2 className="h-4 w-4 text-[#4f7cff]" />
              <span>Generated Code Patches &amp; GitHub PRs</span>
            </h2>
            <span className="font-mono-tabular text-xs text-[#939bb0]">{patches.length} patch(es)</span>
          </div>

          {patches.length === 0 ? (
            <div className="p-6 font-mono-tabular text-xs text-[#939bb0]">
              No code patches proposed yet. Vulnerable findings automatically generate an
              AST-verified unified diff for HITL approval.
            </div>
          ) : (
            <div className="divide-y divide-white/10">
              {patches.map((patch) => {
                const expanded = expandedPatchId === patch.id;
                return (
                  <div key={patch.id} className="space-y-3 p-5">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="font-mono-tabular text-xs">
                        <span className="font-semibold text-white">{patch.filePath}</span>
                        <span className="ml-2 text-emerald-300">+{patch.linesAdded}</span>
                        <span className="ml-1 text-rose-300">-{patch.linesRemoved}</span>
                        <span className="ml-3 rounded-full border border-white/15 px-2 py-0.5 text-[10px] text-[#cbd5e1]">
                          {patch.status}
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setExpandedPatchId(expanded ? null : patch.id)}
                          className="rounded-lg border border-white/15 px-3 py-1 font-mono-tabular text-[11px] text-[#cbd5e1] hover:text-white"
                        >
                          {expanded ? 'Hide Diff' : 'Inspect Diff'}
                        </button>
                        <a
                          href={`/api/patches/${patch.id}/download`}
                          className="inline-flex items-center gap-1 rounded-lg bg-[#f4f5f8] px-3 py-1 font-mono-tabular text-[11px] font-medium text-[#0b0d12] hover:bg-white"
                        >
                          <Download className="h-3 w-3" />
                          <span>.patch</span>
                        </a>
                        {patch.prUrl && (
                          <a
                            href={patch.prUrl}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1 font-mono-tabular text-[11px] text-emerald-200"
                          >
                            <span>PR #{patch.prNumber ?? ''}</span>
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        )}
                      </div>
                    </div>

                    {expanded && <DiffLines unifiedDiff={patch.unifiedDiff} />}
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* Audit Trail */}
        <section className="overflow-hidden rounded-2xl border border-white/10 bg-[#0d1018] text-white">
          <div className="flex items-center justify-between border-b border-white/10 px-6 py-4">
            <h2 className="flex items-center gap-2 text-base font-semibold">
              <Lock className="h-4 w-4 text-emerald-400" />
              <span>Immutable Audit Event Ledger</span>
            </h2>
            <span className="font-mono-tabular text-xs text-[#939bb0]">Latest {logs.length}</span>
          </div>

          <div className="divide-y divide-white/[0.06] font-mono-tabular text-xs">
            {logs.length === 0 ? (
              <div className="p-6 text-[#939bb0]">No audit log events recorded yet.</div>
            ) : (
              logs.slice(0, 15).map((entry) => (
                <div
                  key={entry.id}
                  className="flex flex-wrap items-center justify-between gap-2 px-6 py-3"
                >
                  <div className="flex flex-wrap items-center gap-3">
                    <span className="text-[#4f7cff]">{entry.action}</span>
                    <span className="text-[#939bb0]">by {entry.actor}</span>
                  </div>
                  <div className="flex items-center gap-3 text-[#939bb0]">
                    <span>{entry.id}</span>
                    <span>{new Date(entry.createdAt).toLocaleTimeString()}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
      </main>
    </div>
  );
}
