import Link from 'next/link';
import { notFound } from 'next/navigation';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ExternalLink,
  FileCode2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { getDb, getPublicReportBySlug } from '@relayops/core';
import { AuditCoverageMatrix } from '@/components/AuditCoverageMatrix';
import { CopyPromptButton } from '@/components/CopyPromptButton';
import { DiffLines } from '@/components/DiffLines';
import { TopBar } from '@/components/TopBar';

export const dynamic = 'force-dynamic';

const SEVERITY_ORDER: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

function severityBadge(severity: string) {
  switch (severity) {
    case 'CRITICAL':
      return 'border-rose-500/40 bg-rose-500/10 text-rose-700';
    case 'HIGH':
      return 'border-orange-500/40 bg-orange-500/10 text-orange-700';
    case 'MEDIUM':
      return 'border-amber-500/40 bg-amber-500/10 text-amber-800';
    case 'LOW':
      return 'border-sky-500/35 bg-sky-500/10 text-sky-700';
    default:
      return 'border-[#0b0d12]/15 bg-[#0b0d12]/5 text-[#495164]';
  }
}

function gradeTone(grade: string) {
  if (grade === 'A') return 'border-emerald-500/40 bg-emerald-50 text-emerald-800';
  if (grade === 'B') return 'border-sky-500/40 bg-sky-50 text-sky-800';
  if (grade === 'C') return 'border-amber-500/40 bg-amber-50 text-amber-800';
  return 'border-rose-500/40 bg-rose-50 text-rose-800';
}

export default async function PublicReportPage({
  params,
}: {
  params: Promise<{ slug: string }>;
}) {
  const { slug } = await params;
  const { db } = await getDb();
  const report = await getPublicReportBySlug(db, slug);

  if (!report) {
    notFound();
  }

  const { scan, findings, patch } = report;
  const sortedFindings = [...findings].sort(
    (a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9),
  );
  const criticalCount = sortedFindings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = sortedFindings.filter((f) => f.severity === 'HIGH').length;
  const meta = (scan.metadataJson ?? {}) as {
    bundleCount?: number;
    astScannedFiles?: number;
    supplyCheckedCount?: number;
  };

  return (
    <div className="min-h-screen bg-[#08090f] bg-coord-grid">
      <TopBar />

      <main
        data-testid="public-report-page"
        className="mx-auto max-w-[1160px] space-y-6 px-4 py-8 sm:px-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Link
            href="/"
            className="inline-flex items-center gap-1.5 rounded-full border border-white/15 bg-white/[0.04] px-3 py-1.5 font-mono-tabular text-[11px] text-[#cbd5e1] transition-colors hover:border-white/30 hover:text-white"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>Back to Audit Room</span>
          </Link>

          <div className="flex flex-wrap items-center gap-2 font-mono-tabular text-[11px] text-[#939bb0]">
            <span>REPORT SLUG</span>
            <span className="rounded-full border border-white/15 bg-[#0d1018] px-2.5 py-0.5 text-white">
              {scan.reportSlug}
            </span>
            <span className="text-white/25">|</span>
            <span>{new Date(scan.createdAt).toLocaleString()}</span>
          </div>
        </div>

        {/* Paper Dossier Header Card */}
        <section className="rounded-2xl border border-white/15 bg-[#f4f5f8] p-6 text-[#0b0d12] shadow-2xl sm:p-8">
          <div className="flex flex-wrap items-start justify-between gap-6 border-b border-[#0b0d12]/10 pb-6">
            <div className="space-y-2">
              <div className="inline-flex items-center gap-1.5 rounded-full border border-[#0b0d12]/15 bg-white px-2.5 py-1 font-mono-tabular text-[10px] uppercase tracking-[0.14em] text-[#495164]">
                <ShieldCheck className="h-3.5 w-3.5 text-[#4f7cff]" />
                <span>RelayOps Public Security &amp; Supply-Chain Report</span>
              </div>

              <h1 className="text-2xl font-semibold tracking-tight text-[#0b0d12] sm:text-3xl">
                {scan.targetUrl ??
                  (scan.repoOwner && scan.repoName
                    ? `${scan.repoOwner}/${scan.repoName}`
                    : 'Audited Target')}
              </h1>

              <div className="flex flex-wrap items-center gap-3 font-mono-tabular text-xs text-[#495164]">
                {scan.targetUrl && <span>URL: {scan.targetUrl}</span>}
                {scan.repoOwner && scan.repoName && (
                  <span>
                    Repo: {scan.repoOwner}/{scan.repoName}
                    {scan.headSha ? ` @ ${scan.headSha.slice(0, 7)}` : ''}
                  </span>
                )}
                <span>
                  Mode: {scan.llmUsed ? 'AI Executive Summary Enabled' : '100% Zero-Key Deterministic'}
                </span>
              </div>
            </div>

            <div className="flex items-center gap-3">
              <div
                data-testid="public-report-score"
                className={`rounded-2xl border px-5 py-3 text-center font-mono-tabular ${
                  scan.status === 'FAILED'
                    ? 'border-rose-500/40 bg-rose-50 text-rose-800'
                    : gradeTone(scan.grade)
                }`}
              >
                <span className="block text-[10px] uppercase tracking-wider opacity-75">
                  {scan.status === 'FAILED' ? 'Scan Status' : 'Security Score'}
                </span>
                {scan.status === 'FAILED' ? (
                  <span className="mt-1 block text-2xl font-bold leading-none">HALTED</span>
                ) : (
                  <>
                    <span className="mt-0.5 block text-3xl font-bold leading-none">
                      {scan.score}
                      <span className="text-base font-medium opacity-70">/100</span>
                    </span>
                    <span className="mt-1 inline-block text-xs font-semibold">
                      Grade {scan.grade}
                    </span>
                  </>
                )}
              </div>
            </div>
          </div>

          <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-xl border border-[#0b0d12]/10 bg-white p-3.5 font-mono-tabular">
              <span className="block text-[10px] uppercase text-[#495164]">Total Findings</span>
              <span className="mt-1 block text-xl font-semibold">{sortedFindings.length}</span>
            </div>
            <div className="rounded-xl border border-[#0b0d12]/10 bg-white p-3.5 font-mono-tabular">
              <span className="block text-[10px] uppercase text-[#495164]">Critical / High</span>
              <span
                className={`mt-1 block text-xl font-semibold ${
                  criticalCount + highCount > 0 ? 'text-rose-700' : 'text-emerald-700'
                }`}
              >
                {criticalCount} / {highCount}
              </span>
            </div>
            <div className="rounded-xl border border-[#0b0d12]/10 bg-white p-3.5 font-mono-tabular">
              <span className="block text-[10px] uppercase text-[#495164]">Chunks / AST Files</span>
              <span className="mt-1 block text-xl font-semibold">
                {meta.bundleCount ?? 0} / {meta.astScannedFiles ?? 0}
              </span>
            </div>
            <div className="rounded-xl border border-[#0b0d12]/10 bg-white p-3.5 font-mono-tabular">
              <span className="block text-[10px] uppercase text-[#495164]">npm Deps Checked</span>
              <span className="mt-1 block text-xl font-semibold">{meta.supplyCheckedCount ?? 0}</span>
            </div>
          </div>

          <AuditCoverageMatrix
            status={scan.status}
            metadataJson={scan.metadataJson as Record<string, unknown>}
          />

          {scan.aiSummary && (
            <div className="mt-5 rounded-xl border border-[#4f7cff]/25 bg-white p-4">
              <div className="flex items-center gap-1.5 font-mono-tabular text-[11px] uppercase tracking-wider text-[#4f7cff]">
                <Sparkles className="h-3.5 w-3.5" />
                <span>Executive Summary</span>
              </div>
              <p className="mt-1.5 text-sm leading-relaxed text-[#1f2430]">{scan.aiSummary}</p>
            </div>
          )}

          {scan.ideFixPrompt && (
            <div className="mt-5 rounded-xl border border-[#0b0d12]/12 bg-white p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <span className="block font-mono-tabular text-[10px] uppercase tracking-wider text-[#495164]">
                    Tailored Remediation Prompt
                  </span>
                  <h2 className="text-sm font-semibold text-[#0b0d12]">
                    Paste into Cursor, Claude Code, or Antigravity to fix verified findings
                  </h2>
                </div>
                <CopyPromptButton text={scan.ideFixPrompt} variant="light" />
              </div>
              <pre className="mt-3 max-h-48 overflow-auto rounded-lg border border-[#0b0d12]/10 bg-[#08090f] p-3 font-mono-tabular text-[11px] leading-relaxed text-[#cbd5e1] whitespace-pre-wrap">
                {scan.ideFixPrompt}
              </pre>
            </div>
          )}
        </section>

        {/* Findings Dossier */}
        <section className="rounded-2xl border border-white/15 bg-[#f4f5f8] p-6 text-[#0b0d12] sm:p-8">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#0b0d12]/10 pb-4">
            <h2 className="flex items-center gap-2 text-lg font-semibold">
              <ShieldAlert className="h-5 w-5 text-[#4f7cff]" />
              <span>Evidence-Backed Findings ({sortedFindings.length})</span>
            </h2>
            <span className="font-mono-tabular text-xs text-[#495164]">
              All matched secrets are redacted before persistence
            </span>
          </div>

          {scan.status === 'FAILED' ? (
            <div className="mt-5 rounded-xl border border-rose-500/30 bg-rose-50 p-5 text-sm text-rose-900">
              Audit scan halted before finishing all checks. See the error banner above for details.
            </div>
          ) : sortedFindings.length === 0 ? (
            <div className="mt-5 flex items-center gap-3 rounded-xl border border-emerald-500/30 bg-emerald-50 p-5 text-emerald-900">
              <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-600" />
              <div>
                <p className="text-sm font-semibold">Clean Verification — 0 Findings Reported</p>
                <p className="text-xs text-emerald-800/80">
                  No leaked server secrets, slopsquatted npm packages, unpatched CVEs, or unsafe AST
                  patterns were found across scanned bundles and source files.
                </p>
              </div>
            </div>
          ) : (
            <div className="mt-5 space-y-4">
              {sortedFindings.map((f) => (
                <article
                  key={f.id}
                  data-testid={`finding-card-${f.severity.toLowerCase()}`}
                  className="rounded-xl border border-[#0b0d12]/12 bg-white p-5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded-full border px-2.5 py-0.5 font-mono-tabular text-[10px] font-semibold uppercase ${severityBadge(f.severity)}`}
                      >
                        {f.severity}
                      </span>
                      <span className="rounded-full border border-[#0b0d12]/10 bg-[#f4f5f8] px-2.5 py-0.5 font-mono-tabular text-[10px] uppercase text-[#495164]">
                        {f.category}
                      </span>
                      {f.cveId && (
                        <span className="rounded-full border border-rose-500/30 bg-rose-50 px-2 py-0.5 font-mono-tabular text-[10px] font-medium text-rose-700">
                          {f.cveId}
                        </span>
                      )}
                      {f.packageName && (
                        <span className="font-mono-tabular text-[11px] text-[#495164]">
                          pkg: {f.packageName}
                        </span>
                      )}
                      <span className="font-mono-tabular text-[11px] text-[#495164]">
                        -{f.deductionPoints} pts
                      </span>
                    </div>

                    {f.filePath && (
                      <span className="font-mono-tabular text-[11px] text-[#495164]">
                        {f.filePath}
                        {f.lineNumber ? `:${f.lineNumber}` : ''}
                      </span>
                    )}
                  </div>

                  <h3 className="mt-2.5 text-base font-semibold text-[#0b0d12]">{f.title}</h3>

                  <div className="mt-2 rounded-lg border border-[#0b0d12]/10 bg-[#0d1018] px-3 py-2 font-mono-tabular text-xs text-[#e2e8f0] break-all">
                    {f.evidence}
                  </div>

                  <div className="mt-3 flex items-start gap-2 text-xs text-[#313847]">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#4f7cff]" />
                    <p>{f.fixGuidance}</p>
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>

        {/* Verified Code Patch Preview */}
        {patch && (
          <section className="rounded-2xl border border-white/15 bg-[#f4f5f8] p-6 text-[#0b0d12] sm:p-8">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#0b0d12]/10 pb-4">
              <div className="flex items-center gap-2">
                <FileCode2 className="h-5 w-5 text-[#4f7cff]" />
                <div>
                  <h2 className="text-lg font-semibold">Verified Remediation Patch</h2>
                  <p className="font-mono-tabular text-xs text-[#495164]">
                    {patch.filePath} · +{patch.linesAdded} / -{patch.linesRemoved} · AST Verified:{' '}
                    {patch.astVerified ? 'YES' : 'NO'} · Status: {patch.status}
                  </p>
                </div>
              </div>

              {patch.prUrl && (
                <a
                  href={patch.prUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-full bg-[#0b0d12] px-4 py-2 font-mono-tabular text-xs font-medium text-white hover:bg-[#1b202c]"
                >
                  <span>GitHub PR #{patch.prNumber ?? ''}</span>
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              )}
            </div>

            <div className="mt-4">
              <DiffLines unifiedDiff={patch.unifiedDiff} />
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
