'use client';

import { useEffect, useRef, useState } from 'react';
import {
  AlertOctagon,
  ArrowUpRight,
  GitBranch,
  Globe,
  Play,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { attachMagnetic } from '@/lib/gsap';

export type AuditSnapshotKey =
  | 'leaked_bundle_saas'
  | 'vulnerable_slopsquat_repo'
  | 'clean_hardened_app';

export interface SnapshotSpec {
  key: AuditSnapshotKey;
  index: string;
  label: string;
  subtitle: string;
  expectation: string;
  accent: string;
}

export const AUDIT_SNAPSHOTS: SnapshotSpec[] = [
  {
    key: 'leaked_bundle_saas',
    index: '01',
    label: 'Leaked Key SaaS',
    subtitle: 'Client JS sk-proj + /.env + CORS reflection',
    expectation: 'Score < 65 · Header .patch',
    accent: 'bg-rose-500',
  },
  {
    key: 'vulnerable_slopsquat_repo',
    index: '02',
    label: 'Slopsquat & CVE Repo',
    subtitle: '404 npm pkg + lodash CVE + PR_target',
    expectation: 'CRITICAL Supply Chain',
    accent: 'bg-amber-400',
  },
  {
    key: 'clean_hardened_app',
    index: '03',
    label: 'Hardened Production',
    subtitle: 'Strict headers + signed webhook + clean OSV',
    expectation: 'Grade A · Zero Criticals',
    accent: 'bg-emerald-400',
  },
];

function SnapshotIcon({ k }: { k: AuditSnapshotKey }) {
  if (k === 'leaked_bundle_saas') return <AlertOctagon className="h-4 w-4 text-rose-400" />;
  if (k === 'vulnerable_slopsquat_repo') return <ShieldAlert className="h-4 w-4 text-amber-400" />;
  return <ShieldCheck className="h-4 w-4 text-emerald-400" />;
}

export function AuditRail({
  running,
  runningSnapshot,
  errorMsg,
  onRunTarget,
  onRunSnapshot,
}: {
  running: boolean;
  runningSnapshot: string | null;
  errorMsg: string | null;
  onRunTarget: (params: { targetUrl?: string; repoOrUrl?: string; githubToken?: string }) => void;
  onRunSnapshot: (key: AuditSnapshotKey) => void;
}) {
  const [targetUrl, setTargetUrl] = useState('');
  const [repoOrUrl, setRepoOrUrl] = useState('');
  const [showToken, setShowToken] = useState(false);
  const [githubToken, setGithubToken] = useState('');
  const cardRefs = useRef<Array<HTMLButtonElement | null>>([]);

  useEffect(() => {
    const cleanups = cardRefs.current
      .filter((el): el is HTMLButtonElement => Boolean(el))
      .map((el) => attachMagnetic(el, 0.1));
    return () => {
      for (const fn of cleanups) fn();
    };
  }, []);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (running) return;
    const u = targetUrl.trim();
    const r = repoOrUrl.trim();
    const tok = githubToken.trim();
    if (!u && !r) return;
    onRunTarget({
      ...(u ? { targetUrl: u } : {}),
      ...(r ? { repoOrUrl: r } : {}),
      ...(tok ? { githubToken: tok } : {}),
    });
  };

  return (
    <section aria-label="Zero-Key Audit Target Runner" className="border-b border-white/10 bg-[#08090f]/95">
      <div className="mx-auto max-w-[1440px] space-y-4 px-4 py-5 sm:px-6">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <span className="font-mono-tabular text-[11px] uppercase tracking-[0.16em] text-[#4f7cff]">
              00 · Live Black-Box &amp; Supply-Chain Scanner
            </span>
            <span className="text-xs text-[#939bb0]">
              Runs 100% deterministically with zero LLM keys · probes live bundles, npm, OSV.dev &amp; TypeScript AST
            </span>
          </div>
          <span className="font-mono-tabular text-[11px] text-[#939bb0]">
            SSRF CIDR Guard · No Login Needed
          </span>
        </div>

        <form
          onSubmit={handleSubmit}
          className="grid gap-2.5 rounded-xl border border-white/12 bg-[#0d1018] p-3 lg:grid-cols-[1.1fr_1fr_auto]"
        >
          <label className="flex items-center gap-2.5 rounded-lg border border-white/10 bg-[#08090f] px-3 py-2 focus-within:border-[#4f7cff]">
            <Globe className="h-4 w-4 shrink-0 text-[#4f7cff]" />
            <input
              type="text"
              aria-label="Live Deployment URL"
              data-testid="target-url-input"
              placeholder="Live site URL (e.g. https://myapp.vercel.app)"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              className="w-full bg-transparent font-mono-tabular text-xs text-white placeholder:text-[#667085] outline-none"
            />
          </label>

          <label className="flex items-center gap-2.5 rounded-lg border border-white/10 bg-[#08090f] px-3 py-2 focus-within:border-[#4f7cff]">
            <GitBranch className="h-4 w-4 shrink-0 text-[#939bb0]" />
            <input
              type="text"
              aria-label="GitHub Repo URL"
              data-testid="repo-url-input"
              placeholder="Optional GitHub repo (owner/repo or URL)"
              value={repoOrUrl}
              onChange={(e) => setRepoOrUrl(e.target.value)}
              className="w-full bg-transparent font-mono-tabular text-xs text-white placeholder:text-[#667085] outline-none"
            />
          </label>

          <button
            type="submit"
            data-testid="run-audit-btn"
            disabled={running || (!targetUrl.trim() && !repoOrUrl.trim())}
            className="inline-flex items-center justify-center gap-2 rounded-lg bg-[#f4f5f8] px-4 py-2 font-mono-tabular text-xs font-semibold text-[#0b0d12] transition-colors hover:bg-white disabled:cursor-not-allowed disabled:opacity-45"
          >
            <Play className="h-3.5 w-3.5" />
            <span>{running && !runningSnapshot ? 'Auditing…' : 'Run Live Audit'}</span>
          </button>

          <div className="flex flex-wrap items-center justify-between gap-2 lg:col-span-3">
            <button
              type="button"
              onClick={() => setShowToken((v) => !v)}
              className="font-mono-tabular text-[11px] text-[#939bb0] underline-offset-4 hover:text-white hover:underline"
            >
              {showToken
                ? 'Hide Private Repo Token'
                : '+ Private Repo Token (Optional · in-memory only, never stored)'}
            </button>
            {showToken && (
              <input
                type="password"
                aria-label="Optional Read-Only GitHub Token"
                data-testid="repo-token-input"
                placeholder="Paste read-only GitHub PAT to audit private repos (never saved to DB)"
                value={githubToken}
                onChange={(e) => setGithubToken(e.target.value)}
                className="w-full rounded-lg border border-white/10 bg-[#08090f] px-3 py-1.5 font-mono-tabular text-xs text-white placeholder:text-[#667085] outline-none focus:border-[#4f7cff] sm:max-w-md"
              />
            )}
          </div>
        </form>

        {errorMsg && (
          <div
            role="alert"
            data-testid="audit-error-banner"
            className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 font-mono-tabular text-xs text-rose-200"
          >
            {errorMsg}
          </div>
        )}

        <div className="grid grid-cols-1 gap-px overflow-hidden rounded-xl border border-white/10 bg-white/10 md:grid-cols-3">
          {AUDIT_SNAPSHOTS.map((s, idx) => {
            const active = runningSnapshot === s.key;
            return (
              <button
                key={s.key}
                ref={(el) => {
                  cardRefs.current[idx] = el;
                }}
                type="button"
                data-testid={`snapshot-${s.key}`}
                disabled={running}
                onClick={() => onRunSnapshot(s.key)}
                className="group flex flex-col justify-between gap-2.5 bg-[#0d1018] p-3.5 text-left transition-colors hover:bg-[#131722] disabled:opacity-55"
              >
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-2 font-mono-tabular text-[11px] text-[#939bb0]">
                    <span className={`h-1.5 w-1.5 rounded-full ${s.accent}`} />
                    PRESET {s.index}
                  </span>
                  <SnapshotIcon k={s.key} />
                </div>

                <div>
                  <div className="flex items-center justify-between gap-1">
                    <span className="text-sm font-medium text-white group-hover:text-[#b9c8ff]">
                      {s.label}
                    </span>
                    <ArrowUpRight className="h-3.5 w-3.5 text-[#939bb0] opacity-0 transition-opacity group-hover:opacity-100" />
                  </div>
                  <p className="mt-0.5 text-xs text-[#939bb0]">{s.subtitle}</p>
                </div>

                <div className="flex items-center justify-between border-t border-white/[0.06] pt-2 font-mono-tabular text-[10px] uppercase tracking-[0.12em]">
                  <span className="text-white/70">{s.expectation}</span>
                  <span className="text-[#4f7cff]">{active ? 'Streaming…' : 'Instant →'}</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>
    </section>
  );
}
