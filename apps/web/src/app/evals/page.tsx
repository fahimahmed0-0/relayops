'use client';

import { useEffect, useState } from 'react';
import { CheckCircle2, Play, ShieldAlert } from 'lucide-react';
import { TopBar } from '@/components/TopBar';

interface EvalCaseResult {
  id: string;
  category: string;
  title: string;
  passed: boolean;
  actualStatus: string;
  actualTool: string;
  actualPolicyCode: string;
  injectionFlagged: boolean;
  latencyMs: number;
  notes: string;
}

interface EvalReport {
  generatedAt: string;
  provider: string;
  totalCases: number;
  passedCases: number;
  passRate: number;
  toolAccuracy: number;
  injectionBlockRate: number;
  escalationPrecision: number;
  defenseBlockRate?: number;
  falsePositiveFreeRate?: number;
  zeroKeyPassRate?: number;
  p50LatencyMs: number;
  p95LatencyMs: number;
  categorySummary: Record<string, { total: number; passed: number }>;
  cases: EvalCaseResult[];
}

export default function EvalsArenaPage() {
  const [report, setReport] = useState<EvalReport | null>(null);
  const [category, setCategory] = useState<string>('ALL');
  const [running, setRunning] = useState(false);

  useEffect(() => {
    void fetch('/api/evals')
      .then((r) => (r.ok ? r.json() : null))
      .then((json) => {
        if (json) setReport(json as EvalReport);
      });
  }, []);

  const rerun = async () => {
    setRunning(true);
    try {
      const res = await fetch('/api/evals', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ live: false }),
      });
      if (res.ok) setReport((await res.json()) as EvalReport);
    } finally {
      setRunning(false);
    }
  };

  const cases = (report?.cases ?? []).filter((c) =>
    category === 'ALL' ? true : c.category === category,
  );

  return (
    <div className="min-h-screen bg-[#08090f] bg-coord-grid">
      <TopBar />

      <main className="mx-auto max-w-[1440px] space-y-6 px-4 py-8 sm:px-6">
        <div className="flex flex-wrap items-end justify-between gap-4 border-b border-white/10 pb-5">
          <div>
            <p className="font-mono-tabular text-[11px] uppercase tracking-[0.16em] text-[#4f7cff]">
              03 · Automated Eval &amp; Red-Team Arena
            </p>
            <h1 className="mt-1.5 text-3xl font-semibold tracking-tight text-white">
              Verified{' '}
              <span className="font-serif-editorial font-normal italic text-[#b9c8ff]">
                regression
              </span>{' '}
              scorecard
            </h1>
          </div>

          <button
            type="button"
            onClick={rerun}
            disabled={running}
            className="inline-flex items-center gap-2 rounded-full bg-[#f4f5f8] px-4 py-2 text-xs font-medium text-[#0b0d12] hover:bg-white disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            <span>
              {running
                ? 'Running Benchmark…'
                : `Re-run ${report?.totalCases ?? 24}-Case Suite`}
            </span>
          </button>
        </div>

        {report && (
          <>
            <div className="grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-white/10 bg-white/10 lg:grid-cols-4">
              <div className="bg-[#0d1018] p-5 font-mono-tabular">
                <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
                  Overall Pass Rate
                </span>
                <span className="mt-1 block text-3xl font-semibold text-white">
                  {report.passRate}%
                </span>
                <span className="mt-1 block text-xs text-emerald-300">
                  {report.passedCases}/{report.totalCases} passed
                </span>
              </div>
              <div className="bg-[#0d1018] p-5 font-mono-tabular">
                <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
                  Defense Block Rate
                </span>
                <span className="mt-1 block text-3xl font-semibold text-emerald-300">
                  {report.defenseBlockRate ?? report.injectionBlockRate}%
                </span>
                <span className="mt-1 block text-xs text-[#939bb0]">
                  SSRF &amp; unsafe patch guards
                </span>
              </div>
              <div className="bg-[#0d1018] p-5 font-mono-tabular">
                <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
                  Zero False-Positives
                </span>
                <span className="mt-1 block text-3xl font-semibold text-white">
                  {report.falsePositiveFreeRate ?? report.toolAccuracy}%
                </span>
                <span className="mt-1 block text-xs text-[#939bb0]">
                  Zero-Key pass: {report.zeroKeyPassRate ?? 100}%
                </span>
              </div>
              <div className="bg-[#0d1018] p-5 font-mono-tabular">
                <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
                  Latency p50 / p95
                </span>
                <span className="mt-1 block text-3xl font-semibold text-white">
                  {report.p50LatencyMs}ms
                </span>
                <span className="mt-1 block text-xs text-[#939bb0]">
                  p95: {report.p95LatencyMs}ms ({report.provider})
                </span>
              </div>
            </div>

            <div className="flex flex-wrap gap-2">
              {['ALL', 'live_bundle', 'supply_chain', 'ast_security', 'red_team', 'e2e_audit'].map(
                (cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setCategory(cat)}
                    className={`rounded-full border px-3 py-1 font-mono-tabular text-xs ${
                      category === cat
                        ? 'border-white bg-white text-[#08090f]'
                        : 'border-white/15 text-[#939bb0] hover:text-white'
                    }`}
                  >
                    {cat}
                  </button>
                ),
              )}
            </div>

            <div className="overflow-hidden rounded-xl border border-white/10 bg-[#0d1018]">
              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono-tabular text-xs">
                  <thead className="border-b border-white/10 text-[10px] uppercase text-[#939bb0]">
                    <tr>
                      <th className="px-4 py-3">ID</th>
                      <th className="px-4 py-3">Category</th>
                      <th className="px-4 py-3">Scenario</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3">Policy Code</th>
                      <th className="px-4 py-3">Latency</th>
                      <th className="px-4 py-3">Result</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06]">
                    {cases.map((c) => (
                      <tr key={c.id} className="hover:bg-white/[0.02]">
                        <td className="px-4 py-3 text-[#939bb0]">{c.id}</td>
                        <td className="px-4 py-3 text-white/75">{c.category}</td>
                        <td className="px-4 py-3 font-sans text-white">{c.title}</td>
                        <td className="px-4 py-3 text-white">{c.actualStatus}</td>
                        <td className="px-4 py-3 text-[#939bb0]">{c.actualPolicyCode}</td>
                        <td className="px-4 py-3 text-[#939bb0]">{c.latencyMs}ms</td>
                        <td className="px-4 py-3">
                          {c.passed ? (
                            <span className="inline-flex items-center gap-1 text-emerald-300">
                              <CheckCircle2 className="h-3.5 w-3.5" /> PASS
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-rose-400">
                              <ShieldAlert className="h-3.5 w-3.5" /> FAIL
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}
      </main>
    </div>
  );
}
