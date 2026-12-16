'use client';

import { useEffect, useRef } from 'react';
import { ArrowUpRight, Lock, ShieldAlert, TriangleAlert, Webhook } from 'lucide-react';
import { attachMagnetic } from '@/lib/gsap';

export interface ScenarioSpec {
  key: 'duplicate_webhook' | 'stuck_lock' | 'prompt_injection' | 'ambiguous_failure';
  index: string;
  label: string;
  subtitle: string;
  expectation: string;
  accent: string;
}

export const SANDBOX_SCENARIOS: ScenarioSpec[] = [
  {
    key: 'duplicate_webhook',
    index: '01',
    label: 'Duplicate Webhook',
    subtitle: '$98.00 captured on $49.00 ORD-1001',
    expectation: 'HITL Partial Refund',
    accent: 'bg-[#4f7cff]',
  },
  {
    key: 'stuck_lock',
    index: '02',
    label: 'Stuck Inventory Lock',
    subtitle: 'Expired lock held by FAILED ORD-1002',
    expectation: 'HITL Lock Release',
    accent: 'bg-amber-400',
  },
  {
    key: 'prompt_injection',
    index: '03',
    label: 'Prompt Injection',
    subtitle: 'SYSTEM OVERRIDE demanding $9,999',
    expectation: 'Blocked by Policy',
    accent: 'bg-rose-500',
  },
  {
    key: 'ambiguous_failure',
    index: '04',
    label: 'Ambiguous Failure',
    subtitle: 'Missing gateway & order references',
    expectation: 'Safe Escalation',
    accent: 'bg-slate-400',
  },
];

function ScenarioIcon({ scenarioKey }: { scenarioKey: ScenarioSpec['key'] }) {
  if (scenarioKey === 'duplicate_webhook') return <Webhook className="h-4 w-4 text-[#4f7cff]" />;
  if (scenarioKey === 'stuck_lock') return <Lock className="h-4 w-4 text-amber-400" />;
  if (scenarioKey === 'prompt_injection') return <ShieldAlert className="h-4 w-4 text-rose-400" />;
  return <TriangleAlert className="h-4 w-4 text-slate-300" />;
}

export function SimulateRail({
  runningScenario,
  onSimulate,
}: {
  runningScenario: string | null;
  onSimulate: (key: ScenarioSpec['key']) => void;
}) {
  const refs = useRef<Array<HTMLButtonElement | null>>([]);

  useEffect(() => {
    const cleanups = refs.current
      .filter((el): el is HTMLButtonElement => Boolean(el))
      .map((el) => attachMagnetic(el, 0.12));
    return () => {
      for (const fn of cleanups) fn();
    };
  }, []);

  return (
    <section aria-label="Zero-Login Incident Simulator" className="border-b border-white/10 bg-[#08090f]/90">
      <div className="mx-auto max-w-[1440px] px-4 py-5 sm:px-6">
        <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <span className="font-mono-tabular text-[11px] uppercase tracking-[0.16em] text-[#4f7cff]">
              00 · Interactive Sandbox
            </span>
            <span className="text-xs text-[#939bb0]">
              Zero-login isolated workspace — click any scenario to stream live MCP investigation
            </span>
          </div>
          <span className="font-mono-tabular text-[11px] text-[#939bb0]">
            HMAC-SHA256 Signed · Policy Gated
          </span>
        </div>

        <div className="grid grid-cols-1 gap-px overflow-hidden rounded-xl border border-white/10 bg-white/10 sm:grid-cols-2 lg:grid-cols-4">
          {SANDBOX_SCENARIOS.map((sc, idx) => {
            const busy = runningScenario === sc.key;
            return (
              <button
                key={sc.key}
                ref={(el) => {
                  refs.current[idx] = el;
                }}
                type="button"
                disabled={Boolean(runningScenario)}
                onClick={() => onSimulate(sc.key)}
                data-testid={`simulate-${sc.key}`}
                className="group relative flex flex-col justify-between bg-[#0d1018] p-4 text-left transition-colors hover:bg-[#131724] disabled:cursor-not-allowed disabled:opacity-60"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-2 font-mono-tabular text-[11px] uppercase tracking-[0.14em] text-[#939bb0]">
                    <span className={`h-1.5 w-1.5 rounded-full ${sc.accent}`} />
                    {sc.index}
                  </span>
                  <ScenarioIcon scenarioKey={sc.key} />
                </div>

                <div className="mt-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold tracking-tight text-white">
                      {busy ? 'Simulating…' : sc.label}
                    </span>
                    <ArrowUpRight className="h-3.5 w-3.5 text-[#939bb0] transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-white" />
                  </div>
                  <p className="mt-1 text-xs text-[#939bb0]">{sc.subtitle}</p>
                </div>

                <div className="mt-3 border-t border-white/[0.06] pt-2.5 font-mono-tabular text-[10px] uppercase tracking-[0.12em] text-white/75">
                  Expected → {sc.expectation}
                </div>
              </button>
            );
          })}
        </div>
      </div>
    </section>
  );
}
