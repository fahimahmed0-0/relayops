'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { RotateCcw, ShieldCheck } from 'lucide-react';

interface TopBarProps {
  workspaceId?: string;
  dbEngine?: string;
  llmProvider?: string;
  selectedProvider?: string;
  onProviderChange?: (provider: string) => void;
  onResetSandbox?: () => void;
  resetting?: boolean;
}

const NAV_ITEMS = [
  { href: '/', index: '01', label: 'Control Room' },
  { href: '/store', index: '02', label: 'SQL Store' },
  { href: '/evals', index: '03', label: 'Eval Arena' },
];

export function TopBar({
  workspaceId,
  dbEngine,
  llmProvider,
  selectedProvider = 'auto',
  onProviderChange,
  onResetSandbox,
  resetting = false,
}: TopBarProps) {
  const pathname = usePathname();

  return (
    <header className="sticky top-0 z-40 border-b border-white/10 bg-[#08090f]/88 backdrop-blur-md">
      <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
        <div className="flex items-center gap-3">
          <Link href="/" className="group flex items-center gap-2.5">
            <span className="grid h-9 w-9 place-items-center rounded-full border border-white/15 bg-white/[0.04] font-mono-tabular text-xs font-semibold tracking-wider text-white transition-colors group-hover:border-[#4f7cff]">
              RO
            </span>
            <div className="leading-tight">
              <span className="block text-sm font-semibold tracking-tight text-white">
                RelayOps
              </span>
              <span className="block font-mono-tabular text-[10px] uppercase tracking-[0.16em] text-[#939bb0]">
                Control Plane
              </span>
            </div>
          </Link>

          <span className="hidden items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 font-mono-tabular text-[10px] uppercase tracking-[0.12em] text-emerald-300 md:inline-flex">
            <ShieldCheck className="h-3 w-3" />
            Zero-Trust Policy Active
          </span>
        </div>

        <nav aria-label="Primary" className="flex items-center gap-1 rounded-full border border-white/10 bg-[#0d1018] p-1">
          {NAV_ITEMS.map((item) => {
            const active = pathname === item.href;
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`flex items-center gap-1.5 rounded-full px-3 py-1.5 text-xs font-medium transition-colors ${
                  active
                    ? 'bg-[#f4f5f8] text-[#0b0d12]'
                    : 'text-[#939bb0] hover:text-white'
                }`}
              >
                <span className="font-mono-tabular text-[10px] opacity-65">{item.index}</span>
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>

        <div className="flex flex-wrap items-center gap-2">
          {workspaceId && (
            <div className="hidden items-center gap-2 rounded-full border border-white/10 bg-[#0d1018] px-3 py-1.5 font-mono-tabular text-[11px] text-[#939bb0] xl:flex">
              <span className="beacon-dot h-1.5 w-1.5 rounded-full bg-emerald-400" />
              <span>{workspaceId}</span>
              <span className="text-white/25">|</span>
              <span className="uppercase">{dbEngine ?? 'pglite'}</span>
            </div>
          )}

          {onProviderChange && (
            <label className="flex items-center gap-1.5 rounded-full border border-white/12 bg-[#0d1018] px-2.5 py-1 text-[11px] text-[#939bb0]">
              <span className="font-mono-tabular uppercase tracking-wider">LLM</span>
              <select
                aria-label="LLM Provider"
                value={selectedProvider}
                onChange={(e) => onProviderChange(e.target.value)}
                className="bg-transparent font-mono-tabular text-[11px] text-white outline-none"
              >
                <option value="auto" className="bg-[#0d1018]">
                  Auto ({llmProvider ?? 'fallback'})
                </option>
                <option value="fallback" className="bg-[#0d1018]">
                  Deterministic ($0)
                </option>
                <option value="groq" className="bg-[#0d1018]">
                  Groq
                </option>
                <option value="gemini" className="bg-[#0d1018]">
                  Gemini
                </option>
                <option value="openrouter" className="bg-[#0d1018]">
                  OpenRouter
                </option>
              </select>
            </label>
          )}

          {onResetSandbox && (
            <button
              type="button"
              onClick={onResetSandbox}
              disabled={resetting}
              className="inline-flex items-center gap-1.5 rounded-full border border-white/15 bg-white/[0.04] px-3 py-1.5 font-mono-tabular text-[11px] font-medium text-white transition-colors hover:border-white/30 hover:bg-white/[0.09] disabled:opacity-50"
            >
              <RotateCcw className={`h-3 w-3 ${resetting ? 'animate-spin' : ''}`} />
              <span>{resetting ? 'Resetting…' : 'Reset Sandbox'}</span>
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
