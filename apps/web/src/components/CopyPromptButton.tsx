'use client';

import { useState } from 'react';
import { Check, Copy } from 'lucide-react';

export function CopyPromptButton({
  text,
  label = 'Copy Fix Prompt for Cursor / Claude',
  variant = 'light',
}: {
  text: string;
  label?: string;
  variant?: 'light' | 'dark';
}) {
  const [copied, setCopied] = useState(false);

  const onCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard blocked in non-HTTPS headless context — fallback silent
    }
  };

  const styles =
    variant === 'light'
      ? 'border-[#0b0d12]/20 bg-white text-[#0b0d12] hover:bg-[#ebedf2]'
      : 'border-white/15 bg-white/[0.06] text-white hover:bg-white/[0.12]';

  return (
    <button
      type="button"
      data-testid="copy-fix-prompt-btn"
      onClick={onCopy}
      className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 font-mono-tabular text-[11px] font-medium transition-colors ${styles}`}
    >
      {copied ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
      <span>{copied ? 'Copied Prompt' : label}</span>
    </button>
  );
}
