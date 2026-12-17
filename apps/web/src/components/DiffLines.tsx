'use client';

export function DiffLines({ unifiedDiff }: { unifiedDiff: string }) {
  const lines = unifiedDiff.split('\n');

  return (
    <div className="max-h-72 overflow-auto rounded-lg border border-[#0b0d12]/15 bg-[#08090f] p-3 font-mono-tabular text-[11px] leading-relaxed">
      {lines.map((line, i) => {
        let color = 'text-[#cbd5e1]';
        let bg = '';
        if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('diff --git')) {
          color = 'text-[#939bb0] font-semibold';
        } else if (line.startsWith('@@')) {
          color = 'text-[#4f7cff]';
          bg = 'bg-[#4f7cff]/10';
        } else if (line.startsWith('+')) {
          color = 'text-emerald-300';
          bg = 'bg-emerald-500/10';
        } else if (line.startsWith('-')) {
          color = 'text-rose-300';
          bg = 'bg-rose-500/10';
        }

        return (
          <div key={i} className={`whitespace-pre px-1.5 ${bg} ${color}`}>
            {line || ' '}
          </div>
        );
      })}
    </div>
  );
}
