import { AlertOctagon, CheckCircle2, Info, ShieldAlert } from 'lucide-react';

interface CoverageMetadata {
  failed?: boolean;
  error?: string;
  hasUrl?: boolean;
  hasRepo?: boolean;
  ttfbMs?: number | null;
  httpStatus?: number | null;
  bundleCount?: number;
  totalBundleBytes?: number;
  astScannedFiles?: number;
  supplyCheckedCount?: number;
  headersSummary?: {
    csp?: boolean;
    cspWeak?: boolean;
    hsts?: boolean;
    xFrameOptions?: boolean;
    xContentTypeOptions?: boolean;
    referrerPolicy?: boolean;
    corsAllowOrigin?: string | null;
    corsAllowCredentials?: boolean;
  } | null;
  exposedProbeSummary?: {
    dotEnvProtected?: boolean;
    gitProtected?: boolean;
    sourceMapProtected?: boolean;
  } | null;
}

type PillTone = 'pass' | 'warn' | 'fail' | 'neutral';

function pillClasses(tone: PillTone): string {
  switch (tone) {
    case 'pass':
      return 'border-emerald-600/25 bg-emerald-500/10 text-emerald-900';
    case 'warn':
      return 'border-amber-600/30 bg-amber-500/10 text-amber-900';
    case 'fail':
      return 'border-rose-600/30 bg-rose-500/10 text-rose-900';
    default:
      return 'border-[#0b0d12]/12 bg-white text-[#495164]';
  }
}

export function AuditCoverageMatrix({
  status,
  metadataJson,
}: {
  status: string;
  metadataJson: Record<string, unknown> | null | undefined;
}) {
  const meta = (metadataJson ?? {}) as CoverageMetadata;

  if (status === 'FAILED' || meta.failed) {
    return (
      <div
        data-testid="audit-halted-panel"
        className="mt-4 rounded-xl border border-rose-600/35 bg-rose-50 p-4 text-rose-950"
      >
        <div className="flex items-start gap-2.5">
          <AlertOctagon className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
          <div className="min-w-0 space-y-1">
            <p className="text-sm font-semibold">Audit Halted Before Completion</p>
            <p className="break-words font-mono-tabular text-xs text-rose-800">
              {meta.error ?? 'The target URL or repository could not be reached cleanly.'}
            </p>
          </div>
        </div>
      </div>
    );
  }

  if (status !== 'COMPLETED') return null;

  const hs = meta.headersSummary;
  const ex = meta.exposedProbeSummary;
  const pills: Array<{ label: string; value: string; tone: PillTone }> = [];

  if (hs) {
    const kb = Math.round((meta.totalBundleBytes ?? 0) / 1024);
    pills.push({
      label: 'Response',
      value: `${meta.httpStatus ?? 200} · ${meta.ttfbMs ?? 0}ms`,
      tone: (meta.httpStatus ?? 200) < 400 ? 'pass' : 'fail',
    });
    pills.push({
      label: 'JS Bundles',
      value: `${meta.bundleCount ?? 0} chunk(s) (${kb} KB)`,
      tone: 'neutral',
    });
    pills.push({
      label: 'CSP',
      value: !hs.csp ? 'Missing' : hs.cspWeak ? 'Permissive' : 'Strict',
      tone: !hs.csp ? 'warn' : hs.cspWeak ? 'warn' : 'pass',
    });
    pills.push({
      label: 'HSTS',
      value: hs.hsts ? 'Enforced' : 'Missing',
      tone: hs.hsts ? 'pass' : 'warn',
    });
    pills.push({
      label: 'Frame Guard',
      value: hs.xFrameOptions ? 'Set' : 'Missing',
      tone: hs.xFrameOptions ? 'pass' : 'warn',
    });
    pills.push({
      label: 'nosniff',
      value: hs.xContentTypeOptions ? 'Set' : 'Missing',
      tone: hs.xContentTypeOptions ? 'pass' : 'warn',
    });
    pills.push({
      label: 'CORS',
      value: hs.corsAllowCredentials
        ? 'Permissive w/ Creds'
        : hs.corsAllowOrigin === 'https://untrusted-probe.example'
          ? 'Reflects Origin'
          : hs.corsAllowOrigin === '*'
            ? 'Public (*)'
            : 'Restricted',
      tone: hs.corsAllowCredentials
        ? 'fail'
        : hs.corsAllowOrigin === 'https://untrusted-probe.example'
          ? 'warn'
          : 'pass',
    });
    if (ex) {
      pills.push({
        label: '/.env & /.git',
        value: ex.dotEnvProtected && ex.gitProtected ? 'Protected' : 'EXPOSED',
        tone: ex.dotEnvProtected && ex.gitProtected ? 'pass' : 'fail',
      });
      pills.push({
        label: '.js.map',
        value: ex.sourceMapProtected ? 'Private' : 'Public',
        tone: ex.sourceMapProtected ? 'pass' : 'warn',
      });
    }
  }

  if (meta.hasRepo) {
    pills.push({
      label: 'npm / OSV',
      value: `${meta.supplyCheckedCount ?? 0} dep(s)`,
      tone: 'neutral',
    });
    pills.push({
      label: 'TS AST',
      value: `${meta.astScannedFiles ?? 0} file(s)`,
      tone: 'neutral',
    });
  }

  if (pills.length === 0) return null;

  return (
    <div data-testid="verified-coverage-matrix" className="mt-4 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-mono-tabular text-[10px] font-semibold uppercase tracking-[0.14em] text-[#525866]">
          Verified Checks Executed ({pills.length})
        </span>
      </div>

      <div className="flex flex-wrap gap-1.5">
        {pills.map((p) => (
          <span
            key={p.label}
            className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 font-mono-tabular text-[11px] ${pillClasses(p.tone)}`}
          >
            {p.tone === 'pass' ? (
              <CheckCircle2 className="h-3 w-3 shrink-0 text-emerald-700" />
            ) : p.tone === 'fail' ? (
              <ShieldAlert className="h-3 w-3 shrink-0 text-rose-700" />
            ) : (
              <Info className="h-3 w-3 shrink-0 opacity-70" />
            )}
            <span className="font-semibold">{p.label}:</span>
            <span>{p.value}</span>
          </span>
        ))}
      </div>

      {meta.hasUrl && !meta.hasRepo && (
        <p className="font-mono-tabular text-[11px] text-[#525866]">
          Live URL scan complete. Add an optional GitHub <code className="font-semibold">owner/repo</code>{' '}
          above to also audit npm slopsquatting, OSV.dev CVEs &amp; TypeScript AST.
        </p>
      )}
    </div>
  );
}
