import type { Severity } from '../schemas';
import type { DraftAuditFinding } from './live-prober';

export interface ParsedDependency {
  name: string;
  specifier: string;
  cleanVersion: string | null;
  section: 'dependencies' | 'devDependencies';
}

export interface SupplyChainReport {
  checkedCount: number;
  skippedCount: number;
  slopsquattedPackages: string[];
  vulnerablePackages: Array<{ name: string; version: string; cveIds: string[] }>;
  findings: DraftAuditFinding[];
}

const VALID_NPM_NAME_RE = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/;
const SEMVER_EXTRACT_RE = /(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/;

function extractCleanSemver(specifier: string): string | null {
  const trimmed = specifier.trim();
  if (
    !trimmed ||
    trimmed === '*' ||
    trimmed === 'latest' ||
    trimmed.startsWith('workspace:') ||
    trimmed.startsWith('file:') ||
    trimmed.startsWith('link:') ||
    trimmed.startsWith('git+') ||
    trimmed.includes('://')
  ) {
    return null;
  }
  const match = SEMVER_EXTRACT_RE.exec(trimmed);
  return match ? match[1]! : null;
}

export function parsePackageJsonDependencies(packageJsonText: string): ParsedDependency[] {
  const parsed = JSON.parse(packageJsonText) as {
    dependencies?: Record<string, unknown>;
    devDependencies?: Record<string, unknown>;
  };

  const out: ParsedDependency[] = [];
  for (const section of ['dependencies', 'devDependencies'] as const) {
    const map = parsed[section];
    if (!map || typeof map !== 'object') continue;
    for (const [name, rawSpec] of Object.entries(map)) {
      if (typeof rawSpec !== 'string') continue;
      if (!VALID_NPM_NAME_RE.test(name)) continue;
      out.push({
        name,
        specifier: rawSpec,
        cleanVersion: extractCleanSemver(rawSpec),
        section,
      });
    }
  }
  return out;
}

function encodeNpmPackageName(pkgName: string): string {
  return pkgName.startsWith('@') ? `@${encodeURIComponent(pkgName.slice(1))}` : encodeURIComponent(pkgName);
}

async function mapWithConcurrency<T, R>(
  items: T[],
  limit: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;

  async function next() {
    while (cursor < items.length) {
      const idx = cursor;
      cursor += 1;
      results[idx] = await worker(items[idx]!);
    }
  }

  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => next()));
  return results;
}

export async function auditNpmDependencies(params: {
  packageJsonText: string;
  lockfilePresent?: boolean;
  knownWorkspacePackageNames?: string[];
  fetchImpl?: typeof fetch;
  maxPackages?: number;
  filePathLabel?: string;
}): Promise<SupplyChainReport> {
  const fetchImpl = params.fetchImpl ?? fetch;
  const maxPackages = params.maxPackages ?? 35;
  const filePathLabel = params.filePathLabel ?? 'package.json';
  const localWorkspaceSet = new Set(params.knownWorkspacePackageNames ?? []);
  const findings: DraftAuditFinding[] = [];

  let allDeps: ParsedDependency[];
  try {
    allDeps = parsePackageJsonDependencies(params.packageJsonText);
  } catch (err) {
    findings.push({
      category: 'supply_chain_cve',
      severity: 'HIGH',
      title: 'Invalid package.json prevented dependency verification',
      evidence: err instanceof Error ? err.message : 'JSON parse error',
      filePath: filePathLabel,
      deductionPoints: 15,
      fixGuidance: 'Fix JSON syntax errors in package.json so packages and versions resolve cleanly.',
      patchable: false,
    });
    return {
      checkedCount: 0,
      skippedCount: 0,
      slopsquattedPackages: [],
      vulnerablePackages: [],
      findings,
    };
  }

  const targetDeps = allDeps
    .filter(
      (d) =>
        !localWorkspaceSet.has(d.name) &&
        !d.specifier.startsWith('workspace:') &&
        !d.specifier.startsWith('file:') &&
        !d.specifier.startsWith('link:'),
    )
    .slice(0, maxPackages);
  const skippedCount = Math.max(0, allDeps.length - targetDeps.length);
  const slopsquattedPackages: string[] = [];

  if (params.lockfilePresent === false && targetDeps.length > 0) {
    findings.push({
      category: 'slopsquat_pkg',
      severity: 'LOW',
      title: 'Missing package lockfile (package-lock.json / pnpm-lock.yaml / yarn.lock)',
      evidence: `${targetDeps.length} dependencies without a committed lockfile allow non-deterministic installs.`,
      filePath: filePathLabel,
      deductionPoints: 5,
      fixGuidance: 'Commit a lockfile (package-lock.json or pnpm-lock.yaml) and use npm ci in production CI.',
      patchable: false,
    });
  }

  // 1. Live registry.npmjs.org /latest existence & deprecation checks (2-5KB per package, zero API key)
  await mapWithConcurrency(targetDeps, 6, async (dep) => {
    try {
      const url = `https://registry.npmjs.org/${encodeNpmPackageName(dep.name)}/latest`;
      const res = await fetchImpl(url, {
        headers: {
          Accept: 'application/json',
          'User-Agent': 'RelayOps-SupplyChain/1.0',
        },
        signal: AbortSignal.timeout(8_000),
      });

      if (res.status === 404) {
        slopsquattedPackages.push(dep.name);
        findings.push({
          category: 'slopsquat_pkg',
          severity: 'CRITICAL',
          title: `Nonexistent npm package "${dep.name}" (AI slopsquatting vector)`,
          evidence: `GET ${url} returned HTTP 404 Not Found (${dep.section}: "${dep.specifier}")`,
          filePath: filePathLabel,
          packageName: dep.name,
          deductionPoints: 35,
          fixGuidance: `Remove "${dep.name}" immediately or verify exact spelling—nonexistent names in package.json can be registered by attackers (slopsquatting).`,
          patchable: false,
        });
        return;
      }

      if (res.ok) {
        const meta = (await res.json()) as { deprecated?: string; version?: string };
        if (meta.deprecated) {
          findings.push({
            category: 'supply_chain_cve',
            severity: 'MEDIUM',
            title: `Deprecated dependency ${dep.name} (latest=${meta.version ?? 'unknown'})`,
            evidence: meta.deprecated.slice(0, 180),
            filePath: filePathLabel,
            packageName: dep.name,
            deductionPoints: 6,
            fixGuidance: `Upgrade or replace deprecated package ${dep.name} following maintainer notice.`,
            patchable: false,
          });
        }
      }
    } catch {
      // Transient registry timeout should not falsely mark real package as 404 slopsquatted
    }
  });

  // 2. Single batched query to Google OSV.dev advisory database (zero API key)
  const existingWithVersion = targetDeps.filter(
    (d) => d.cleanVersion !== null && !slopsquattedPackages.includes(d.name),
  );
  const vulnerablePackages: SupplyChainReport['vulnerablePackages'] = [];

  if (existingWithVersion.length > 0) {
    try {
      const batchRes = await fetchImpl('https://api.osv.dev/v1/querybatch', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'RelayOps-SupplyChain/1.0',
        },
        body: JSON.stringify({
          queries: existingWithVersion.map((d) => ({
            package: { name: d.name, ecosystem: 'npm' },
            version: d.cleanVersion,
          })),
        }),
        signal: AbortSignal.timeout(10_000),
      });

      if (batchRes.ok) {
        const batchJson = (await batchRes.json()) as {
          results?: Array<{ vulns?: Array<{ id: string }> }>;
        };
        const results = batchJson.results ?? [];

        const matchedVulnIds = new Set<string>();
        const pkgVulns: Array<{ dep: ParsedDependency; ids: string[] }> = [];

        for (let i = 0; i < existingWithVersion.length; i += 1) {
          const ids = (results[i]?.vulns ?? []).map((v) => v.id);
          if (ids.length > 0) {
            pkgVulns.push({ dep: existingWithVersion[i]!, ids });
            for (const id of ids.slice(0, 2)) matchedVulnIds.add(id);
          }
        }

        // Fetch human summary + CVE aliases for top 8 matched advisories
        const vulnDetails = new Map<
          string,
          { summary?: string; aliases?: string[]; dbSeverity?: string }
        >();
        await mapWithConcurrency(Array.from(matchedVulnIds).slice(0, 8), 4, async (id) => {
          try {
            const detailRes = await fetchImpl(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, {
              signal: AbortSignal.timeout(6_000),
            });
            if (detailRes.ok) {
              const d = (await detailRes.json()) as {
                summary?: string;
                aliases?: string[];
                database_specific?: { severity?: string };
              };
              vulnDetails.set(id, {
                summary: d.summary,
                aliases: d.aliases,
                dbSeverity: d.database_specific?.severity,
              });
            }
          } catch {
            // Retain base OSV ID even if detail enrichment times out
          }
        });

        for (const item of pkgVulns) {
          const primaryId = item.ids[0]!;
          const detail = vulnDetails.get(primaryId);
          const cveAlias = detail?.aliases?.find((a) => a.startsWith('CVE-'));
          const displayCve = cveAlias ? `${primaryId} (${cveAlias})` : primaryId;
          const rawSev = (detail?.dbSeverity ?? '').toUpperCase();
          const severity: Severity =
            rawSev === 'CRITICAL' ? 'CRITICAL' : rawSev === 'HIGH' ? 'HIGH' : 'MEDIUM';
          const deductionPoints = severity === 'CRITICAL' ? 25 : severity === 'HIGH' ? 15 : 8;

          vulnerablePackages.push({
            name: item.dep.name,
            version: item.dep.cleanVersion!,
            cveIds: item.ids.slice(0, 5),
          });

          findings.push({
            category: 'supply_chain_cve',
            severity,
            title: `Known vulnerability in ${item.dep.name}@${item.dep.cleanVersion} (${displayCve})`,
            evidence:
              detail?.summary ??
              `${item.ids.length} OSV advisory ID(s): ${item.ids.slice(0, 3).join(', ')}`,
            filePath: filePathLabel,
            cveId: primaryId,
            packageName: item.dep.name,
            deductionPoints,
            fixGuidance: `Upgrade ${item.dep.name} above ${item.dep.cleanVersion} to a patched release listed under ${primaryId}.`,
            patchable: false,
          });
        }
      }
    } catch {
      // Non-fatal OSV outage
    }
  }

  return {
    checkedCount: targetDeps.length,
    skippedCount,
    slopsquattedPackages,
    vulnerablePackages,
    findings,
  };
}
