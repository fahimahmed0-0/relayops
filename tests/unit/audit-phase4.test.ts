import { afterEach, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';
import {
  assertSafeExternalUrl,
  auditFindings,
  auditNpmDependencies,
  auditScans,
  createIsolatedTestDb,
  isPrivateOrReservedIp,
  probeLiveUrl,
  safeExternalFetch,
  seedWorkspace,
  SsrfBlockedError,
} from '@relayops/core';

function makeFakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.fake_signature_1234567890`;
}

describe('Option A Phase 4: Zero-Key Live URL Prober, SSRF Guard, npm/OSV & Scan DB (P4.1–P4.5)', () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const close = closers.pop();
      if (close) await close();
    }
  });

  it('P4.1: blocks private/loopback/IMDS IPs, DNS rebinding, and unsafe 302 redirects', async () => {
    expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('169.254.169.254')).toBe(true);
    expect(isPrivateOrReservedIp('10.20.30.40')).toBe(true);
    expect(isPrivateOrReservedIp('172.16.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('192.168.1.1')).toBe(true);
    expect(isPrivateOrReservedIp('100.64.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('::1')).toBe(true);
    expect(isPrivateOrReservedIp('fe80::1')).toBe(true);
    expect(isPrivateOrReservedIp('::ffff:127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('1.1.1.1')).toBe(false);

    const blockedUrls = [
      'http://example.com',
      'https://127.0.0.1',
      '127.0.0.1',
      'localhost:3000',
      'https://169.254.169.254/latest/meta-data',
      'https://[::1]/',
      'https://2130706433/',
      'https://user:pass@example.com',
      'https://metadata.google.internal',
      'https://example.com:8443',
    ];
    for (const bad of blockedUrls) {
      await expect(assertSafeExternalUrl(bad)).rejects.toThrowError(SsrfBlockedError);
    }

    const bareOk = await assertSafeExternalUrl('app.example.com', {
      lookupImpl: async () => [{ address: '93.184.216.34', family: 4 }],
    });
    expect(bareOk.toString()).toBe('https://app.example.com/');

    // DNS resolves domain to RFC1918 private IP -> blocked before fetch
    let fetched = false;
    await expect(
      safeExternalFetch('https://rebind.example.com/', {
        lookupImpl: async () => [{ address: '192.168.1.50', family: 4 }],
        fetchImpl: (async () => {
          fetched = true;
          return new Response('should never run');
        }) as unknown as typeof fetch,
      }),
    ).rejects.toThrowError(SsrfBlockedError);
    expect(fetched).toBe(false);

    // 302 redirecting to AWS metadata IP -> blocked cleanly before following
    let imdsCalled = false;
    await expect(
      safeExternalFetch('https://public.example.com/start', {
        lookupImpl: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchImpl: (async (url: string | URL | Request) => {
          const s = String(url);
          if (s.includes('169.254.169.254')) imdsCalled = true;
          return new Response('', {
            status: 302,
            headers: { Location: 'https://169.254.169.254/latest/meta-data' },
          });
        }) as unknown as typeof fetch,
      }),
    ).rejects.toThrowError(SsrfBlockedError);
    expect(imdsCalled).toBe(false);
  });

  it('P4.2 & P4.3: detects leaked JS secrets + Supabase service_role (ignoring anon/pk_live), catches CORS & soft-404 resistant files', async () => {
    const publicAnonJwt = makeFakeJwt({ iss: 'supabase', role: 'anon' });
    const leakedServiceJwt = makeFakeJwt({ iss: 'supabase', role: 'service_role' });
    const leakedOpenAi = 'sk-proj-1234567890abcdefghijklmnop';
    const safeStripePub = 'pk_live_51H1234567890abcdefghijklmnop';

    const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      const reqHeaders = new Headers(init?.headers);
      const originHeader = reqHeaders.get('origin');

      if (url === 'https://saas.example.com/') {
        const corsHeaders: Record<string, string> = { 'Content-Type': 'text/html' };
        if (originHeader) {
          corsHeaders['Access-Control-Allow-Origin'] = originHeader;
          corsHeaders['Access-Control-Allow-Credentials'] = 'true';
        }
        return new Response(
          [
            '<!doctype html><html><head><title>Demo</title></head><body>',
            `<script>window.__PUBLIC={anon:"${publicAnonJwt}",pk:"${safeStripePub}"};</script>`,
            '<script src="/_next/static/chunks/app-123.js"></script>',
            '</body></html>',
          ].join(''),
          { status: 200, headers: corsHeaders },
        );
      }

      if (url === 'https://saas.example.com/_next/static/chunks/app-123.js') {
        return new Response(
          `export const cfg = { openai: "${leakedOpenAi}", admin: "${leakedServiceJwt}" };`,
          { status: 200, headers: { 'Content-Type': 'application/javascript' } },
        );
      }

      if (url === 'https://saas.example.com/_next/static/chunks/app-123.js.map') {
        return new Response(
          JSON.stringify({ version: 3, sources: ['src/app.ts'], mappings: 'AAAA' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      if (url === 'https://saas.example.com/.env') {
        return new Response('DATABASE_URL=postgres://user:pass@host/db\n', {
          status: 200,
          headers: { 'Content-Type': 'text/plain' },
        });
      }

      if (url === 'https://saas.example.com/.git/HEAD') {
        // Soft-404 HTML page MUST NOT trigger false positive!
        return new Response('<!DOCTYPE html><html><body>404 SPA fallback</body></html>', {
          status: 200,
          headers: { 'Content-Type': 'text/html' },
        });
      }

      return new Response('Not Found', { status: 404 });
    }) as unknown as typeof fetch;

    const report = await probeLiveUrl('https://saas.example.com/', {
      fetchImpl: mockFetch,
      lookupImpl: async () => [{ address: '93.184.216.34', family: 4 }],
    });

    expect(report.bundleUrlsScanned).toEqual(['https://saas.example.com/_next/static/chunks/app-123.js']);
    const titles = report.findings.map((f) => f.title);

    expect(titles.some((t) => t.includes('Server LLM API Key leaked'))).toBe(true);
    expect(titles.some((t) => t.includes('Supabase service_role JWT leaked'))).toBe(true);
    expect(titles.some((t) => t.includes('Public /.env environment file'))).toBe(true);
    expect(titles.some((t) => t.includes('CORS arbitrarily reflects'))).toBe(true);
    expect(titles.some((t) => t.includes('source map'))).toBe(true);

    // Ensure soft-404 HTML on /.git/HEAD did NOT trigger false positive, and raw secrets are redacted
    expect(titles.some((t) => t.includes('.git/HEAD'))).toBe(false);
    expect(report.exposedProbeSummary.dotEnvProtected).toBe(false);
    expect(report.exposedProbeSummary.gitProtected).toBe(true);
    expect(report.exposedProbeSummary.sourceMapProtected).toBe(false);
    const serializedEvidence = report.findings.map((f) => f.evidence).join('\n');
    expect(serializedEvidence).not.toContain(leakedOpenAi);
    expect(serializedEvidence).not.toContain(leakedServiceJwt);
    expect(serializedEvidence).not.toContain(publicAnonJwt);
    expect(serializedEvidence).not.toContain(safeStripePub);

    // Flags permissive CSP (http: / wildcard *) while allowing strict CSP
    const weakCspReport = await probeLiveUrl('https://weak-csp.example.com/', {
      lookupImpl: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchImpl: (async (url: string | URL | Request) => {
        if (String(url) === 'https://weak-csp.example.com/') {
          return new Response('<html><head><title>App</title></head></html>', {
            status: 200,
            headers: {
              'Content-Type': 'text/html',
              'Content-Security-Policy': "default-src 'self' http: https: 'unsafe-inline'",
            },
          });
        }
        return new Response('Not Found', { status: 404 });
      }) as unknown as typeof fetch,
    });
    expect(weakCspReport.headersSummary.cspWeak).toBe(true);
    expect(weakCspReport.findings.some((f) => f.title.includes('Permissive Content-Security-Policy'))).toBe(true);
  });

  it('P4.4: identifies nonexistent AI slopsquatted npm deps and OSV.dev CVEs without API keys', async () => {
    const pkgJson = JSON.stringify({
      name: 'demo-app',
      version: '1.0.0',
      dependencies: {
        '@internal/shared-ui': '*',
        '@internal/local-lib': 'workspace:*',
        lodash: '^4.17.20',
        'ai-fast-crypto-helper-fake': '^1.0.0',
      },
      devDependencies: {
        'old-pkg': '1.0.0',
      },
    });

    const mockFetch = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url === 'https://registry.npmjs.org/ai-fast-crypto-helper-fake/latest') {
        return new Response(JSON.stringify({ error: 'Not found' }), { status: 404 });
      }
      if (url === 'https://registry.npmjs.org/lodash/latest') {
        return Response.json({ name: 'lodash', version: '4.17.21' });
      }
      if (url === 'https://registry.npmjs.org/old-pkg/latest') {
        return Response.json({
          name: 'old-pkg',
          version: '1.0.0',
          deprecated: 'Unmaintained, please migrate.',
        });
      }
      if (url === 'https://api.osv.dev/v1/querybatch') {
        return Response.json({
          results: [{ vulns: [{ id: 'GHSA-29mw-wpgm-hmr9' }] }, { vulns: [] }],
        });
      }
      if (url === 'https://api.osv.dev/v1/vulns/GHSA-29mw-wpgm-hmr9') {
        return Response.json({
          id: 'GHSA-29mw-wpgm-hmr9',
          summary: 'ReDoS in lodash',
          aliases: ['CVE-2020-28500'],
          database_specific: { severity: 'HIGH' },
        });
      }
      return new Response('Not Found', { status: 404 });
    }) as unknown as typeof fetch;

    const supply = await auditNpmDependencies({
      packageJsonText: pkgJson,
      lockfilePresent: false,
      knownWorkspacePackageNames: ['@internal/shared-ui'],
      fetchImpl: mockFetch,
    });

    expect(supply.slopsquattedPackages).toEqual(['ai-fast-crypto-helper-fake']);
    expect(supply.vulnerablePackages).toEqual([
      { name: 'lodash', version: '4.17.20', cveIds: ['GHSA-29mw-wpgm-hmr9'] },
    ]);
    expect(supply.findings.some((f) => f.category === 'slopsquat_pkg' && f.severity === 'CRITICAL')).toBe(
      true,
    );
    expect(
      supply.findings.some(
        (f) => f.category === 'supply_chain_cve' && f.cveId === 'GHSA-29mw-wpgm-hmr9',
      ),
    ).toBe(true);
    expect(supply.findings.some((f) => f.title.includes('Missing package lockfile'))).toBe(true);
  });

  it('P4.5: persists audit_scans & audit_findings cleanly in PGlite with workspace isolation', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, 'ws_audit_a');
    await seedWorkspace(db, 'ws_audit_b');

    await db.insert(auditScans).values([
      {
        id: 'scan_a1',
        workspaceId: 'ws_audit_a',
        reportSlug: 'rep_a1_slug',
        targetUrl: 'https://app-a.example.com',
        score: 72,
        grade: 'C',
        status: 'COMPLETED',
        llmUsed: false,
        ideFixPrompt: 'Fix missing headers',
        metadataJson: {},
      },
      {
        id: 'scan_b1',
        workspaceId: 'ws_audit_b',
        reportSlug: 'rep_b1_slug',
        targetUrl: 'https://app-b.example.com',
        score: 96,
        grade: 'A',
        status: 'COMPLETED',
        llmUsed: false,
        ideFixPrompt: 'Clean',
        metadataJson: {},
      },
    ]);

    await db.insert(auditFindings).values({
      id: 'fnd_a1',
      workspaceId: 'ws_audit_a',
      scanId: 'scan_a1',
      category: 'bundle_secret',
      severity: 'CRITICAL',
      title: 'Leaked key',
      evidence: 'sk-pro...abcd',
      deductionPoints: 28,
      fixGuidance: 'Rotate key',
      patchable: false,
    });

    const aScans = await db
      .select()
      .from(auditScans)
      .where(eq(auditScans.workspaceId, 'ws_audit_a'));
    const bFindings = await db
      .select()
      .from(auditFindings)
      .where(eq(auditFindings.workspaceId, 'ws_audit_b'));

    expect(aScans).toHaveLength(1);
    expect(aScans[0]?.llmUsed).toBe(false);
    expect(bFindings).toHaveLength(0);
  });
});
