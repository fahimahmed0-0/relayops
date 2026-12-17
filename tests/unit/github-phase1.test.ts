import { afterEach, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';
import {
  ciRuns,
  compactGitHubLog,
  createIsolatedTestDb,
  extractFileCandidates,
  getOrFetchRepoFile,
  GitHubClient,
  GitHubTargetParseError,
  ingestCiRun,
  parseGitHubTarget,
  repoFileCache,
  seedWorkspace,
} from '@relayops/core';

function createMockFetch(handlers: Record<string, () => Response | Promise<Response>>): {
  fetchImpl: typeof fetch;
  calls: string[];
} {
  const calls: string[] = [];
  const fetchImpl = (async (input: string | URL | Request) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    calls.push(url);
    for (const [pattern, handler] of Object.entries(handlers)) {
      if (url.includes(pattern)) {
        return handler();
      }
    }
    return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
  }) as unknown as typeof fetch;

  return { fetchImpl, calls };
}

describe('Option A Phase 1: GitHub URL Parser, Log Compactor, Client & Cache (A1.1–A1.5)', () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const close = closers.pop();
      if (close) await close();
    }
  });

  it('A1.1: parses owner/repo, full repo URLs, run URLs, job URLs and rejects unsafe targets', () => {
    expect(parseGitHubTarget('fahimahmed0-0/relayops')).toEqual({
      owner: 'fahimahmed0-0',
      repo: 'relayops',
      kind: 'repo',
      canonicalUrl: 'https://github.com/fahimahmed0-0/relayops',
    });

    expect(
      parseGitHubTarget('https://github.com/vercel/next.js.git?tab=readme'),
    ).toEqual({
      owner: 'vercel',
      repo: 'next.js',
      kind: 'repo',
      canonicalUrl: 'https://github.com/vercel/next.js',
    });

    expect(
      parseGitHubTarget('https://github.com/fahimahmed0-0/relayops/actions/runs/49743165035'),
    ).toEqual({
      owner: 'fahimahmed0-0',
      repo: 'relayops',
      runId: '49743165035',
      kind: 'run',
      canonicalUrl: 'https://github.com/fahimahmed0-0/relayops/actions/runs/49743165035',
    });

    expect(
      parseGitHubTarget(
        'https://github.com/fahimahmed0-0/relayops/actions/runs/49743165035/job/153236411860',
      ),
    ).toEqual({
      owner: 'fahimahmed0-0',
      repo: 'relayops',
      runId: '49743165035',
      jobId: '153236411860',
      kind: 'job',
      canonicalUrl:
        'https://github.com/fahimahmed0-0/relayops/actions/runs/49743165035/job/153236411860',
    });

    const badTargets = [
      '',
      'http://github.com/owner/repo',
      'https://evil.com/owner/repo',
      'https://169.254.169.254/latest/meta-data',
      'https://raw.githubusercontent.com/owner/repo',
      'owner/../etc',
      'https://github.com/owner/repo/actions/runs/not-numeric',
    ];
    for (const bad of badTargets) {
      expect(() => parseGitHubTarget(bad)).toThrowError(GitHubTargetParseError);
    }
  });

  it('A1.2: handles 403 unauthenticated /logs gracefully via annotations & commit diff, and supports user paste or 200 logs', async () => {
    const sha = 'deadbeefcafebabe1234567890abcdef12345678';
    const { fetchImpl } = createMockFetch({
      '/actions/runs?per_page=15': () =>
        Response.json({
          workflow_runs: [
            {
              id: 5001,
              name: 'CI',
              head_branch: 'main',
              head_sha: 'aaaa',
              status: 'completed',
              conclusion: 'success',
              html_url: 'https://github.com/acme/api/actions/runs/5001',
              event: 'push',
            },
            {
              id: 5002,
              name: 'Typecheck & Test',
              head_branch: 'fix/guard',
              head_sha: sha,
              status: 'completed',
              conclusion: 'failure',
              html_url: 'https://github.com/acme/api/actions/runs/5002',
              event: 'pull_request',
            },
          ],
        }),
      '/actions/runs/5002/jobs': () =>
        Response.json({
          jobs: [
            {
              id: 7002,
              name: 'test-and-check',
              status: 'completed',
              conclusion: 'failure',
              html_url: 'https://github.com/acme/api/actions/runs/5002/job/7002',
              steps: [
                { name: 'Checkout', status: 'completed', conclusion: 'success', number: 1 },
                { name: 'npm run check', status: 'completed', conclusion: 'failure', number: 2 },
              ],
            },
          ],
        }),
      '/check-runs/7002/annotations': () =>
        Response.json([
          {
            path: 'src/index.ts',
            start_line: 14,
            end_line: 14,
            annotation_level: 'failure',
            message: "TS2532: Object is possibly 'undefined'.",
          },
        ]),
      [`/commits/${sha}`]: () =>
        Response.json({
          commit: { message: 'fix: trim username input' },
          files: [{ filename: 'src/index.ts', status: 'modified', additions: 2, deletions: 1 }],
        }),
      [`/git/trees/${sha}?recursive=1`]: () =>
        Response.json({
          tree: [
            { path: 'src', type: 'tree' },
            { path: 'src/index.ts', type: 'blob' },
            { path: 'package.json', type: 'blob' },
          ],
        }),
      '/actions/jobs/7002/logs': () => new Response('Forbidden', { status: 403 }),
    });

    const client = new GitHubClient({ fetchImpl });
    const target = parseGitHubTarget('acme/api');

    const fallbackCtx = await client.fetchRunContext(target);
    expect(fallbackCtx.githubRunId).toBe('5002');
    expect(fallbackCtx.githubJobId).toBe('7002');
    expect(fallbackCtx.logSource).toBe('check_annotations');
    expect(fallbackCtx.compactLog).toContain('src/index.ts:14');
    expect(fallbackCtx.treePaths).toEqual(['src/index.ts', 'package.json']);
    expect(fallbackCtx.logNote).toContain('HTTP 403');

    const pasteCtx = await client.fetchRunContext(target, {
      rawLogOverride: "##[group]Run tsc\nsrc/index.ts(14,3): error TS2532: Object is possibly 'undefined'.",
    });
    expect(pasteCtx.logSource).toBe('user_paste');
    expect(pasteCtx.fileCandidates[0]).toEqual({ filePath: 'src/index.ts', line: 14 });
  });

  it('A1.3: reads raw.githubusercontent.com files once and serves repeat reads from PGlite repo_file_cache', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, 'ws_cache_test');

    const { fetchImpl, calls } = createMockFetch({
      '/actions/runs/9001/jobs': () =>
        Response.json({
          jobs: [
            {
              id: 9901,
              name: 'check',
              status: 'completed',
              conclusion: 'failure',
              html_url: 'https://github.com/acme/repo/actions/runs/9001/job/9901',
              steps: [{ name: 'check', status: 'completed', conclusion: 'failure', number: 1 }],
            },
          ],
        }),
      '/actions/runs/9001': () =>
        Response.json({
          id: 9001,
          name: 'CI',
          head_branch: 'main',
          head_sha: 'cafebabe1234',
          status: 'completed',
          conclusion: 'failure',
          html_url: 'https://github.com/acme/repo/actions/runs/9001',
          event: 'push',
        }),
      '/actions/jobs/9901/logs': () =>
        new Response('src/app.ts(5,1): error TS2304: Cannot find name x.', { status: 200 }),
      'raw.githubusercontent.com/acme/repo/cafebabe1234/src/app.ts': () =>
        new Response('export const value = x + 1;\n', { status: 200 }),
    });

    const client = new GitHubClient({ fetchImpl, token: 'test-token-1234' });
    const ingested = await ingestCiRun(db, {
      workspaceId: 'ws_cache_test',
      input: { repoOrRunUrl: 'https://github.com/acme/repo/actions/runs/9001' },
      githubClient: client,
    });
    expect(ingested.logSource).toBe('github_api');

    const firstRead = await getOrFetchRepoFile(db, {
      workspaceId: 'ws_cache_test',
      ciRunId: ingested.ciRunId,
      filePath: 'src/app.ts',
      githubClient: client,
    });
    expect(firstRead.cached).toBe(false);
    expect(firstRead.content).toContain('export const value = x + 1;');

    const rawCallsAfterFirst = calls.filter((u) => u.includes('raw.githubusercontent.com')).length;
    expect(rawCallsAfterFirst).toBe(1);

    const secondRead = await getOrFetchRepoFile(db, {
      workspaceId: 'ws_cache_test',
      ciRunId: ingested.ciRunId,
      filePath: './src/app.ts',
      githubClient: client,
    });
    expect(secondRead.cached).toBe(true);
    expect(calls.filter((u) => u.includes('raw.githubusercontent.com')).length).toBe(1);

    await expect(
      getOrFetchRepoFile(db, {
        workspaceId: 'ws_cache_test',
        ciRunId: ingested.ciRunId,
        filePath: '../../etc/passwd',
        githubClient: client,
      }),
    ).rejects.toThrow(/Unsafe repository path/);
  });

  it('A1.4: strips BOM/ANSI/boilerplate from huge logs while preserving exact errors and file candidates', () => {
    const noiseLines = Array.from(
      { length: 900 },
      (_, idx) => `2026-12-16T07:00:01.000Z Installing dependency chunk #${idx} ${'x'.repeat(55)}`,
    );
    const hugeRaw = [
      '\uFEFF2026-12-16T07:00:00.000Z ##[group]Runner Image Provisioner',
      '2026-12-16T07:00:00.010Z Hosted Compute Agent eastus2',
      '2026-12-16T07:00:00.020Z ##[endgroup]',
      '2026-12-16T07:00:00.050Z ##[group]Install Dependencies',
      ...noiseLines,
      '2026-12-16T07:00:50.000Z ##[endgroup]',
      '2026-12-16T07:01:00.000Z ##[group]Run npm run check',
      "2026-12-16T07:01:02.100Z \x1B[31msrc/lib/format-user.ts(10,16): error TS2532: Object is possibly 'undefined'.\x1B[39m",
      '2026-12-16T07:01:02.200Z ##[error]Process completed with exit code 2.',
      '2026-12-16T07:01:02.201Z ##[endgroup]',
    ].join('\n');

    expect(hugeRaw.length).toBeGreaterThan(55_000);
    const compacted = compactGitHubLog(hugeRaw, 6000);
    expect(compacted.compactText.length).toBeLessThanOrEqual(6100);
    expect(compacted.compactText).not.toContain('\x1B[');
    expect(compacted.compactText).not.toContain('Hosted Compute Agent');
    expect(compacted.compactText).toContain('##[group]Run npm run check');
    expect(compacted.compactText).toContain('error TS2532');
    expect(compacted.fileCandidates).toEqual([{ filePath: 'src/lib/format-user.ts', line: 10 }]);

    const multiCandidates = extractFileCandidates(
      '❯ tests/discount.test.ts:12:5\nsrc/pricing/discount.ts:8:10',
    );
    expect(multiCandidates).toEqual([
      { filePath: 'tests/discount.test.ts', line: 12 },
      { filePath: 'src/pricing/discount.ts', line: 8 },
    ]);
  });

  it('A1.5: enforces strict multi-workspace isolation on ci_runs and repo_file_cache', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, 'ws_alpha');
    await seedWorkspace(db, 'ws_beta');

    const alpha = await ingestCiRun(db, {
      workspaceId: 'ws_alpha',
      input: { snapshotId: 'ts_missing_guard' },
    });
    const beta = await ingestCiRun(db, {
      workspaceId: 'ws_beta',
      input: { snapshotId: 'ci_prompt_injection' },
    });

    expect(alpha.injectionDetected).toBe(false);
    expect(beta.injectionDetected).toBe(true);

    const alphaRuns = await db.select().from(ciRuns).where(eq(ciRuns.workspaceId, 'ws_alpha'));
    const betaRuns = await db.select().from(ciRuns).where(eq(ciRuns.workspaceId, 'ws_beta'));
    expect(alphaRuns).toHaveLength(1);
    expect(betaRuns).toHaveLength(1);
    expect(alphaRuns[0]?.repo).toBe('relayops-demo-api');

    const alphaFiles = await db
      .select()
      .from(repoFileCache)
      .where(eq(repoFileCache.workspaceId, 'ws_alpha'));
    expect(alphaFiles.some((f) => f.filePath === 'src/lib/format-user.ts')).toBe(true);
    expect(alphaFiles.some((f) => f.filePath === '.github/workflows/ci.yml')).toBe(false);

    // Cross-workspace file lookup on Beta's ciRunId from Alpha must fail cleanly
    await expect(
      getOrFetchRepoFile(db, {
        workspaceId: 'ws_alpha',
        ciRunId: beta.ciRunId,
        filePath: 'tests/auth.test.ts',
      }),
    ).rejects.toThrow(/not found in workspace/);
  });
});
