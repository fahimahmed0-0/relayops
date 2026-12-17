import type { LogSource, ParsedGitHubTarget } from '../schemas';
import { compactGitHubLog } from './log-compactor';

export class GitHubApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly rateLimitRemaining?: number;
  readonly rateLimitResetAt?: string;

  constructor(
    status: number,
    code: string,
    message: string,
    meta?: { rateLimitRemaining?: number; rateLimitResetAt?: string },
  ) {
    super(message);
    this.name = 'GitHubApiError';
    this.status = status;
    this.code = code;
    this.rateLimitRemaining = meta?.rateLimitRemaining;
    this.rateLimitResetAt = meta?.rateLimitResetAt;
  }
}

export interface GitHubWorkflowRun {
  id: number;
  name: string | null;
  head_branch: string | null;
  head_sha: string;
  status: string | null;
  conclusion: string | null;
  html_url: string;
  event: string;
  run_attempt?: number;
  pull_requests?: Array<{ number: number; url: string }>;
}

export interface GitHubJobStep {
  name: string;
  status: string;
  conclusion: string | null;
  number: number;
}

export interface GitHubJob {
  id: number;
  name: string;
  status: string;
  conclusion: string | null;
  html_url: string;
  steps?: GitHubJobStep[];
}

export interface GitHubAnnotation {
  path: string;
  start_line: number;
  end_line: number;
  annotation_level: string | null;
  message: string;
  title?: string | null;
}

export interface GitHubCommitFile {
  filename: string;
  status: string;
  additions: number;
  deletions: number;
  patch?: string;
}

export interface GitHubRunContext {
  owner: string;
  repo: string;
  githubRunId: string;
  githubJobId: string | null;
  headSha: string;
  headBranch: string;
  workflowName: string;
  conclusion: string;
  htmlUrl: string;
  commitMessage: string;
  changedFiles: GitHubCommitFile[];
  annotations: GitHubAnnotation[];
  failingSteps: GitHubJobStep[];
  treePaths: string[];
  logSource: LogSource;
  compactLog: string;
  fileCandidates: Array<{ filePath: string; line?: number }>;
  logNote?: string;
  rateLimitRemaining?: number;
}

export interface GitHubClientOptions {
  token?: string;
  fetchImpl?: typeof fetch;
  userAgent?: string;
  timeoutMs?: number;
}

const MAX_RAW_FILE_BYTES = 65_536;

function encodeGitHubPath(filePath: string): string {
  const normalized = filePath
    .replace(/\\/g, '/')
    .replace(/^\/+/, '')
    .replace(/^(?:\.\/)+/, '');
  if (!normalized || normalized.includes('\0') || normalized.split('/').includes('..')) {
    throw new GitHubApiError(400, 'ERR_INVALID_FILE_PATH', `Unsafe repository path: "${filePath}"`);
  }
  return normalized.split('/').map(encodeURIComponent).join('/');
}

function parseRateLimitHeaders(res: Response): {
  rateLimitRemaining?: number;
  rateLimitResetAt?: string;
} {
  const remHeader = res.headers.get('x-ratelimit-remaining');
  const resetHeader = res.headers.get('x-ratelimit-reset');
  const remaining = remHeader !== null ? Number.parseInt(remHeader, 10) : undefined;
  const resetSec = resetHeader !== null ? Number.parseInt(resetHeader, 10) : undefined;
  return {
    ...(remaining !== undefined && Number.isFinite(remaining) ? { rateLimitRemaining: remaining } : {}),
    ...(resetSec !== undefined && Number.isFinite(resetSec)
      ? { rateLimitResetAt: new Date(resetSec * 1000).toISOString() }
      : {}),
  };
}

export class GitHubClient {
  private readonly token?: string;
  private readonly fetchImpl: typeof fetch;
  private readonly userAgent: string;
  private readonly timeoutMs: number;

  constructor(options: GitHubClientOptions = {}) {
    this.token = options.token?.trim() || undefined;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.userAgent = options.userAgent ?? 'RelayOps-CI-ControlPlane/2.0';
    this.timeoutMs = options.timeoutMs ?? 12_000;
  }

  private buildHeaders(extra?: Record<string, string>): Record<string, string> {
    return {
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': this.userAgent,
      ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
      ...extra,
    };
  }

  private async requestJson<T>(url: string, allow404 = false): Promise<{
    data: T | null;
    status: number;
    rateLimitRemaining?: number;
  }> {
    const res = await this.fetchImpl(url, {
      headers: this.buildHeaders(),
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    const rateMeta = parseRateLimitHeaders(res);

    if (res.status === 404 && allow404) {
      return { data: null, status: 404, ...rateMeta };
    }

    if (!res.ok) {
      if (res.status === 403 && rateMeta.rateLimitRemaining === 0) {
        throw new GitHubApiError(
          403,
          'ERR_GITHUB_RATE_LIMIT',
          `GitHub API rate limit exhausted (resets at ${rateMeta.rateLimitResetAt ?? 'unknown'}). Provide a fine-grained PAT or paste logs manually.`,
          rateMeta,
        );
      }
      if (res.status === 404) {
        throw new GitHubApiError(
          404,
          'ERR_GITHUB_NOT_FOUND',
          `GitHub resource not found: ${url} (must be public unless a valid PAT is provided).`,
          rateMeta,
        );
      }
      if (res.status === 401) {
        throw new GitHubApiError(
          401,
          'ERR_GITHUB_UNAUTHORIZED',
          'GitHub authentication failed. Check that your fine-grained PAT is valid and not expired.',
          rateMeta,
        );
      }
      throw new GitHubApiError(
        res.status,
        'ERR_GITHUB_HTTP',
        `GitHub API request failed with HTTP ${res.status} for ${url}`,
        rateMeta,
      );
    }

    const data = (await res.json()) as T;
    return { data, status: res.status, ...rateMeta };
  }

  async fetchRunContext(
    target: ParsedGitHubTarget,
    options?: { rawLogOverride?: string },
  ): Promise<GitHubRunContext> {
    const base = `https://api.github.com/repos/${target.owner}/${target.repo}`;
    let run: GitHubWorkflowRun;
    let lastRemaining: number | undefined;

    if (target.runId) {
      const runRes = await this.requestJson<GitHubWorkflowRun>(`${base}/actions/runs/${target.runId}`);
      run = runRes.data!;
      lastRemaining = runRes.rateLimitRemaining;
    } else {
      const listRes = await this.requestJson<{ workflow_runs: GitHubWorkflowRun[] }>(
        `${base}/actions/runs?per_page=15`,
      );
      lastRemaining = listRes.rateLimitRemaining;
      const runs = listRes.data?.workflow_runs ?? [];
      if (runs.length === 0) {
        throw new GitHubApiError(
          404,
          'ERR_NO_WORKFLOW_RUNS',
          `Repository ${target.owner}/${target.repo} has no GitHub Actions workflow runs.`,
        );
      }
      const failedRun = runs.find(
        (r) =>
          r.conclusion === 'failure' ||
          r.conclusion === 'timed_out' ||
          r.conclusion === 'action_required',
      );
      if (failedRun) {
        run = failedRun;
      } else {
        const failedOnlyRes = await this.requestJson<{ workflow_runs: GitHubWorkflowRun[] }>(
          `${base}/actions/runs?status=failure&per_page=5`,
          true,
        ).catch(() => ({ data: null, rateLimitRemaining: undefined }));
        const historicalFailure = failedOnlyRes.data?.workflow_runs?.[0];
        run =
          historicalFailure ??
          runs.find((r) => r.status === 'completed' && r.conclusion !== 'skipped') ??
          runs[0]!;
      }
    }

    const jobsRes = await this.requestJson<{ jobs: GitHubJob[] }>(
      `${base}/actions/runs/${run.id}/jobs?per_page=30`,
    );
    lastRemaining = jobsRes.rateLimitRemaining ?? lastRemaining;
    const jobs = jobsRes.data?.jobs ?? [];

    const selectedJob =
      (target.jobId ? jobs.find((j) => String(j.id) === target.jobId) : undefined) ??
      jobs.find((j) => j.conclusion === 'failure' || j.conclusion === 'timed_out') ??
      jobs.find((j) => j.conclusion !== 'skipped') ??
      jobs[0] ??
      null;

    const failingSteps = (selectedJob?.steps ?? []).filter(
      (s) => s.conclusion === 'failure' || s.conclusion === 'timed_out',
    );

    const [annotationsRes, commitRes, treeRes] = await Promise.all([
      selectedJob
        ? this.requestJson<GitHubAnnotation[]>(
            `${base}/check-runs/${selectedJob.id}/annotations`,
            true,
          ).catch(() => ({ data: [] as GitHubAnnotation[], status: 403 }))
        : Promise.resolve({ data: [] as GitHubAnnotation[], status: 200 }),
      this.requestJson<{ commit?: { message?: string }; files?: GitHubCommitFile[] }>(
        `${base}/commits/${run.head_sha}`,
        true,
      ).catch(() => ({ data: null, status: 404 })),
      this.requestJson<{ tree?: Array<{ path: string; type: string }> }>(
        `${base}/git/trees/${run.head_sha}?recursive=1`,
        true,
      ).catch(() => ({ data: null, status: 404 })),
    ]);

    const annotations = annotationsRes.data ?? [];
    const commitMessage = commitRes.data?.commit?.message ?? '';
    const changedFiles = commitRes.data?.files ?? [];
    const treePaths = (treeRes.data?.tree ?? [])
      .filter((entry) => entry.type === 'blob')
      .map((entry) => entry.path)
      .slice(0, 2000);

    // Attempt raw job log download when job ID exists; GitHub returns HTTP 403 unauthenticated
    let rawLogText: string | null = null;
    let logNote: string | undefined;
    if (selectedJob) {
      try {
        const logRes = await this.fetchImpl(`${base}/actions/jobs/${selectedJob.id}/logs`, {
          headers: this.buildHeaders({ Accept: '*/*' }),
          signal: AbortSignal.timeout(this.timeoutMs),
        });
        if (logRes.ok) {
          rawLogText = await logRes.text();
        } else if (logRes.status === 403 || logRes.status === 401) {
          logNote =
            'GitHub returned HTTP 403 for raw job logs (requires token/actions:read). Used job steps, check annotations, and commit diff fallback.';
        } else {
          logNote = `Raw job log fetch returned HTTP ${logRes.status}; using structured telemetry fallback.`;
        }
      } catch (err) {
        logNote = `Raw job log fetch failed (${err instanceof Error ? err.message : 'network error'}); using structured fallback.`;
      }
    }

    let logSource: LogSource;
    let compacted;
    if (rawLogText && rawLogText.trim().length > 0) {
      logSource = 'github_api';
      compacted = compactGitHubLog(rawLogText);
    } else if (options?.rawLogOverride && options.rawLogOverride.trim().length > 0) {
      logSource = 'user_paste';
      compacted = compactGitHubLog(options.rawLogOverride);
    } else {
      logSource = 'check_annotations';
      const fallbackText = buildStructuredFallbackLog({
        workflowName: run.name ?? 'CI',
        conclusion: run.conclusion ?? run.status ?? 'unknown',
        jobName: selectedJob?.name ?? 'unknown-job',
        failingSteps,
        annotations,
        commitMessage,
        changedFiles,
      });
      compacted = compactGitHubLog(fallbackText);
    }

    return {
      owner: target.owner,
      repo: target.repo,
      githubRunId: String(run.id),
      githubJobId: selectedJob ? String(selectedJob.id) : null,
      headSha: run.head_sha,
      headBranch: run.head_branch ?? 'main',
      workflowName: run.name ?? 'CI Workflow',
      conclusion: run.conclusion ?? run.status ?? 'unknown',
      htmlUrl: run.html_url,
      commitMessage,
      changedFiles,
      annotations,
      failingSteps,
      treePaths,
      logSource,
      compactLog: compacted.compactText,
      fileCandidates: compacted.fileCandidates,
      ...(logNote ? { logNote } : {}),
      ...(lastRemaining !== undefined ? { rateLimitRemaining: lastRemaining } : {}),
    };
  }

  async fetchDefaultBranchContext(target: ParsedGitHubTarget): Promise<GitHubRunContext> {
    const base = `https://api.github.com/repos/${target.owner}/${target.repo}`;
    const repoRes = await this.requestJson<{ default_branch?: string }>(base);
    const branch = repoRes.data?.default_branch || 'main';
    const treeRes = await this.requestJson<{
      sha?: string;
      tree?: Array<{ path: string; type: string }>;
    }>(`${base}/git/trees/${encodeURIComponent(branch)}?recursive=1`, true);

    return {
      owner: target.owner,
      repo: target.repo,
      githubRunId: '0',
      githubJobId: null,
      headSha: treeRes.data?.sha ?? branch,
      headBranch: branch,
      workflowName: 'Repository Audit',
      conclusion: 'audited',
      htmlUrl: `https://github.com/${target.owner}/${target.repo}`,
      commitMessage: `Direct inspection of ${branch} tree`,
      changedFiles: [],
      annotations: [],
      failingSteps: [],
      treePaths: (treeRes.data?.tree ?? [])
        .filter((entry) => entry.type === 'blob')
        .map((entry) => entry.path)
        .slice(0, 2000),
      logSource: 'check_annotations',
      compactLog: '',
      fileCandidates: [],
      ...(treeRes.rateLimitRemaining !== undefined
        ? { rateLimitRemaining: treeRes.rateLimitRemaining }
        : {}),
    };
  }

  async fetchRawFile(
    owner: string,
    repo: string,
    sha: string,
    filePath: string,
  ): Promise<{ content: string; byteLength: number; truncated: boolean }> {
    const encoded = encodeGitHubPath(filePath);
    const rawUrl = `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(sha)}/${encoded}`;

    const rawRes = await this.fetchImpl(rawUrl, {
      headers: { 'User-Agent': this.userAgent },
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    let text: string | null = null;
    if (rawRes.ok) {
      text = await rawRes.text();
    } else if ((rawRes.status === 404 || rawRes.status === 403) && this.token) {
      const apiUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encoded}?ref=${encodeURIComponent(sha)}`;
      const apiRes = await this.fetchImpl(apiUrl, {
        headers: this.buildHeaders({ Accept: 'application/vnd.github.raw+json' }),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (apiRes.ok) {
        text = await apiRes.text();
      }
    }

    if (text === null) {
      throw new GitHubApiError(
        404,
        'ERR_GITHUB_FILE_NOT_FOUND',
        `Could not read ${filePath} at ${sha.slice(0, 7)} from ${owner}/${repo}.`,
      );
    }

    const totalBytes = Buffer.byteLength(text, 'utf8');
    if (totalBytes <= MAX_RAW_FILE_BYTES) {
      return { content: text, byteLength: totalBytes, truncated: false };
    }

    const sliced = Buffer.from(text, 'utf8').subarray(0, MAX_RAW_FILE_BYTES).toString('utf8');
    return { content: sliced, byteLength: totalBytes, truncated: true };
  }
}

function buildStructuredFallbackLog(params: {
  workflowName: string;
  conclusion: string;
  jobName: string;
  failingSteps: GitHubJobStep[];
  annotations: GitHubAnnotation[];
  commitMessage: string;
  changedFiles: GitHubCommitFile[];
}): string {
  const lines: string[] = [
    `##[group]Workflow Telemetry: ${params.workflowName} (${params.conclusion})`,
    `Job: ${params.jobName}`,
  ];

  if (params.failingSteps.length > 0) {
    lines.push('Failing Steps:');
    for (const s of params.failingSteps) {
      lines.push(`##[error]Step ${s.number}: ${s.name} -> ${s.conclusion}`);
    }
  }

  if (params.annotations.length > 0) {
    lines.push('Check Annotations:');
    for (const a of params.annotations.slice(0, 20)) {
      lines.push(`##[error]${a.path}:${a.start_line}: ${a.message}`);
    }
  }

  if (params.commitMessage) {
    lines.push(`Commit: ${params.commitMessage.split('\n')[0]}`);
  }

  if (params.changedFiles.length > 0) {
    lines.push('Changed Files in Failing Commit:');
    for (const f of params.changedFiles.slice(0, 10)) {
      lines.push(`- ${f.filename} (+${f.additions}/-${f.deletions})`);
      if (f.patch) {
        lines.push(f.patch.slice(0, 800));
      }
    }
  }

  lines.push('##[endgroup]');
  return lines.join('\n');
}
