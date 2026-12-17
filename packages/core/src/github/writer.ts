import { GitHubApiError } from './client';

export interface CreatePullRequestFile {
  filePath: string;
  content: string;
}

export interface CreatePullRequestResult {
  prNumber: number;
  prUrl: string;
  prBranch: string;
  commitSha: string;
}

export function redactSecret(text: string, secret?: string): string {
  if (!secret || secret.trim().length < 6) {
    return text;
  }
  const clean = secret.trim();
  return text.split(clean).join('[REDACTED_TOKEN]');
}

function encodeBranchRef(branch: string): string {
  return branch
    .replace(/^refs\/heads\//, '')
    .split('/')
    .map(encodeURIComponent)
    .join('/');
}

export class GitHubWriter {
  private readonly token: string;
  private readonly fetchImpl: typeof fetch;
  private readonly userAgent: string;
  private readonly timeoutMs: number;

  constructor(options: {
    token: string;
    fetchImpl?: typeof fetch;
    userAgent?: string;
    timeoutMs?: number;
  }) {
    const trimmed = options.token.trim();
    if (!trimmed) {
      throw new GitHubApiError(
        401,
        'ERR_GITHUB_TOKEN_REQUIRED',
        'A GitHub personal access token is required to create branches and Pull Requests.',
      );
    }
    this.token = trimmed;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.userAgent = options.userAgent ?? 'RelayOps-CI-ControlPlane/2.0';
    this.timeoutMs = options.timeoutMs ?? 15_000;
  }

  private async requestJson<T>(url: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
    const res = await this.fetchImpl(url, {
      method: init.method ?? 'GET',
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${this.token}`,
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': this.userAgent,
        ...(init.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (!res.ok) {
      const rawText = await res.text().catch(() => '');
      const safeDetail = redactSecret(rawText.slice(0, 200), this.token);
      if (res.status === 401 || res.status === 403) {
        throw new GitHubApiError(
          res.status,
          'ERR_GITHUB_WRITE_FORBIDDEN',
          `GitHub denied write permission (${res.status}) for ${url}. Ensure PAT has contents:write & pull_requests:write. ${safeDetail}`.trim(),
        );
      }
      throw new GitHubApiError(
        res.status,
        'ERR_GITHUB_WRITE_FAILED',
        `GitHub write request failed (${res.status}) at ${url}: ${safeDetail}`.trim(),
      );
    }

    return (await res.json()) as T;
  }

  async createPullRequestFromPatch(params: {
    owner: string;
    repo: string;
    targetBranch: string;
    prBranch: string;
    commitMessage: string;
    prTitle: string;
    prBody: string;
    files: CreatePullRequestFile[];
  }): Promise<CreatePullRequestResult> {
    const base = `https://api.github.com/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(params.repo)}`;

    // 1. Resolve target branch HEAD commit SHA
    const refRes = await this.requestJson<{ object: { sha: string } }>(
      `${base}/git/ref/heads/${encodeBranchRef(params.targetBranch)}`,
    );
    const baseCommitSha = refRes.object.sha;

    // 2. Fetch commit tree SHA
    const commitRes = await this.requestJson<{ tree: { sha: string } }>(
      `${base}/git/commits/${baseCommitSha}`,
    );
    const baseTreeSha = commitRes.tree.sha;

    // 3. Create blobs for each verified file
    const treeEntries = await Promise.all(
      params.files.map(async (file) => {
        const blob = await this.requestJson<{ sha: string }>(`${base}/git/blobs`, {
          method: 'POST',
          body: {
            content: file.content,
            encoding: 'utf-8',
          },
        });
        return {
          path: file.filePath,
          mode: '100644' as const,
          type: 'blob' as const,
          sha: blob.sha,
        };
      }),
    );

    // 4. Create tree rooted on baseTreeSha
    const newTree = await this.requestJson<{ sha: string }>(`${base}/git/trees`, {
      method: 'POST',
      body: {
        base_tree: baseTreeSha,
        tree: treeEntries,
      },
    });

    // 5. Create commit referencing newTree and parent baseCommitSha
    const newCommit = await this.requestJson<{ sha: string }>(`${base}/git/commits`, {
      method: 'POST',
      body: {
        message: params.commitMessage,
        tree: newTree.sha,
        parents: [baseCommitSha],
      },
    });

    // 6. Create fix branch ref
    await this.requestJson<{ ref: string }>(`${base}/git/refs`, {
      method: 'POST',
      body: {
        ref: `refs/heads/${params.prBranch}`,
        sha: newCommit.sha,
      },
    });

    // 7. Open Pull Request
    const pr = await this.requestJson<{ number: number; html_url: string }>(`${base}/pulls`, {
      method: 'POST',
      body: {
        title: params.prTitle,
        head: params.prBranch,
        base: params.targetBranch,
        body: params.prBody,
      },
    });

    return {
      prNumber: pr.number,
      prUrl: pr.html_url,
      prBranch: params.prBranch,
      commitSha: newCommit.sha,
    };
  }
}
