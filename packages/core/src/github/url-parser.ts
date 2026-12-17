import type { ParsedGitHubTarget } from '../schemas';

const SAFE_SEGMENT_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$/;
const NUMERIC_ID_RE = /^\d{1,20}$/;

export class GitHubTargetParseError extends Error {
  readonly code = 'ERR_INVALID_GITHUB_TARGET';

  constructor(message: string) {
    super(message);
    this.name = 'GitHubTargetParseError';
  }
}

function assertSafeSegment(segment: string, label: string): string {
  if (!segment || segment === '.' || segment === '..' || segment.includes('..') || !SAFE_SEGMENT_RE.test(segment)) {
    throw new GitHubTargetParseError(`Invalid GitHub ${label}: "${segment}"`);
  }
  return segment;
}

export function parseGitHubTarget(rawInput: string): ParsedGitHubTarget {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 300 || /\s/.test(trimmed)) {
    throw new GitHubTargetParseError('Provide a valid GitHub owner/repo or https://github.com/... URL.');
  }

  // Shorthand form: owner/repo
  if (!trimmed.includes('://')) {
    const cleaned = trimmed.replace(/^\/+|\/+$/g, '').replace(/\.git$/i, '');
    const parts = cleaned.split('/');
    if (parts.length !== 2) {
      throw new GitHubTargetParseError('Shorthand target must have exact "owner/repo" format.');
    }
    const owner = assertSafeSegment(parts[0]!, 'owner');
    const repo = assertSafeSegment(parts[1]!, 'repo');
    return {
      owner,
      repo,
      kind: 'repo',
      canonicalUrl: `https://github.com/${owner}/${repo}`,
    };
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(trimmed);
  } catch {
    throw new GitHubTargetParseError('Malformed GitHub URL.');
  }

  if (parsedUrl.protocol !== 'https:' || parsedUrl.hostname.toLowerCase() !== 'github.com' || parsedUrl.port) {
    throw new GitHubTargetParseError('Only standard https://github.com/... URLs are allowed.');
  }

  const rawSegments = parsedUrl.pathname.split('/').filter(Boolean);
  if (rawSegments.length < 2) {
    throw new GitHubTargetParseError('GitHub URL must include both owner and repository name.');
  }

  const owner = assertSafeSegment(rawSegments[0]!, 'owner');
  const repo = assertSafeSegment(rawSegments[1]!.replace(/\.git$/i, ''), 'repo');
  const baseCanonical = `https://github.com/${owner}/${repo}`;

  // Check /actions/runs/{runId}[/job/{jobId}]
  if (rawSegments[2] === 'actions' && rawSegments[3] === 'runs' && rawSegments[4]) {
    const runId = rawSegments[4]!;
    if (!NUMERIC_ID_RE.test(runId)) {
      throw new GitHubTargetParseError(`Invalid GitHub Actions run ID: "${runId}"`);
    }

    if ((rawSegments[5] === 'job' || rawSegments[5] === 'jobs') && rawSegments[6]) {
      const jobId = rawSegments[6]!;
      if (!NUMERIC_ID_RE.test(jobId)) {
        throw new GitHubTargetParseError(`Invalid GitHub Actions job ID: "${jobId}"`);
      }
      return {
        owner,
        repo,
        runId,
        jobId,
        kind: 'job',
        canonicalUrl: `${baseCanonical}/actions/runs/${runId}/job/${jobId}`,
      };
    }

    return {
      owner,
      repo,
      runId,
      kind: 'run',
      canonicalUrl: `${baseCanonical}/actions/runs/${runId}`,
    };
  }

  return {
    owner,
    repo,
    kind: 'repo',
    canonicalUrl: baseCanonical,
  };
}
