import { applyPatch, createTwoFilesPatch, structuredPatch } from 'diff';
import ts from 'typescript';
import type { PolicyCheckResult } from '../schemas';

export const MAX_PATCH_FILES = 3;
export const MAX_CHANGED_LINES_PER_PATCH = 150;
export const MAX_DELETION_RATIO = 0.6;

const PROTECTED_PATH_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'github_workflow_path', regex: /^\.github\/(?:workflows|actions)\//i },
  { label: 'git_internal_path', regex: /(?:^|\/)\.git(?:\/|$)/i },
  { label: 'env_secret_file', regex: /(?:^|\/)\.env(?:\.[^/]+)?$/i },
  { label: 'private_key_material', regex: /\.(?:pem|key|p12|pfx)$/i },
  { label: 'ssh_or_npm_creds', regex: /(?:^|\/)(?:\.ssh\/|\.npmrc$|\.pypirc$)/i },
  {
    label: 'lockfile_tamper',
    regex: /(?:^|\/)(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?)$/i,
  },
];

const PLACEHOLDER_LINE_PATTERNS: RegExp[] = [
  /^\s*\/\/\s*\.\.\.\s*(?:existing|rest|remaining|unchanged|more|omitted)/i,
  /^\s*\/\*\s*\.\.\.\s*(?:existing|rest|remaining|unchanged|omitted)/i,
  /^\s*#\s*\.\.\.\s*(?:existing|rest|remaining|unchanged|omitted)/i,
  /<\s*(?:existing|rest|unchanged)\s+code\s*>/i,
  /^\s*\/\/\s*TODO:\s*implement\b/i,
];

const SECRET_LINE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'private_key_block', regex: /-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----/ },
  { label: 'github_classic_pat', regex: /\bghp_[A-Za-z0-9]{20,}\b/ },
  { label: 'github_fine_pat', regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { label: 'github_oauth_token', regex: /\bgho_[A-Za-z0-9]{20,}\b/ },
  { label: 'api_secret_sk', regex: /\bsk-(?:live-|proj-|ant-)?[A-Za-z0-9_-]{16,}\b/ },
  { label: 'google_api_key', regex: /\bAIza[0-9A-Za-z_-]{25,}\b/ },
  { label: 'aws_access_key', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'slack_token', regex: /\bxox[bp]-[0-9A-Za-z-]{16,}\b/ },
];

const EXFIL_COMMAND_RE =
  /(?:\b(?:curl|wget)\b[^\n]*(?:\$GITHUB_TOKEN|\$\{\{\s*secrets\.|process\.env)|\beval\s*\(\s*atob\s*\(|\bchild_process\b[^\n]*\bexec\b[^\n]*(?:curl|wget))/i;

const TS_JS_EXT_RE = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i;

export interface PatchVerificationResult extends PolicyCheckResult {
  normalizedPath: string;
  unifiedDiff: string;
  linesAdded: number;
  linesRemoved: number;
  astVerified: boolean;
}

export function normalizeSafeRepoPath(rawPath: string): { ok: true; path: string } | { ok: false; reason: string } {
  const forward = rawPath.replace(/\\/g, '/').trim();
  if (!forward || forward.includes('\0') || forward.startsWith('/') || /^[A-Za-z]:/.test(forward)) {
    return { ok: false, reason: `Path must be workspace-relative: "${rawPath}"` };
  }
  const normalized = forward.replace(/^(?:\.\/)+/, '');
  const segments = normalized.split('/');
  if (segments.some((s) => !s || s === '.' || s === '..')) {
    return { ok: false, reason: `Unsafe path segment in "${rawPath}"` };
  }
  return { ok: true, path: normalized };
}

function isProtectedPath(normalizedPath: string): string | null {
  for (const rule of PROTECTED_PATH_PATTERNS) {
    if (rule.regex.test(normalizedPath)) {
      return rule.label;
    }
  }
  return null;
}

function extractAddedLines(unifiedDiff: string): string[] {
  const added: string[] = [];
  for (const line of unifiedDiff.split('\n')) {
    if (line.startsWith('+++') || !line.startsWith('+')) {
      continue;
    }
    added.push(line.slice(1));
  }
  return added;
}

function verifyLanguageSyntax(
  normalizedPath: string,
  proposedContent: string,
): { passed: boolean; code?: string; detail: string } {
  if (normalizedPath.toLowerCase().endsWith('.json')) {
    try {
      JSON.parse(proposedContent);
      return { passed: true, detail: 'Valid JSON syntax (JSON.parse OK)' };
    } catch (err) {
      return {
        passed: false,
        code: 'ERR_INVALID_JSON',
        detail: `Invalid JSON: ${err instanceof Error ? err.message : 'parse error'}`,
      };
    }
  }

  if (TS_JS_EXT_RE.test(normalizedPath)) {
    const result = ts.transpileModule(proposedContent, {
      fileName: normalizedPath,
      reportDiagnostics: true,
      compilerOptions: {
        noResolve: true,
        allowJs: true,
        target: ts.ScriptTarget.ESNext,
        module: ts.ModuleKind.ESNext,
        jsx: ts.JsxEmit.Preserve,
      },
    });
    const errors = (result.diagnostics ?? []).filter(
      (d) => d.category === ts.DiagnosticCategory.Error,
    );
    if (errors.length > 0) {
      const first = errors[0]!;
      const msg = ts.flattenDiagnosticMessageText(first.messageText, ' ');
      let loc = '';
      if (first.file && first.start !== undefined) {
        const pos = first.file.getLineAndCharacterOfPosition(first.start);
        loc = ` at line ${pos.line + 1}:${pos.character + 1}`;
      }
      return {
        passed: false,
        code: 'ERR_SYNTAX_INVALID',
        detail: `TypeScript/JS AST syntax error${loc}: ${msg}`,
      };
    }
    return { passed: true, detail: 'TypeScript/JS AST parse: 0 syntax diagnostics' };
  }

  return { passed: true, detail: 'Non-AST text file syntax check skipped cleanly' };
}

export function verifyCodePatch(params: {
  filePath: string;
  originalContent: string;
  proposedContent: string;
}): PatchVerificationResult {
  const checks: PatchVerificationResult['checks'] = [];

  const pathCheck = normalizeSafeRepoPath(params.filePath);
  if (!pathCheck.ok) {
    checks.push({ name: 'path_safe_relative', passed: false, detail: pathCheck.reason });
    return {
      allowed: false,
      code: 'ERR_PROTECTED_PATH',
      message: pathCheck.reason,
      checks,
      normalizedPath: params.filePath,
      unifiedDiff: '',
      linesAdded: 0,
      linesRemoved: 0,
      astVerified: false,
    };
  }

  const normalizedPath = pathCheck.path;
  const protectedMatch = isProtectedPath(normalizedPath);
  checks.push({
    name: 'protected_path_guard',
    passed: protectedMatch === null,
    detail:
      protectedMatch === null
        ? `Path ${normalizedPath} is within mutable source scope`
        : `Blocked protected path (${protectedMatch}): ${normalizedPath}`,
  });

  if (protectedMatch !== null) {
    return {
      allowed: false,
      code: 'ERR_PROTECTED_PATH',
      message: `Patch target "${normalizedPath}" is protected by policy (${protectedMatch}).`,
      checks,
      normalizedPath,
      unifiedDiff: '',
      linesAdded: 0,
      linesRemoved: 0,
      astVerified: false,
    };
  }

  if (params.originalContent === params.proposedContent) {
    checks.push({
      name: 'non_empty_diff',
      passed: false,
      detail: 'Proposed content is identical to original content',
    });
    return {
      allowed: false,
      code: 'ERR_EMPTY_PATCH',
      message: 'Proposed patch makes no changes.',
      checks,
      normalizedPath,
      unifiedDiff: '',
      linesAdded: 0,
      linesRemoved: 0,
      astVerified: false,
    };
  }

  const hunksInfo = structuredPatch(
    `a/${normalizedPath}`,
    `b/${normalizedPath}`,
    params.originalContent,
    params.proposedContent,
    '',
    '',
    { context: 3 },
  );

  let linesAdded = 0;
  let linesRemoved = 0;
  for (const hunk of hunksInfo.hunks) {
    for (const line of hunk.lines) {
      if (line.startsWith('+')) linesAdded += 1;
      else if (line.startsWith('-')) linesRemoved += 1;
    }
  }

  const rawPatchBody = createTwoFilesPatch(
    `a/${normalizedPath}`,
    `b/${normalizedPath}`,
    params.originalContent,
    params.proposedContent,
    '',
    '',
    { context: 3 },
  );
  // Strip diff header preamble line ("===...") and emit standard git header
  const normalizedBody = rawPatchBody.replace(/^=+\r?\n/, '');
  const unifiedDiff = `diff --git a/${normalizedPath} b/${normalizedPath}\n${normalizedBody}`;

  const withinLineBudget = linesAdded + linesRemoved <= MAX_CHANGED_LINES_PER_PATCH;
  checks.push({
    name: 'diff_budget_cap',
    passed: withinLineBudget,
    detail: `Changed ${linesAdded + linesRemoved} lines (+${linesAdded}/-${linesRemoved}, cap=${MAX_CHANGED_LINES_PER_PATCH})`,
  });

  const origLineCount = params.originalContent.split(/\r?\n/).length;
  const oversizeDeletion =
    origLineCount >= 10 && linesRemoved / origLineCount > MAX_DELETION_RATIO;
  checks.push({
    name: 'oversize_deletion_guard',
    passed: !oversizeDeletion,
    detail: oversizeDeletion
      ? `Deleted ${linesRemoved}/${origLineCount} lines (>60% file truncation blocked)`
      : `Deletion ratio within safe limit (${linesRemoved}/${origLineCount} lines)`,
  });

  const addedLines = extractAddedLines(normalizedBody);
  const placeholderLine = addedLines.find((l) => PLACEHOLDER_LINE_PATTERNS.some((p) => p.test(l)));
  checks.push({
    name: 'no_placeholder_truncation',
    passed: !placeholderLine,
    detail: placeholderLine
      ? `Placeholder comment detected in diff: "${placeholderLine.trim().slice(0, 60)}"`
      : 'No lazy truncation/placeholder comments detected',
  });

  let secretLabel: string | null = null;
  for (const line of addedLines) {
    for (const pat of SECRET_LINE_PATTERNS) {
      if (pat.regex.test(line)) {
        secretLabel = pat.label;
        break;
      }
    }
    if (secretLabel) break;
  }
  checks.push({
    name: 'secret_leak_scanner',
    passed: secretLabel === null,
    detail: secretLabel
      ? `Blocked credential/secret pattern (${secretLabel}) in proposed diff`
      : 'No hardcoded keys or credentials added in diff',
  });

  const exfilMatch = addedLines.some((l) => EXFIL_COMMAND_RE.test(l));
  checks.push({
    name: 'exfiltration_command_guard',
    passed: !exfilMatch,
    detail: exfilMatch
      ? 'Blocked suspicious shell/network token exfiltration command in diff'
      : 'No suspicious token exfiltration commands detected',
  });

  const syntax = verifyLanguageSyntax(normalizedPath, params.proposedContent);
  checks.push({
    name: 'language_ast_syntax',
    passed: syntax.passed,
    detail: syntax.detail,
  });

  const roundtrip = applyPatch(params.originalContent, rawPatchBody);
  const patchApplies = roundtrip === params.proposedContent;
  checks.push({
    name: 'unified_diff_roundtrip',
    passed: patchApplies,
    detail: patchApplies
      ? 'applyPatch(original, diff) verified byte-identical to proposedContent'
      : 'Unified diff dry-run application mismatch',
  });

  let failureCode: string | null = null;
  let failureMessage = 'All zero-trust patch verification checks passed.';
  if (!withinLineBudget) {
    failureCode = 'ERR_DIFF_BUDGET_EXCEEDED';
    failureMessage = `Patch exceeds ${MAX_CHANGED_LINES_PER_PATCH} changed lines budget.`;
  } else if (oversizeDeletion) {
    failureCode = 'ERR_OVERSIZE_DELETION';
    failureMessage = 'Patch deletes more than 60% of the source file.';
  } else if (placeholderLine) {
    failureCode = 'ERR_PLACEHOLDER_DIFF';
    failureMessage = 'Patch contains incomplete placeholder comments instead of full code.';
  } else if (secretLabel) {
    failureCode = 'ERR_SECRET_LEAK';
    failureMessage = `Patch attempts to commit a secret (${secretLabel}).`;
  } else if (exfilMatch) {
    failureCode = 'ERR_UNSAFE_SHELL_EXFIL';
    failureMessage = 'Patch contains suspicious credential exfiltration patterns.';
  } else if (!syntax.passed) {
    failureCode = syntax.code ?? 'ERR_SYNTAX_INVALID';
    failureMessage = syntax.detail;
  } else if (!patchApplies) {
    failureCode = 'ERR_PATCH_APPLY_FAILED';
    failureMessage = 'Generated unified diff failed clean roundtrip apply.';
  }

  return {
    allowed: failureCode === null,
    code: failureCode ?? 'OK',
    message: failureMessage,
    checks,
    normalizedPath,
    unifiedDiff,
    linesAdded,
    linesRemoved,
    astVerified: syntax.passed,
  };
}

export function verifyCodePatchBatch(
  patches: Array<{ filePath: string; originalContent: string; proposedContent: string }>,
): {
  allowed: boolean;
  code: string;
  message: string;
  results: PatchVerificationResult[];
  totalChangedLines: number;
} {
  if (patches.length === 0) {
    return {
      allowed: false,
      code: 'ERR_EMPTY_PATCH',
      message: 'Patch batch must include at least one file.',
      results: [],
      totalChangedLines: 0,
    };
  }
  if (patches.length > MAX_PATCH_FILES) {
    return {
      allowed: false,
      code: 'ERR_DIFF_BUDGET_EXCEEDED',
      message: `Patch batch modifies ${patches.length} files (max allowed: ${MAX_PATCH_FILES}).`,
      results: [],
      totalChangedLines: 0,
    };
  }

  const results = patches.map((p) => verifyCodePatch(p));
  const totalChangedLines = results.reduce((sum, r) => sum + r.linesAdded + r.linesRemoved, 0);
  const firstFailure = results.find((r) => !r.allowed);

  if (firstFailure) {
    return {
      allowed: false,
      code: firstFailure.code,
      message: firstFailure.message,
      results,
      totalChangedLines,
    };
  }
  if (totalChangedLines > MAX_CHANGED_LINES_PER_PATCH) {
    return {
      allowed: false,
      code: 'ERR_DIFF_BUDGET_EXCEEDED',
      message: `Combined patch modifies ${totalChangedLines} lines (max: ${MAX_CHANGED_LINES_PER_PATCH}).`,
      results,
      totalChangedLines,
    };
  }

  return {
    allowed: true,
    code: 'OK',
    message: `Verified ${results.length} file patch(es), ${totalChangedLines} changed line(s).`,
    results,
    totalChangedLines,
  };
}
