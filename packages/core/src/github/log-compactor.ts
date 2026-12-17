const ANSI_ESCAPE_RE = /\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\))/g;
const RUNNER_TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s?/;

const BOILERPLATE_GROUPS = [
  'runner image provisioner',
  'operating system',
  'runner image',
  'github token permissions',
  'preparing the workflow run',
  'getting source',
  'post checkout',
  'complete job',
  'cleaning up orphan processes',
];

const ERROR_SIGNAL_PATTERNS = [
  /##\[error\]/i,
  /\berror TS\d+:/,
  /\b(?:SyntaxError|TypeError|ReferenceError|RangeError|AssertionError):/,
  /^\s*(?:FAIL|ERR!|ERROR)\b/,
  /Process completed with exit code [1-9]\d*/i,
  /\b(?:Expected|Received):/,
  /Cannot find (?:module|package|name)/i,
  /Module not found/i,
  /AssertionError/i,
  /Test Files\s+\d+\s+failed/i,
];

export interface CompactLogResult {
  compactText: string;
  totalRawLines: number;
  keptLines: number;
  truncated: boolean;
  fileCandidates: Array<{ filePath: string; line?: number }>;
}

export function stripAnsiAndTimestamps(rawText: string): string[] {
  const withoutBom = rawText.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  const cleanAnsi = withoutBom.replace(ANSI_ESCAPE_RE, '');
  return cleanAnsi.split('\n').map((line) => line.replace(RUNNER_TIMESTAMP_RE, ''));
}

export function extractFileCandidates(text: string): Array<{ filePath: string; line?: number }> {
  const seen = new Map<string, number | undefined>();
  const patterns = [
    // tsc format: path/to/file.ts(42,10): error TS...
    /(?:^|[\s"'`(])([A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+\.(?:ts|tsx|js|jsx|mjs|cjs|json))\((\d+),\d+\)/g,
    // Vitest / Node / ESLint format: path/to/file.ts:42:10
    /(?:^|[\s"'`(])(?:\.\/)?([A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+\.(?:ts|tsx|js|jsx|mjs|cjs|json))(?::(\d+)(?::\d+)?)?/g,
  ];

  for (const regex of patterns) {
    for (const match of text.matchAll(regex)) {
      const candidate = match[1]?.replace(/^\.\//, '');
      const lineNum = match[2] ? Number.parseInt(match[2], 10) : undefined;
      if (!candidate || candidate.includes('node_modules/') || candidate.startsWith('http')) {
        continue;
      }
      if (!seen.has(candidate)) {
        seen.set(candidate, Number.isFinite(lineNum) ? lineNum : undefined);
      }
    }
  }

  return Array.from(seen.entries()).map(([filePath, line]) => ({
    filePath,
    ...(line !== undefined ? { line } : {}),
  }));
}

export function compactGitHubLog(rawText: string, maxChars = 6000): CompactLogResult {
  const lines = stripAnsiAndTimestamps(rawText);
  const groupForLine = new Array<string>(lines.length).fill('');
  let currentGroup = '';

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (line.startsWith('##[group]')) {
      currentGroup = line.slice('##[group]'.length).trim();
    } else if (line.startsWith('##[endgroup]')) {
      currentGroup = '';
    }
    groupForLine[i] = currentGroup;
  }

  const keepIndices = new Set<number>();
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    const isSignal = ERROR_SIGNAL_PATTERNS.some((pattern) => pattern.test(line));
    if (!isSignal) {
      continue;
    }

    const start = Math.max(0, i - 6);
    const end = Math.min(lines.length - 1, i + 14);
    for (let j = start; j <= end; j += 1) {
      const grp = groupForLine[j]?.toLowerCase() ?? '';
      if (j !== i && BOILERPLATE_GROUPS.some((b) => grp.includes(b))) {
        continue;
      }
      keepIndices.add(j);
    }
  }

  let selectedLines: string[];
  if (keepIndices.size === 0) {
    selectedLines = lines
      .filter((line) => {
        const trimmed = line.trim();
        return trimmed.length > 0 && trimmed !== '##[endgroup]';
      })
      .slice(-80);
  } else {
    const sorted = Array.from(keepIndices).sort((a, b) => a - b);
    selectedLines = [];
    let lastIndex = -1;
    let lastAddedGroup = '';

    for (const idx of sorted) {
      const grp = groupForLine[idx] ?? '';
      if (grp && grp !== lastAddedGroup) {
        selectedLines.push(`##[group]${grp}`);
        lastAddedGroup = grp;
      } else if (lastIndex !== -1 && idx - lastIndex > 1) {
        selectedLines.push('...');
      }
      const lineText = lines[idx]!;
      if (lineText.trim() !== '##[endgroup]') {
        selectedLines.push(lineText);
      }
      lastIndex = idx;
    }
  }

  let compactText = selectedLines.join('\n').trim();
  let truncated = false;
  if (compactText.length > maxChars) {
    const omitted = compactText.length - maxChars;
    compactText = `${compactText.slice(0, maxChars).trimEnd()}\n...[TRUNCATED ${omitted} chars]`;
    truncated = true;
  }

  return {
    compactText,
    totalRawLines: lines.length,
    keptLines: selectedLines.length,
    truncated,
    fileCandidates: extractFileCandidates(compactText),
  };
}
