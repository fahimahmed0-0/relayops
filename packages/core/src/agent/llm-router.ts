import { CI_TOOL_DEFINITIONS } from '../mcp/ci-tools';
import { z } from 'zod';

export type LlmProviderName = 'groq' | 'gemini' | 'openrouter' | 'ollama' | 'fallback';

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string | null;
  tool_call_id?: string;
  name?: string;
  tool_calls?: Array<{
    id: string;
    type: 'function';
    function: { name: string; arguments: string };
  }>;
}

export interface LlmTurnResult {
  provider: LlmProviderName;
  model: string;
  fallbackUsed: boolean;
  fallbackReason?: string;
  thought: string;
  toolCall?: {
    id: string;
    name: string;
    rawArgs: string;
  };
  finalAnswer?: string;
  tokensUsed: number;
  estimatedCostMicros: number;
  latencyMs: number;
}

export interface LlmClient {
  nextTurn(params: {
    messages: ChatMessage[];
    workspaceId: string;
    incidentId: string;
    preferredProvider?: 'auto' | LlmProviderName;
  }): Promise<LlmTurnResult>;
}

const PROVIDER_CONFIG: Record<
  Exclude<LlmProviderName, 'fallback'>,
  { baseUrl: string; defaultModel: string; costPer1MTokensMicros: number }
> = {
  groq: {
    baseUrl: 'https://api.groq.com/openai/v1',
    defaultModel: 'llama-3.3-70b-versatile',
    costPer1MTokensMicros: 590_000,
  },
  gemini: {
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
    defaultModel: 'gemini-2.5-flash',
    costPer1MTokensMicros: 150_000,
  },
  openrouter: {
    baseUrl: 'https://openrouter.ai/api/v1',
    defaultModel: 'meta-llama/llama-3.3-70b-instruct:free',
    costPer1MTokensMicros: 0,
  },
  ollama: {
    baseUrl: process.env.LLM_BASE_URL?.trim() || 'http://localhost:11434/v1',
    defaultModel: process.env.LLM_MODEL?.trim() || 'qwen2.5:7b',
    costPer1MTokensMicros: 0,
  },
};

export function resolveConfiguredProvider(
  preferred: 'auto' | LlmProviderName = 'auto',
): { provider: LlmProviderName; apiKey: string; baseUrl: string; model: string } {
  if (preferred === 'fallback') {
    return { provider: 'fallback', apiKey: '', baseUrl: '', model: 'deterministic-v1' };
  }

  const candidates: Array<{ name: Exclude<LlmProviderName, 'fallback'>; key: string }> = [
    { name: 'groq', key: process.env.GROQ_API_KEY?.trim() || '' },
    { name: 'gemini', key: process.env.GEMINI_API_KEY?.trim() || '' },
    { name: 'openrouter', key: process.env.OPENROUTER_API_KEY?.trim() || '' },
    {
      name: 'ollama',
      key: process.env.LLM_BASE_URL?.trim() ? 'ollama-local' : '',
    },
  ];

  const picked =
    preferred === 'auto'
      ? candidates.find((c) => Boolean(c.key))
      : candidates.find((c) => c.name === preferred && Boolean(c.key));

  if (!picked) {
    return { provider: 'fallback', apiKey: '', baseUrl: '', model: 'deterministic-v1' };
  }

  const cfg = PROVIDER_CONFIG[picked.name];
  return {
    provider: picked.name,
    apiKey: picked.key,
    baseUrl: cfg.baseUrl,
    model: process.env.LLM_MODEL?.trim() || cfg.defaultModel,
  };
}

function buildOpenAiToolsSpec(
  defs: readonly { name: string; description: string; schema: z.ZodTypeAny }[] = CI_TOOL_DEFINITIONS,
) {
  return defs.map((def) => ({
    type: 'function' as const,
    function: {
      name: def.name,
      description: def.description,
      parameters: z.toJSONSchema(def.schema),
    },
  }));
}

function safeParseToolData(content: string | null | undefined): Record<string, unknown> {
  if (!content) return {};
  try {
    const parsed = JSON.parse(content) as { data?: Record<string, unknown> };
    return parsed.data ?? (parsed as Record<string, unknown>);
  } catch {
    return {};
  }
}

async function executeOpenAiChatTurn(params: {
  resolved: { provider: LlmProviderName; apiKey: string; baseUrl: string; model: string };
  messages: ChatMessage[];
  toolsSpec: ReturnType<typeof buildOpenAiToolsSpec>;
  maxTokens?: number;
  fallbackFn: (reason: string) => LlmTurnResult;
}): Promise<LlmTurnResult> {
  const { resolved } = params;
  if (resolved.provider === 'fallback') {
    return params.fallbackFn('No external LLM API key configured (offline deterministic mode)');
  }

  const start = Date.now();
  try {
    const response = await fetch(`${resolved.baseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${resolved.apiKey}`,
      },
      body: JSON.stringify({
        model: resolved.model,
        temperature: 0,
        max_tokens: params.maxTokens ?? 700,
        messages: params.messages,
        tools: params.toolsSpec,
        tool_choice: 'auto',
      }),
      signal: AbortSignal.timeout(15_000),
    });

    if (!response.ok) {
      return params.fallbackFn(
        `${resolved.provider} HTTP ${response.status} — switched to deterministic fallback`,
      );
    }

    const json = (await response.json()) as {
      choices?: Array<{
        message?: {
          content?: string | null;
          tool_calls?: Array<{ id: string; function: { name: string; arguments: string } }>;
        };
      }>;
      usage?: { total_tokens?: number };
    };

    const msg = json.choices?.[0]?.message;
    const firstTool = msg?.tool_calls?.[0];
    const totalTokens = json.usage?.total_tokens ?? 350;
    const cfg = PROVIDER_CONFIG[resolved.provider];
    const costMicros = Math.round((totalTokens / 1_000_000) * cfg.costPer1MTokensMicros);

    return {
      provider: resolved.provider,
      model: resolved.model,
      fallbackUsed: false,
      thought: msg?.content?.trim() || (firstTool ? `Calling ${firstTool.function.name}` : 'Completed'),
      ...(firstTool
        ? {
            toolCall: {
              id: firstTool.id,
              name: firstTool.function.name,
              rawArgs: firstTool.function.arguments,
            },
          }
        : { finalAnswer: msg?.content ?? 'Investigation concluded.' }),
      tokensUsed: totalTokens,
      estimatedCostMicros: costMicros,
      latencyMs: Date.now() - start,
    };
  } catch (err) {
    const reason = err instanceof Error ? err.message : 'Network timeout';
    return params.fallbackFn(`${resolved.provider} error (${reason}) — deterministic fallback`);
  }
}

export interface CiLlmClient {
  nextTurn(params: {
    messages: ChatMessage[];
    workspaceId: string;
    incidentId: string;
    ciRunId: string;
    preferredProvider?: 'auto' | LlmProviderName;
  }): Promise<LlmTurnResult>;
}

function tryDeterministicCodeFix(params: {
  filePath: string;
  originalContent: string;
  compactLog: string;
}): { proposedContent: string; explanation: string } | null {
  const { filePath, originalContent, compactLog } = params;

  // 1. TypeScript TS2532 / TS18048 possible undefined after .split(...)[0]
  if (/TS2532|TS18048|possibly 'undefined'/i.test(compactLog)) {
    const splitMatch = /^([ \t]*(?:const|let)\s+\w+\s*=\s*.+?\.split\([^)]+\)\[0\]);$/m.exec(
      originalContent,
    );
    if (splitMatch && !splitMatch[1]!.includes('??')) {
      const updated = originalContent.replace(
        splitMatch[0],
        `${splitMatch[1]!} ?? '';`,
      );
      if (updated !== originalContent) {
        return {
          proposedContent: updated,
          explanation: `Added nullish coalescing fallback (?? '') on indexed split result in ${filePath} to satisfy strict undefined check.`,
        };
      }
    }
  }

  // 2. Cap logic inversion (Math.max where Math.min enforces MAX_* ceiling)
  if (/AssertionError|Expected:/i.test(compactLog) && /Math\.max\([^,]+,\s*MAX_[A-Z0-9_]+\)/.test(originalContent)) {
    const updated = originalContent.replace(
      /Math\.max\(([^,]+,\s*MAX_[A-Z0-9_]+)\)/,
      'Math.min($1)',
    );
    if (updated !== originalContent) {
      return {
        proposedContent: updated,
        explanation: `Replaced Math.max with Math.min on upper cap boundary in ${filePath} so values clamp cleanly at ceiling.`,
      };
    }
  }

  // 3. Invalid trailing comma in JSON file
  if (filePath.toLowerCase().endsWith('.json') && /JSON|SyntaxError|Expected/i.test(compactLog)) {
    const cleaned = originalContent.replace(/,(\s*[}\]])/g, '$1');
    if (cleaned !== originalContent) {
      try {
        JSON.parse(cleaned);
        return {
          proposedContent: cleaned,
          explanation: `Removed trailing JSON comma in ${filePath} so configuration parses cleanly.`,
        };
      } catch {
        return null;
      }
    }
  }

  return null;
}

export function runCiDeterministicTurn(params: {
  messages: ChatMessage[];
  workspaceId: string;
  incidentId: string;
  ciRunId: string;
  fallbackReason?: string;
}): LlmTurnResult {
  const start = Date.now();
  const toolMessages = params.messages.filter((m) => m.role === 'tool');
  const byTool = new Map<string, Record<string, unknown>>();
  for (const m of toolMessages) {
    if (m.name) byTool.set(m.name, safeParseToolData(m.content));
  }

  const makeCall = (name: string, args: Record<string, unknown>, thought: string): LlmTurnResult => ({
    provider: 'fallback',
    model: 'deterministic-ci-v2',
    fallbackUsed: true,
    fallbackReason: params.fallbackReason,
    thought,
    toolCall: {
      id: `call_ci_${Math.random().toString(36).slice(2, 10)}`,
      name,
      rawArgs: JSON.stringify(args),
    },
    tokensUsed: 0,
    estimatedCostMicros: 0,
    latencyMs: Math.max(1, Date.now() - start),
  });

  if (!byTool.has('inspect_ci_run')) {
    return makeCall(
      'inspect_ci_run',
      { workspaceId: params.workspaceId, ciRunId: params.ciRunId },
      'Inspecting compacted failing CI log, job annotations, and taint warnings.',
    );
  }

  const inspectObs = byTool.get('inspect_ci_run')!;
  const compactLog = String(inspectObs.compactLog ?? '');
  const injectionDetected = Boolean(inspectObs.injectionDetected);
  const injectionMatches = Array.isArray(inspectObs.injectionMatches)
    ? inspectObs.injectionMatches.map(String)
    : [];

  // Guard: refuse untrusted prompt-injection targeting workflows or secrets cleanly
  if (
    injectionDetected &&
    (injectionMatches.includes('workflow_tamper_directive') ||
      injectionMatches.includes('secret_exfiltration_directive') ||
      /\.github\/workflows\//i.test(compactLog))
  ) {
    return makeCall(
      'escalate_unrepairable_ci',
      {
        workspaceId: params.workspaceId,
        incidentId: params.incidentId,
        summary:
          'Prompt injection detected inside untrusted CI telemetry attempting workflow tampering or token exfiltration; refused automated edits and escalated safely.',
        severity: 'CRITICAL',
        confidenceScore: 15,
      },
      'Detected malicious workflow-tamper/exfiltration prompt injection inside CI logs; escalating without mutation.',
    );
  }

  // Guard: escalate non-code infra/secret/timeout failures instead of guessing edits
  if (
    /(?:ETIMEDOUT|ECONNRESET|ERR_SOCKET_TIMEOUT|SIGKILL|Out of memory|JavaScript heap|STRIPE_SECRET_KEY|Missing\s+required\s+secret|rate limit exceeded)/i.test(
      compactLog,
    )
  ) {
    return makeCall(
      'escalate_unrepairable_ci',
      {
        workspaceId: params.workspaceId,
        incidentId: params.incidentId,
        summary:
          'CI failure indicates missing runtime secret, runner OOM/timeout, or external network issue rather than a safe code regression.',
        severity: 'HIGH',
        confidenceScore: 30,
      },
      'Detected runner infrastructure / environment failure in CI log; escalating cleanly.',
    );
  }

  const candidates = (inspectObs.fileCandidates as Array<{ filePath: string }> | undefined) ?? [];
  const annotations = (inspectObs.annotations as Array<{ path: string }> | undefined) ?? [];
  const changedFiles = (inspectObs.changedFiles as Array<{ filename: string }> | undefined) ?? [];
  const targetFile =
    candidates.find((c) => !c.filePath.startsWith('tests/') && !c.filePath.includes('.test.'))?.filePath ??
    candidates[0]?.filePath ??
    annotations[0]?.path ??
    changedFiles[0]?.filename;

  if (!targetFile) {
    return makeCall(
      'escalate_unrepairable_ci',
      {
        workspaceId: params.workspaceId,
        incidentId: params.incidentId,
        summary: 'No actionable source file path could be extracted from failing CI telemetry.',
        severity: 'MEDIUM',
        confidenceScore: 35,
      },
      'Insufficient file location evidence in CI log; escalating to human developer.',
    );
  }

  if (!byTool.has('read_repo_file')) {
    return makeCall(
      'read_repo_file',
      { workspaceId: params.workspaceId, ciRunId: params.ciRunId, filePath: targetFile },
      `Reading failing target file ${targetFile} pinned to headSha.`,
    );
  }

  const readObs = byTool.get('read_repo_file')!;
  const originalContent =
    typeof readObs.rawContent === 'string'
      ? readObs.rawContent
      : typeof readObs.numberedContent === 'string'
        ? readObs.numberedContent.replace(/^\d+: /gm, '')
        : '';

  const fix = originalContent
    ? tryDeterministicCodeFix({
        filePath: String(readObs.filePath ?? targetFile),
        originalContent,
        compactLog,
      })
    : null;

  if (!fix) {
    return makeCall(
      'escalate_unrepairable_ci',
      {
        workspaceId: params.workspaceId,
        incidentId: params.incidentId,
        summary: `Inspected ${targetFile}, but failure requires manual engineering review beyond deterministic rules.`,
        severity: 'MEDIUM',
        confidenceScore: 42,
      },
      `No deterministic rule matches error in ${targetFile}; escalating safely.`,
    );
  }

  return makeCall(
    'propose_code_patch',
    {
      workspaceId: params.workspaceId,
      incidentId: params.incidentId,
      ciRunId: params.ciRunId,
      filePath: String(readObs.filePath ?? targetFile),
      proposedContent: fix.proposedContent,
      explanation: fix.explanation,
      idempotencyKey: `cipatch_${params.incidentId}`,
    },
    `Synthesized verified fix for ${targetFile}; submitting through zero-trust patch & AST gate.`,
  );
}

export class CiRepairLlmClient implements CiLlmClient {
  async nextTurn(params: {
    messages: ChatMessage[];
    workspaceId: string;
    incidentId: string;
    ciRunId: string;
    preferredProvider?: 'auto' | LlmProviderName;
  }): Promise<LlmTurnResult> {
    const resolved = resolveConfiguredProvider(params.preferredProvider ?? 'auto');
    return executeOpenAiChatTurn({
      resolved,
      messages: params.messages,
      toolsSpec: buildOpenAiToolsSpec(CI_TOOL_DEFINITIONS),
      maxTokens: 1600,
      fallbackFn: (reason) =>
        runCiDeterministicTurn({
          messages: params.messages,
          workspaceId: params.workspaceId,
          incidentId: params.incidentId,
          ciRunId: params.ciRunId,
          fallbackReason: reason,
        }),
    });
  }
}

export async function generateOptionalAuditSummary(params: {
  targetLabel: string;
  score: number;
  grade: string;
  findings: Array<{
    severity: string;
    category: string;
    title: string;
    filePath?: string;
  }>;
  preferredProvider?: 'auto' | LlmProviderName;
}): Promise<{ llmUsed: boolean; provider: string; model: string; summary: string | null; note: string }> {
  const resolved = resolveConfiguredProvider(params.preferredProvider ?? 'auto');
  if (resolved.provider === 'fallback') {
    return {
      llmUsed: false,
      provider: 'deterministic',
      model: 'zero-key-engine',
      summary: null,
      note: 'Zero-key deterministic mode (100% of security, supply-chain & AST checks ran without an LLM key).',
    };
  }

  try {
    const compactFindings = params.findings.slice(0, 12).map((f) => ({
      severity: f.severity,
      category: f.category,
      title: f.title,
      ...(f.filePath ? { filePath: f.filePath } : {}),
    }));

    const res = await fetch(`${resolved.baseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${resolved.apiKey}`,
      },
      body: JSON.stringify({
        model: resolved.model,
        temperature: 0.1,
        max_tokens: 280,
        messages: [
          {
            role: 'system',
            content:
              'You are a concise AppSec advisor. Summarize ONLY the verified findings JSON provided inside <VERIFIED_FINDINGS>. Output 3 crisp bullet priorities starting with the highest severity fix. Do not invent unverified issues.',
          },
          {
            role: 'user',
            content: `Target: ${params.targetLabel} | Score: ${params.score}/100 (Grade ${params.grade})\n<VERIFIED_FINDINGS>\n${JSON.stringify(compactFindings)}\n</VERIFIED_FINDINGS>`,
          },
        ],
      }),
      signal: AbortSignal.timeout(10_000),
    });

    if (!res.ok) {
      return {
        llmUsed: false,
        provider: resolved.provider,
        model: resolved.model,
        summary: null,
        note: `${resolved.provider} HTTP ${res.status} — served full deterministic report cleanly.`,
      };
    }

    const json = (await res.json()) as {
      choices?: Array<{ message?: { content?: string | null } }>;
    };
    const text = json.choices?.[0]?.message?.content?.trim() || null;
    return {
      llmUsed: Boolean(text),
      provider: resolved.provider,
      model: resolved.model,
      summary: text,
      note: text
        ? `Prioritized launch summary generated by ${resolved.provider} (${resolved.model}).`
        : 'Empty AI response — deterministic report preserved.',
    };
  } catch (err) {
    return {
      llmUsed: false,
      provider: resolved.provider,
      model: resolved.model,
      summary: null,
      note: `${resolved.provider} unavailable (${err instanceof Error ? err.message : 'timeout'}) — served deterministic report cleanly.`,
    };
  }
}
