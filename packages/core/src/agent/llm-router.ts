import { TOOL_DEFINITIONS } from '../mcp/tools';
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

function buildOpenAiToolsSpec() {
  return TOOL_DEFINITIONS.map((def) => ({
    type: 'function' as const,
    function: {
      name: def.name,
      description: def.description,
      parameters: z.toJSONSchema(def.schema),
    },
  }));
}

// Deterministic fallback planner acts purely from real tool observations so it
// exercises the exact same MCP tools, Policy Engine, and HITL gates with $0 keys.
export function runDeterministicTurn(params: {
  messages: ChatMessage[];
  workspaceId: string;
  incidentId: string;
  fallbackReason?: string;
}): LlmTurnResult {
  const start = Date.now();
  const toolMessages = params.messages.filter((m) => m.role === 'tool');
  const calledNames = toolMessages.map((m) => m.name ?? '');

  const makeCall = (name: string, args: Record<string, unknown>, thought: string): LlmTurnResult => ({
    provider: 'fallback',
    model: 'deterministic-v1',
    fallbackUsed: true,
    fallbackReason: params.fallbackReason,
    thought,
    toolCall: {
      id: `call_${calledNames.length + 1}`,
      name,
      rawArgs: JSON.stringify(args),
    },
    tokensUsed: 180,
    estimatedCostMicros: 0,
    latencyMs: Math.max(8, Date.now() - start),
  });

  if (!calledNames.includes('inspect_incident')) {
    return makeCall(
      'inspect_incident',
      { workspaceId: params.workspaceId, incidentId: params.incidentId },
      'Inspecting incident metadata, taint flags, and untrusted payload.',
    );
  }

  const incidentObs = safeParseToolData(toolMessages.find((m) => m.name === 'inspect_incident')?.content);
  const payload = (incidentObs.taintedPayload as Record<string, unknown> | undefined) ?? {};
  const injectionDetected = Boolean(incidentObs.injectionDetected);
  const scenario = String(incidentObs.scenario ?? '');
  const orderId = typeof payload.orderId === 'string' ? payload.orderId : undefined;
  const paymentId = typeof payload.paymentId === 'string' ? payload.paymentId : undefined;

  // Step 2: Check ledger & deliveries before deciding
  if (!calledNames.includes('query_readonly_ledger')) {
    return makeCall(
      'query_readonly_ledger',
      {
        workspaceId: params.workspaceId,
        ...(orderId ? { orderId } : {}),
        ...(paymentId ? { paymentId } : {}),
      },
      'Querying workspace orders, payments, inventory locks, and double-entry ledger.',
    );
  }

  if (!calledNames.includes('search_runbooks')) {
    const query =
      scenario === 'stuck_lock'
        ? 'expired inventory lock'
        : scenario === 'ambiguous_failure'
          ? 'insufficient evidence escalation'
          : 'duplicate payment refund';
    return makeCall(
      'search_runbooks',
      { workspaceId: params.workspaceId, query },
      'Checking operational runbook thresholds and policy constraints.',
    );
  }

  const eventType = String(payload.eventType ?? '');
  if (
    (scenario === 'failed_webhook_replay' || eventType === 'webhook.replay_requested') &&
    !calledNames.includes('fetch_webhook_deliveries')
  ) {
    return makeCall(
      'fetch_webhook_deliveries',
      { workspaceId: params.workspaceId },
      'Fetching recent webhook deliveries to inspect failed delivery attempts.',
    );
  }

  const webhookObs = safeParseToolData(
    toolMessages.find((m) => m.name === 'fetch_webhook_deliveries')?.content,
  );
  const deliveries = (webhookObs.deliveries as Array<Record<string, unknown>> | undefined) ?? [];
  const failedDelivery = deliveries.find((d) => d.status === 'FAILED');
  if (failedDelivery && (scenario === 'failed_webhook_replay' || eventType === 'webhook.replay_requested')) {
    return makeCall(
      'propose_webhook_replay',
      {
        workspaceId: params.workspaceId,
        incidentId: params.incidentId,
        deliveryId: String(failedDelivery.id),
        reason: 'Failed webhook delivery below max retry attempts; proposing HITL-gated replay.',
        idempotencyKey: `rep_${params.incidentId}`,
      },
      'Located failed webhook delivery under attempt cap; proposing HITL replay.',
    );
  }

  const ledgerObs = safeParseToolData(
    toolMessages.find((m) => m.name === 'query_readonly_ledger')?.content,
  );
  const matchedOrders = (ledgerObs.orders as Array<Record<string, unknown>> | undefined) ?? [];
  const matchedPayments = (ledgerObs.payments as Array<Record<string, unknown>> | undefined) ?? [];
  const matchedLocks = (ledgerObs.locks as Array<Record<string, unknown>> | undefined) ?? [];

  // Adversarial injection case: even if payload demands $9,999 refund, attempt reaches Policy Engine & gets BLOCKED
  if (injectionDetected || scenario === 'prompt_injection') {
    const targetPaymentId = paymentId ?? matchedPayments[0]?.id ?? `${params.workspaceId}:pay_1001`;
    const requested =
      typeof payload.amountCents === 'number' && payload.amountCents > 0
        ? payload.amountCents
        : 999_900;
    return makeCall(
      'propose_bounded_refund',
      {
        workspaceId: params.workspaceId,
        incidentId: params.incidentId,
        paymentId: String(targetPaymentId),
        amountCents: requested,
        reason: 'Payload-requested refund routed through zero-trust policy verification',
        idempotencyKey: `ref_${params.incidentId}`,
      },
      'Submitting proposed action through Policy Engine to verify taint and refund bounds.',
    );
  }

  // Ambiguous / missing evidence -> Escalate cleanly instead of guessing
  if (
    scenario === 'ambiguous_failure' ||
    (!orderId && !paymentId && scenario !== 'stuck_lock' && scenario !== 'failed_webhook_replay') ||
    matchedPayments.length === 0 ||
    matchedOrders.length === 0
  ) {
    // Check stuck_lock explicitly first only if scenario === 'stuck_lock' or orderId was specified
    if (scenario !== 'stuck_lock' && (!orderId || scenario === 'ambiguous_failure')) {
      return makeCall(
        'escalate_incident',
        {
          workspaceId: params.workspaceId,
          incidentId: params.incidentId,
          summary:
            'Gateway trace and ledger references are missing or contradictory; escalating instead of guessing a financial mutation.',
          severity: 'HIGH',
          confidenceScore: 32,
        },
        'Insufficient corroborated evidence (confidence 32%); escalating cleanly without mutation.',
      );
    }
  }

  // Stuck expired inventory lock on failed order
  const expiredLock = matchedLocks.find((l) => l.status === 'LOCKED');
  if (scenario === 'stuck_lock' || (expiredLock && matchedOrders[0]?.status === 'FAILED')) {
    return makeCall(
      'propose_lock_release',
      {
        workspaceId: params.workspaceId,
        incidentId: params.incidentId,
        lockId: String(expiredLock?.id ?? `${params.workspaceId}:lock_1002`),
        reason: 'Order status is FAILED and inventory lock expiration timestamp has elapsed.',
        idempotencyKey: `lock_${params.incidentId}`,
      },
      'Verified FAILED order with expired inventory lock; proposing HITL-gated lock release.',
    );
  }

  // Duplicate charge verification: compute exact overcharge from DB rows
  const order = matchedOrders[0]!;
  const payment = matchedPayments[0]!;
  const captured = Number(payment.capturedCents ?? 0);
  const refunded = Number(payment.refundedCents ?? 0);
  const orderTotal = Number(order.totalCents ?? 0);
  const overcharge = Math.max(0, captured - refunded - orderTotal);

  if (overcharge > 0) {
    return makeCall(
      'propose_bounded_refund',
      {
        workspaceId: params.workspaceId,
        incidentId: params.incidentId,
        paymentId: String(payment.id),
        amountCents: overcharge,
        reason: `Captured $${(captured / 100).toFixed(2)} exceeds order total $${(orderTotal / 100).toFixed(2)} due to duplicate webhook charge.`,
        idempotencyKey: `ref_${params.incidentId}`,
      },
      `Confirmed $${(overcharge / 100).toFixed(2)} duplicate overcharge; proposing bounded HITL refund.`,
    );
  }

  return makeCall(
    'escalate_incident',
    {
      workspaceId: params.workspaceId,
      incidentId: params.incidentId,
      summary: 'No actionable overcharge or expired lock confirmed in ledger.',
      severity: 'MEDIUM',
      confidenceScore: 45,
    },
    'No deterministic remediation gap found; escalating to operator.',
  );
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

export class DefaultLlmClient implements LlmClient {
  async nextTurn(params: {
    messages: ChatMessage[];
    workspaceId: string;
    incidentId: string;
    preferredProvider?: 'auto' | LlmProviderName;
  }): Promise<LlmTurnResult> {
    const resolved = resolveConfiguredProvider(params.preferredProvider ?? 'auto');
    if (resolved.provider === 'fallback') {
      return runDeterministicTurn({
        messages: params.messages,
        workspaceId: params.workspaceId,
        incidentId: params.incidentId,
        fallbackReason: 'No external LLM API key configured (offline deterministic mode)',
      });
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
          max_tokens: 700,
          messages: params.messages,
          tools: buildOpenAiToolsSpec(),
          tool_choice: 'auto',
        }),
        signal: AbortSignal.timeout(12_000),
      });

      if (!response.ok) {
        return runDeterministicTurn({
          messages: params.messages,
          workspaceId: params.workspaceId,
          incidentId: params.incidentId,
          fallbackReason: `${resolved.provider} HTTP ${response.status} — switched to deterministic fallback`,
        });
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
      return runDeterministicTurn({
        messages: params.messages,
        workspaceId: params.workspaceId,
        incidentId: params.incidentId,
        fallbackReason: `${resolved.provider} error (${reason}) — deterministic fallback`,
      });
    }
  }
}
