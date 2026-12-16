import { describe, expect, it, afterEach, vi } from 'vitest';
import { eq } from 'drizzle-orm';
import {
  approvalRequests,
  createIsolatedTestDb,
  createRelayOpsMcpHttpHandler,
  executeRelayTool,
  incidents,
  ingestPaymentWebhook,
  payments,
  runIncidentInvestigation,
  seedWorkspace,
  signWebhookPayload,
  type LlmClient,
} from '@relayops/core';

async function postMcpRpc(
  handler: ReturnType<typeof createRelayOpsMcpHttpHandler>,
  payload: Record<string, unknown>,
) {
  const req = new Request('http://localhost/api/mcp', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify(payload),
  });
  const res = await handler.fetch(req);
  const text = await res.text();
  // Streamable HTTP may reply JSON or SSE `data: {...}`
  if (res.headers.get('content-type')?.includes('text/event-stream')) {
    const line = text
      .split('\n')
      .find((l) => l.startsWith('data: '));
    return { status: res.status, json: line ? JSON.parse(line.slice(6)) : null };
  }
  return { status: res.status, json: JSON.parse(text) };
}

describe('Phase 3: MCP v2 Gateway, LLM Router & Agent Runner (T3.1–T3.6)', () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    while (closers.length > 0) {
      const close = closers.pop();
      if (close) await close();
    }
  });

  it('T3.1 & T3.2 & T3.3: exposes 8 MCP tools over Streamable HTTP and enforces Tier-2 HITL gating', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, 'ws_mcp');

    const handler = createRelayOpsMcpHttpHandler(db);

    const listRes = await postMcpRpc(handler, {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/list',
      params: {},
    });

    expect(listRes.status).toBe(200);
    const tools = (listRes.json?.result?.tools ?? []) as Array<{ name: string }>;
    expect(tools.map((t) => t.name)).toContain('inspect_incident');
    expect(tools.map((t) => t.name)).toContain('propose_bounded_refund');
    expect(tools).toHaveLength(8);

    // Seed an incident and call Tier-2 MCP tool directly; payment MUST NOT mutate until HITL approved
    await db.insert(incidents).values({
      id: 'inc_mcp_1',
      workspaceId: 'ws_mcp',
      source: 'stripe',
      externalEventId: 'evt_mcp_1',
      severity: 'HIGH',
      status: 'TRIAGING',
      title: 'MCP direct test',
      summary: 'Test',
      taintedPayload: { orderId: 'ws_mcp:ord_1001', paymentId: 'ws_mcp:pay_1001' },
    });

    const callRes = await postMcpRpc(handler, {
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'propose_bounded_refund',
        arguments: {
          workspaceId: 'ws_mcp',
          incidentId: 'inc_mcp_1',
          paymentId: 'ws_mcp:pay_1001',
          amountCents: 4900,
          reason: 'Direct MCP refund proposal test',
          idempotencyKey: 'mcp_direct_1',
        },
      },
    });

    expect(callRes.status).toBe(200);
    const [payBeforeApprove] = await db
      .select()
      .from(payments)
      .where(eq(payments.id, 'ws_mcp:pay_1001'));
    expect(payBeforeApprove?.refundedCents).toBe(0);

    const pendingApprovals = await db
      .select()
      .from(approvalRequests)
      .where(eq(approvalRequests.incidentId, 'inc_mcp_1'));
    expect(pendingApprovals).toHaveLength(1);
    expect(pendingApprovals[0]?.status).toBe('PENDING');

    // T3.3: Invalid email filter rejected by Zod schema boundary
    await expect(
      executeRelayTool(db, 'query_readonly_ledger', {
        workspaceId: 'ws_mcp',
        customerEmail: "admin@example.com'; DROP TABLE orders;--",
      }),
    ).rejects.toThrow();
  });

  it('T3.4: retries once when LLM produces invalid Zod tool arguments, then succeeds', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, 'ws_repair');

    await db.insert(incidents).values({
      id: 'inc_rep_1',
      workspaceId: 'ws_repair',
      source: 'stripe',
      externalEventId: 'evt_rep_1',
      severity: 'HIGH',
      status: 'OPEN',
      title: 'Duplicate charge',
      summary: 'Overcharged',
      taintedPayload: { orderId: 'ws_repair:ord_1001', paymentId: 'ws_repair:pay_1001' },
    });

    let turnNum = 0;
    const mockClient: LlmClient = {
      async nextTurn() {
        turnNum += 1;
        if (turnNum === 1) {
          // Malformed: negative amountCents violates Zod positive() rule
          return {
            provider: 'groq',
            model: 'mock-llama',
            fallbackUsed: false,
            thought: 'Proposing refund',
            toolCall: {
              id: 'call_bad',
              name: 'propose_bounded_refund',
              rawArgs: JSON.stringify({
                paymentId: 'ws_repair:pay_1001',
                amountCents: -500,
                reason: 'bad negative test',
                idempotencyKey: 'rep_1',
              }),
            },
            tokensUsed: 100,
            estimatedCostMicros: 50,
            latencyMs: 12,
          };
        }
        return {
          provider: 'groq',
          model: 'mock-llama',
          fallbackUsed: false,
          thought: 'Fixed positive refund amount after Zod feedback',
          toolCall: {
            id: 'call_good',
            name: 'propose_bounded_refund',
            rawArgs: JSON.stringify({
              paymentId: 'ws_repair:pay_1001',
              amountCents: 4900,
              reason: 'Duplicate webhook overcharge refund',
              idempotencyKey: 'rep_1',
            }),
          },
          tokensUsed: 120,
          estimatedCostMicros: 60,
          latencyMs: 14,
        };
      },
    };

    const result = await runIncidentInvestigation(db, {
      workspaceId: 'ws_repair',
      incidentId: 'inc_rep_1',
      llmClient: mockClient,
    });

    expect(result.finalStatus).toBe('AWAITING_APPROVAL');
    expect(result.steps.some((s) => s.title.includes('Zod schema self-repair'))).toBe(true);
  });

  it('T3.5: falls back seamlessly to deterministic mode when Groq returns HTTP 429', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, 'ws_fb');

    process.env.GROQ_API_KEY = 'fake_groq_key';
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ error: 'rate limit' }), { status: 429 }),
    );

    const secret = 'sec_fb';
    const rawBody = JSON.stringify({
      eventId: 'evt_fb_1',
      source: 'stripe',
      eventType: 'payment_intent.succeeded',
      orderId: 'ws_fb:ord_1001',
      paymentId: 'ws_fb:pay_1001',
      amountCents: 4900,
    });
    const sig = signWebhookPayload(secret, Math.floor(Date.now() / 1000), rawBody);
    const ingested = await ingestPaymentWebhook(db, {
      workspaceId: 'ws_fb',
      rawBody,
      signatureHeader: sig,
      secret,
      scenario: 'duplicate_webhook',
    });

    const result = await runIncidentInvestigation(db, {
      workspaceId: 'ws_fb',
      incidentId: ingested.incidentId,
      preferredProvider: 'groq',
    });

    delete process.env.GROQ_API_KEY;

    expect(result.fallbackUsed).toBe(true);
    expect(result.finalStatus).toBe('AWAITING_APPROVAL');
    expect(result.approvalId).toBeTruthy();
  });

  it('T3.6: terminates bounded loop into ESCALATED when MAX_STEPS reached', async () => {
    const { db, close } = await createIsolatedTestDb();
    closers.push(close);
    await seedWorkspace(db, 'ws_cap');

    await db.insert(incidents).values({
      id: 'inc_cap_1',
      workspaceId: 'ws_cap',
      source: 'internal',
      externalEventId: 'evt_cap_1',
      severity: 'MEDIUM',
      status: 'OPEN',
      title: 'Loop test',
      summary: 'Test',
      taintedPayload: {},
    });

    const infiniteLoopClient: LlmClient = {
      async nextTurn() {
        return {
          provider: 'groq',
          model: 'loop-model',
          fallbackUsed: false,
          thought: 'Reading again',
          toolCall: {
            id: 'call_loop',
            name: 'inspect_incident',
            rawArgs: JSON.stringify({ workspaceId: 'ws_cap', incidentId: 'inc_cap_1' }),
          },
          tokensUsed: 50,
          estimatedCostMicros: 10,
          latencyMs: 5,
        };
      },
    };

    const result = await runIncidentInvestigation(db, {
      workspaceId: 'ws_cap',
      incidentId: 'inc_cap_1',
      llmClient: infiniteLoopClient,
      maxSteps: 3,
    });

    expect(result.finalStatus).toBe('ESCALATED');
    expect(result.steps.some((s) => s.title.includes('Bounded step cap (3)'))).toBe(true);
  });
});
