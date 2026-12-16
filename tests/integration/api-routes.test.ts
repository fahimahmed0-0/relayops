import { afterEach, describe, expect, it } from 'vitest';
import { resetMemoryRateLimits } from '@relayops/core';
import { POST as simulatePost } from '@/app/api/sandbox/simulate/route';
import { POST as resetPost } from '@/app/api/sandbox/reset/route';
import { GET as streamGet } from '@/app/api/incidents/[id]/stream/route';
import { POST as decidePost } from '@/app/api/approvals/[id]/decide/route';
import { GET as storeGet } from '@/app/api/store/route';
import { POST as mcpPost } from '@/app/api/mcp/route';
import { GET as healthGet } from '@/app/api/health/route';

describe('Phase 5 Integration: Next.js API Routes, SSE, Rate Limit & MCP HTTP (T5.1–T5.4)', () => {
  afterEach(() => {
    resetMemoryRateLimits();
  });

  it('T5.1 & T5.2: streams valid SSE steps and enforces HTTP approval race idempotency', async () => {
    const wsHeader = 'ws_api_test_1';

    const healthRes = await healthGet();
    expect(healthRes.status).toBe(200);
    const health = (await healthRes.json()) as { status: string; db: string };
    expect(health.status).toBe('ok');

    // Reset clean workspace
    await resetPost(
      new Request('http://localhost/api/sandbox/reset', {
        method: 'POST',
        headers: { 'x-relayops-workspace': wsHeader },
      }),
    );

    const simRes = await simulatePost(
      new Request('http://localhost/api/sandbox/simulate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-relayops-workspace': wsHeader,
        },
        body: JSON.stringify({ scenario: 'duplicate_webhook', provider: 'fallback' }),
      }),
    );
    expect(simRes.status).toBe(200);
    const simData = (await simRes.json()) as { incidentId: string };
    expect(simData.incidentId).toBeTruthy();

    // T5.1: Stream SSE and parse frames
    const sseRes = await streamGet(
      new Request(`http://localhost/api/incidents/${simData.incidentId}/stream?provider=fallback`, {
        headers: { 'x-relayops-workspace': wsHeader },
      }),
      { params: Promise.resolve({ id: simData.incidentId }) },
    );
    expect(sseRes.status).toBe(200);
    expect(sseRes.headers.get('content-type')).toContain('text/event-stream');

    const sseText = await sseRes.text();
    expect(sseText).toContain('event: status');
    expect(sseText).toContain('event: step');
    expect(sseText).toContain('event: done');

    const doneLine = sseText
      .split('\n\n')
      .find((chunk) => chunk.startsWith('event: done'))
      ?.split('\n')
      .find((line) => line.startsWith('data: '));
    expect(doneLine).toBeTruthy();

    const donePayload = JSON.parse(doneLine!.slice(6)) as {
      finalStatus: string;
      approvalId: string;
    };
    expect(donePayload.finalStatus).toBe('AWAITING_APPROVAL');
    expect(donePayload.approvalId).toBeTruthy();

    // T5.2: Parallel HTTP approval decisions -> refund applied once, ledger delta == 0
    const makeApproveReq = () =>
      decidePost(
        new Request(`http://localhost/api/approvals/${donePayload.approvalId}/decide`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-relayops-workspace': wsHeader,
          },
          body: JSON.stringify({
            decision: 'approve',
            idempotencyKey: `http_race_${donePayload.approvalId}`,
            actor: 'e2e-tester',
          }),
        }),
        { params: Promise.resolve({ id: donePayload.approvalId }) },
      );

    const [r1, r2] = await Promise.all([makeApproveReq(), makeApproveReq()]);
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);

    const j1 = (await r1.json()) as { idempotentReplay: boolean; status: string };
    const j2 = (await r2.json()) as { idempotentReplay: boolean; status: string };
    expect([j1.idempotentReplay, j2.idempotentReplay].sort()).toEqual([false, true]);

    const storeRes = await storeGet(
      new Request('http://localhost/api/store', {
        headers: { 'x-relayops-workspace': wsHeader },
      }),
    );
    const storeJson = (await storeRes.json()) as {
      ledgerIntegrity: { netDeltaCents: number; balanced: boolean };
    };
    expect(storeJson.ledgerIntegrity.balanced).toBe(true);
    expect(storeJson.ledgerIntegrity.netDeltaCents).toBe(0);
  });

  it('T5.3: enforces burst rate limiting with 429 Too Many Requests and Retry-After', async () => {
    let lastStatus = 200;
    let retryAfter: string | null = null;
    for (let i = 0; i < 32; i += 1) {
      const res = await simulatePost(
        new Request('http://localhost/api/sandbox/simulate', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-forwarded-for': '203.0.113.77',
            'x-relayops-workspace': 'ws_rl_test',
          },
          body: JSON.stringify({ scenario: 'ambiguous_failure' }),
        }),
      );
      lastStatus = res.status;
      if (lastStatus === 429) {
        retryAfter = res.headers.get('retry-after');
        break;
      }
    }
    expect(lastStatus).toBe(429);
    expect(Number(retryAfter)).toBeGreaterThan(0);
  });

  it('T5.4: answers MCP Streamable HTTP tools/list handshake on POST /api/mcp', async () => {
    const res = await mcpPost(
      new Request('http://localhost/api/mcp', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 101,
          method: 'tools/list',
          params: {},
        }),
      }),
    );
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain('propose_bounded_refund');
    expect(body).toContain('inspect_incident');
  });
});
