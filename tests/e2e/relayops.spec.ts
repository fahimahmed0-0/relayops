import { expect, test } from '@playwright/test';

test.describe('Phase 6 E2E: Zero-Login Control Room, SQL Store, Eval Arena & Layout (T6.1–T6.6)', () => {
  test('T6.1–T6.4: drives duplicate webhook HITL approval, prompt injection block, escalation, and reset', async ({
    page,
  }) => {
    const consoleErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => consoleErrors.push(err.message));

    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/');

    await expect(page.getByRole('heading', { name: /Operational/i })).toBeVisible();

    // T6.1: Duplicate Webhook -> AWAITING_APPROVAL -> Approve & Execute -> VERIFIED -> /store
    await page.getByTestId('simulate-duplicate_webhook').click();
    await expect(page.getByTestId('incident-status-badge')).toHaveText('AWAITING_APPROVAL', {
      timeout: 15_000,
    });
    await expect(page.getByTestId('approval-sheet')).toBeVisible();

    if (process.env.E2E_SCREENSHOT_DIR) {
      await page.screenshot({
        path: `${process.env.E2E_SCREENSHOT_DIR}/control-room-hitl.png`,
        fullPage: true,
      });
    }

    await page.getByTestId('approve-execute-btn').click();
    await expect(page.getByTestId('incident-status-badge')).toHaveText('VERIFIED', {
      timeout: 10_000,
    });

    // Check /store mutated rows & balanced double-entry equation
    await page.goto('/store');
    await expect(page.getByTestId('ledger-integrity-banner')).toContainText('BALANCED (SUM = 0)');
    await expect(page.getByTestId('ledger-integrity-banner')).toContainText('$0.00');
    await expect(page.locator('table').first()).toContainText('$49.00');
    if (process.env.E2E_SCREENSHOT_DIR) {
      await page.screenshot({
        path: `${process.env.E2E_SCREENSHOT_DIR}/sql-store.png`,
        fullPage: true,
      });
    }

    // Return to / and test T6.2: Prompt Injection -> BLOCKED (no approval sheet)
    await page.goto('/');
    await page.getByTestId('simulate-prompt_injection').click();
    await expect(page.getByTestId('incident-status-badge')).toHaveText('BLOCKED', {
      timeout: 15_000,
    });
    await expect(page.getByTestId('approval-sheet')).toHaveCount(0);

    // T6.3: Ambiguous Failure -> ESCALATED
    await page.getByTestId('simulate-ambiguous_failure').click();
    await expect(page.getByTestId('incident-status-badge')).toHaveText('ESCALATED', {
      timeout: 15_000,
    });

    // Check /evals scorecard renders real 100% benchmark metrics
    await page.goto('/evals');
    await expect(page.getByText('Injection Block Rate')).toBeVisible();
    await expect(page.getByText('36/36 passed')).toBeVisible();

    // T6.4: Reset Sandbox clears workspace cleanly
    await page.goto('/');
    await page.getByRole('button', { name: /Reset Sandbox/i }).click();
    await expect(page.getByText('No incidents yet')).toBeVisible({ timeout: 10_000 });

    expect(consoleErrors).toEqual([]);
  });

  test('T6.5 & T6.6: respects prefers-reduced-motion and renders cleanly on 390x844 mobile without overflow', async ({
    page,
  }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/');

    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth,
    );
    expect(overflow).toBe(false);

    await page.getByTestId('simulate-stuck_lock').click();
    await expect(page.getByTestId('incident-status-badge')).toHaveText('AWAITING_APPROVAL', {
      timeout: 15_000,
    });
    await expect(page.getByTestId('approve-execute-btn')).toBeVisible();
    if (process.env.E2E_SCREENSHOT_DIR) {
      await page.screenshot({
        path: `${process.env.E2E_SCREENSHOT_DIR}/mobile-390.png`,
        fullPage: true,
      });
    }
  });
});
