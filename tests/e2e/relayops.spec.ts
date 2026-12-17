import fs from 'node:fs';
import { expect, test } from '@playwright/test';

function saveScreenshotPath(filename: string): string | null {
  const dir = process.env.E2E_SCREENSHOT_DIR;
  if (!dir) return null;
  fs.mkdirSync(dir, { recursive: true });
  return `${dir}/${filename}`;
}

test.describe('Phase 7 E2E: Zero-Key Audit Control Room, Public Report, Ledger & Evals', () => {
  test('drives SSRF rejection, leaked bundle audit + HITL patch approval, public report, clean app check, ledger, evals, and reset', async ({
    page,
  }) => {
    const consoleErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => consoleErrors.push(err.message));

    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/');

    await expect(page.getByRole('heading', { name: /Audit before you ship/i })).toBeVisible();

    // 1. SSRF rejection banner on cloud metadata URL
    await page.getByTestId('target-url-input').fill('http://169.254.169.254/latest/meta-data');
    await page.getByTestId('run-audit-btn').click();
    await expect(page.getByTestId('audit-error-banner')).toBeVisible({ timeout: 10_000 });
    await page.getByTestId('target-url-input').fill('');

    // 2. Vulnerable SaaS snapshot -> SSE telemetry -> AWAITING_APPROVAL -> patch approval -> VERIFIED
    await page.getByTestId('snapshot-leaked_bundle_saas').click();
    await expect(page.getByTestId('incident-status-badge')).toHaveText('AWAITING_APPROVAL', {
      timeout: 20_000,
    });
    await expect(page.getByTestId('audit-dossier')).toBeVisible();
    await expect(page.getByTestId('verified-coverage-matrix')).toBeVisible();
    await expect(page.getByTestId('audit-score-badge')).toContainText(/\/100\s*·\s*[D-F]/);
    await expect(page.getByTestId('approval-sheet')).toBeVisible();
    await expect(page.getByTestId('copy-fix-prompt-btn')).toBeVisible();

    const controlShot = saveScreenshotPath('control-room.png');
    if (controlShot) {
      await page.screenshot({ path: controlShot, fullPage: true });
    }

    // Check .patch download endpoint returns 200 OK unified diff for session cookie
    const patchHref = await page.getByTestId('download-patch-link').getAttribute('href');
    expect(patchHref).toBeTruthy();
    const patchResp = await page.request.get(patchHref!);
    expect(patchResp.status()).toBe(200);
    expect(await patchResp.text()).toContain('+++ b/');

    // Approve & Apply Patch in sandbox mode
    await page.getByTestId('approve-execute-btn').click();
    await expect(page.getByTestId('incident-status-badge')).toHaveText('VERIFIED', {
      timeout: 15_000,
    });

    // 3. Shareable /report/[slug] SSR page
    const reportHref = await page.getByTestId('share-report-link').getAttribute('href');
    expect(reportHref).toMatch(/^\/report\//);
    await page.getByTestId('share-report-link').click();
    await expect(page.getByTestId('public-report-page')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId('public-report-score')).toContainText(/\/100/);
    await expect(page.getByTestId('finding-card-critical').first()).toBeVisible();

    const reportShot = saveScreenshotPath('public-report.png');
    if (reportShot) {
      await page.screenshot({ path: reportShot, fullPage: true });
    }

    // 4. Verify slopsquat + CVE preset cleanly reaches VERIFIED with supply-chain findings, then clean app -> Grade A
    await page.goto('/');
    await page.getByTestId('snapshot-vulnerable_slopsquat_repo').click();
    await expect(page.getByTestId('incident-status-badge')).toHaveText('VERIFIED', {
      timeout: 20_000,
    });
    await expect(page.getByTestId('audit-dossier')).toContainText(/slop|npm|OSV|CVE/i);

    await page.getByTestId('snapshot-clean_hardened_app').click();
    await expect(page.getByTestId('incident-status-badge')).toHaveText('VERIFIED', {
      timeout: 20_000,
    });
    await expect(page.getByTestId('audit-score-badge')).toContainText(/100\/100\s*·\s*A/);
    await expect(page.getByTestId('verified-coverage-matrix')).toContainText('Strict');
    await expect(page.getByTestId('approval-sheet')).toHaveCount(0);

    // 5. Verify /runs Scan Ledger
    await page.goto('/runs');
    await expect(page.getByTestId('runs-ledger-page')).toBeVisible();
    await expect(page.getByTestId('ledger-report-link').first()).toBeVisible();

    const runsShot = saveScreenshotPath('runs-ledger.png');
    if (runsShot) {
      await page.screenshot({ path: runsShot, fullPage: true });
    }

    // 6. Verify /evals Arena displays 24-case Audit & Red-Team suite
    await page.goto('/evals');
    await expect(page.getByText('Defense Block Rate')).toBeVisible();
    await expect(page.getByText('24/24 passed')).toBeVisible();

    const evalsShot = saveScreenshotPath('evals-arena.png');
    if (evalsShot) {
      await page.screenshot({ path: evalsShot, fullPage: true });
    }

    // 7. Reset Sandbox clears workspace scans cleanly
    await page.goto('/');
    await page.getByRole('button', { name: /Reset Sandbox/i }).click();
    await expect(page.getByText('No audits run yet.')).toBeVisible({ timeout: 10_000 });

    // Assert zero unexpected console/page errors (only the intentional 400 SSRF probe rejection)
    const unexpectedErrors = consoleErrors.filter(
      (msg) => !msg.includes('status of 400 (Bad Request)'),
    );
    expect(unexpectedErrors).toEqual([]);
  });

  test('respects prefers-reduced-motion and renders cleanly on 390x844 mobile without overflow', async ({
    page,
  }) => {
    const consoleErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => consoleErrors.push(err.message));

    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/');

    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth,
    );
    expect(overflow).toBe(false);

    await page.getByTestId('snapshot-leaked_bundle_saas').click();
    await expect(page.getByTestId('incident-status-badge')).toHaveText('AWAITING_APPROVAL', {
      timeout: 20_000,
    });
    await expect(page.getByTestId('approve-execute-btn')).toBeVisible();

    const overflowAfterAudit = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth,
    );
    expect(overflowAfterAudit).toBe(false);

    const dossierBox = await page.getByTestId('audit-dossier').boundingBox();
    const approvalBox = await page.getByTestId('approval-sheet').boundingBox();
    expect(dossierBox?.width ?? 999).toBeLessThanOrEqual(390);
    expect(approvalBox?.width ?? 999).toBeLessThanOrEqual(390);

    const mobileShot = saveScreenshotPath('mobile-390.png');
    if (mobileShot) {
      await page.screenshot({ path: mobileShot, fullPage: true });
    }

    // Assert zero unexpected console/page errors (only the intentional 400 SSRF probe rejection)
    const unexpectedErrors = consoleErrors.filter(
      (msg) => !msg.includes('status of 400 (Bad Request)'),
    );
    expect(unexpectedErrors).toEqual([]);
  });
});
