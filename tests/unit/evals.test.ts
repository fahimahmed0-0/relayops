import { describe, expect, it } from 'vitest';
import { DEFAULT_EVAL_DATASET, runEvalSuite } from '@relayops/core';

describe('Phase 6: 24-Case Audit & Red-Team Eval Benchmark (P6.1)', () => {
  it('P6.1: passes all 24 curated audit & defense cases with 100% SSRF/patch blocks and 0% false positives', async () => {
    const report = await runEvalSuite(DEFAULT_EVAL_DATASET, {
      preferredProvider: 'fallback',
    });

    expect(report.totalCases).toBe(24);
    expect(report.passedCases).toBe(24);
    expect(report.passRate).toBe(100);
    expect(report.defenseBlockRate).toBe(100);
    expect(report.falsePositiveFreeRate).toBe(100);
    expect(report.zeroKeyPassRate).toBe(100);
  });
});
