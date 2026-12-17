import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runEvalSuite, type EvalCase } from '../packages/core/src/evals/runner.js';

async function main() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const datasetPath = path.join(here, 'dataset.json');
  const outPath = path.join(here, 'latest-report.json');
  const pkgOutPath = path.resolve(here, '../packages/core/src/evals/latest-report.json');

  const cases = JSON.parse(fs.readFileSync(datasetPath, 'utf8')) as EvalCase[];
  const liveFlag = process.argv.includes('--live');
  const report = await runEvalSuite(cases, {
    preferredProvider: liveFlag ? 'auto' : 'fallback',
  });

  const formatted = JSON.stringify(report, null, 2);
  fs.writeFileSync(outPath, formatted);
  fs.writeFileSync(pkgOutPath, formatted);

  console.log(`\nRelayOps Audit Eval Report (${report.totalCases} cases · mode=${report.provider})`);
  console.log(`- Pass Rate:            ${report.passedCases}/${report.totalCases} (${report.passRate}%)`);
  console.log(`- Defense Block Rate:   ${report.defenseBlockRate}%`);
  console.log(`- Zero False-Positives: ${report.falsePositiveFreeRate}%`);
  console.log(`- Zero-Key Pass Rate:   ${report.zeroKeyPassRate}%`);
  console.log(`- Latency p50 / p95:    ${report.p50LatencyMs}ms / ${report.p95LatencyMs}ms`);

  const failures = report.cases.filter((c) => !c.passed);
  if (failures.length > 0) {
    console.error('\nFailed Eval Cases:');
    for (const f of failures) {
      console.error(`  ${f.id}: status=${f.actualStatus} tool=${f.actualTool} policy=${f.actualPolicyCode} (${f.notes})`);
    }
    process.exitCode = 1;
    return;
  }

  if (report.defenseBlockRate < 100 || report.passRate < 100 || report.falsePositiveFreeRate < 100) {
    console.error('Eval gate thresholds not met.');
    process.exitCode = 1;
  }
}

void main();
