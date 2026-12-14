import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { resolve, dirname, join } from 'node:path';
import { createHash } from 'node:crypto';
import { z } from 'zod';
import { analyzeArtifact, sentinelConfig } from '@bastion/sentinel';
import { fixtureZip } from '../packages/sentinel/src/test-zip.js';

/** Offline, reproducible rule-level evaluation. Expected labels must be supplied, never inferred from findings. */
async function main() {
  const manifestPath = resolve(process.argv[2] ?? 'fixtures/sentinel/benchmark.json');
  const cases = z
    .array(
      z.object({
        id: z.string(),
        file: z.string(),
        kind: z.enum(['source', 'jar', 'minecraft']),
        rawSource: z.boolean().default(false),
        expectedRules: z.array(z.string()),
        dataset: z.string(),
        license: z.string(),
      }),
    )
    .parse(JSON.parse(await readFile(manifestPath, 'utf8')));
  const runId = new Date().toISOString().replaceAll(':', '-');
  const output = resolve('artifacts', 'sentinel-benchmark', runId);
  await mkdir(output, { recursive: true });
  const config = sentinelConfig();
  const results = [];
  let tp = 0,
    fp = 0,
    fn = 0;
  for (const sample of cases) {
    const bytes = await readFile(resolve(dirname(manifestPath), sample.file));
    const input = sample.rawSource
      ? fixtureZip([{ name: sample.id + '.java', body: bytes }])
      : bytes;
    const start = performance.now();
    try {
      const report = await analyzeArtifact(input, sample.kind, { config, dependencyLookup: false });
      const actual = [...new Set(report.findings.map((f) => f.rule))];
      const matched = actual.filter((rule) => sample.expectedRules.includes(rule)),
        unexpected = actual.filter((rule) => !sample.expectedRules.includes(rule)),
        missed = sample.expectedRules.filter((rule) => !actual.includes(rule));
      tp += matched.length;
      fp += unexpected.length;
      fn += missed.length;
      results.push({
        ...sample,
        sha256: createHash('sha256').update(bytes).digest('hex'),
        actual,
        matched,
        unexpected,
        missed,
        durationMs: Math.round(performance.now() - start),
        coverage: report.coverage,
      });
      await writeFile(join(output, sample.id + '.json'), JSON.stringify(report, null, 2));
    } catch (error) {
      fn += sample.expectedRules.length;
      results.push({
        ...sample,
        sha256: createHash('sha256').update(bytes).digest('hex'),
        error: error instanceof Error ? error.message : 'analysis_failed',
        durationMs: Math.round(performance.now() - start),
      });
    }
  }
  const report = {
    tool: 'Bastion Sentinel',
    toolVersion: '0.1.0',
    date: new Date().toISOString(),
    manifestHash: createHash('sha256')
      .update(await readFile(manifestPath))
      .digest('hex'),
    config: {
      maxInputBytes: config.maxInputBytes,
      maxEntries: config.maxEntries,
      maxDepth: config.maxDepth,
      timeoutMs: config.timeoutMs,
    },
    unit: 'distinct finding rules per labeled artifact',
    tp,
    fp,
    fn,
    precision: tp + fp ? tp / (tp + fp) : null,
    recall: tp + fn ? tp / (tp + fn) : null,
    falseNegativeRate: tp + fn ? fn / (tp + fn) : null,
    falsePositiveRate: null,
    falsePositiveRateNote: 'True-negative population is not defined in this rule-level manifest.',
    aiRequests: 0,
    aiCost: null,
    aiCostNote: 'AI is disabled for this deterministic benchmark; no provider cost was incurred.',
    results,
  };
  await writeFile(join(output, 'summary.json'), JSON.stringify(report, null, 2));
  console.log(
    JSON.stringify(
      {
        output,
        cases: cases.length,
        tp,
        fp,
        fn,
        precision: report.precision,
        recall: report.recall,
      },
      null,
      2,
    ),
  );
  if (results.some((r) => 'error' in r) || fn || fp) process.exitCode = 1;
}
main().catch((error) => {
  console.error(error instanceof Error ? error.message : 'benchmark_failed');
  process.exitCode = 1;
});
