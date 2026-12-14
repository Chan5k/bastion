import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { resolve, dirname, join } from 'node:path';
import { z } from 'zod';
import { createHash } from 'node:crypto';
import { fixtureZip } from '../packages/sentinel/src/test-zip.js';
import {
  importArtifact,
  analyze,
  validateEvidence,
  digest,
  ENGINE_VERSION,
  MODEL_VERSION,
} from '../packages/aegis/src/index.js';

const Sample = z
  .object({
    id: z.string().regex(/^[\w-]+$/),
    file: z.string(),
    kind: z.enum(['source', 'jar', 'minecraft']),
    rawSource: z.boolean().default(false),
    dataset: z.string().min(1),
    split: z.enum(['development', 'held-out']),
    family: z.string().min(1),
    license: z.string().min(1),
    evaluatedCwes: z.array(z.string().regex(/^CWE-\d+$/)).min(1),
    expectedCwes: z.array(z.string().regex(/^CWE-\d+$/)),
  })
  .strict();
async function main() {
  const path = resolve(process.argv[2] ?? 'fixtures/aegis/benchmark.json'),
    output = resolve(process.argv[3] ?? 'artifacts/aegis-benchmark');
  const raw = await readFile(path, 'utf8'),
    manifest = z.array(Sample).min(1).parse(JSON.parse(raw));
  const ids = new Set<string>(),
    splits = new Map<string, string>();
  const samples = [];
  for (const s of manifest) {
    if (ids.has(s.id) || s.expectedCwes.some((c) => !s.evaluatedCwes.includes(c)))
      throw new Error('invalid_labels');
    ids.add(s.id);
    const bytes = await readFile(resolve(dirname(path), s.file)),
      hash = createHash('sha256').update(bytes).digest('hex');
    for (const key of [hash, 'family:' + s.dataset + ':' + s.family]) {
      if (splits.has(key) && splits.get(key) !== s.split)
        throw new Error('development_heldout_leakage');
      splits.set(key, s.split);
    }
    samples.push({ s, bytes, hash });
  }
  await mkdir(output, { recursive: true });
  const groups = new Map<
    string,
    {
      split: string;
      cwe: string;
      kind: string;
      tp: number;
      fp: number;
      fn: number;
      tn: number;
      applications: number;
    }
  >();
  const results = [];
  let validEvidence = 0,
    evidence = 0;
  for (const { s, bytes, hash } of samples) {
    const start = performance.now();
    let actual: string[] = [],
      status = 'failed',
      methods = 0,
      bodyMethods = 0,
      nodes = 0,
      unknowns: string[] = [];
    try {
      const input = s.rawSource
        ? fixtureZip([{ name: s.file.split(/[\\/]/).at(-1)!, body: bytes }])
        : bytes;
      const program = await importArtifact(input, { kind: s.kind });
      const report = analyze(program);
      validateEvidence(report, program);
      actual = [...new Set(report.findings.map((f) => f.cwe))].sort();
      status = report.status;
      methods = report.coverage.methods;
      bodyMethods = report.coverage.bodyMethods;
      nodes = report.coverage.nodes;
      unknowns = report.unknowns;
      evidence += report.findings.length;
      validEvidence += report.findings.length;
      await writeFile(join(output, s.id + '.json'), JSON.stringify({ report, program }, null, 2), {
        mode: 0o600,
      });
    } catch (error) {
      unknowns = [error instanceof Error ? error.message : 'analysis_failed'];
    }
    for (const cwe of s.evaluatedCwes) {
      const key = [s.split, cwe, s.kind].join('/');
      const g = groups.get(key) ?? {
        split: s.split,
        cwe,
        kind: s.kind,
        tp: 0,
        fp: 0,
        fn: 0,
        tn: 0,
        applications: 0,
      };
      g.applications++;
      if (s.expectedCwes.includes(cwe)) {
        if (actual.includes(cwe)) g.tp++;
        else g.fn++;
      } else if (actual.includes(cwe)) g.fp++;
      else g.tn++;
      groups.set(key, g);
    }
    results.push({
      ...s,
      sha256: hash,
      actualCwes: actual,
      status,
      methods,
      bodyMethods,
      nodes,
      unknowns,
      durationMs: performance.now() - start,
    });
  }
  const metrics = [...groups.values()].map((g) => ({
    ...g,
    precision: g.tp + g.fp ? g.tp / (g.tp + g.fp) : null,
    recall: g.tp + g.fn ? g.tp / (g.tp + g.fn) : null,
    f1: 2 * g.tp + g.fp + g.fn ? (2 * g.tp) / (2 * g.tp + g.fp + g.fn) : null,
    falsePositiveCwesPerApplication: g.fp / g.applications,
  }));
  const summary = {
    schemaVersion: 'aegis-benchmark/1',
    engineVersion: ENGINE_VERSION,
    modelVersion: MODEL_VERSION,
    manifestHash: createHash('sha256').update(raw).digest('hex'),
    timestamp: new Date().toISOString(),
    unit: 'CWE presence per labeled artifact; not individual vulnerability-site precision',
    metrics,
    evidenceReferenceValidity: evidence ? validEvidence / evidence : null,
    nodePeakRssBytes: process.resourceUsage().maxRSS * 1024,
    memoryNote:
      'Node process high-water RSS only; JVM children are excluded. Use container cgroup memory.peak for whole-worker peak memory.',
    aiTokens: 0,
    aiCost: 0,
    aiNote: 'Hosted AI disabled; deterministic offline analysis only.',
    limitations: [
      'Development fixtures cannot establish external precision or recall.',
      'Partial/failed scans count missed positive labels as false negatives. Negative labels with no findings do not prove safety.',
      'Coverage counts imported bodies; source compilation and missing dependencies can reduce coverage.',
      'OWASP, Juliet, held-out projects, obfuscated pairs and independent tool comparisons have not been evaluated by this run.',
    ],
    results,
  };
  await writeFile(join(output, 'summary.json'), JSON.stringify(summary, null, 2), { mode: 0o600 });
  console.log(
    JSON.stringify(
      {
        output,
        cases: results.length,
        metrics,
        evidenceReferenceValidity: summary.evidenceReferenceValidity,
      },
      null,
      2,
    ),
  );
  if (results.some((r) => r.status === 'failed') || metrics.some((m) => m.fp || m.fn))
    process.exitCode = 1;
}
main().catch((error) => {
  console.error(error instanceof Error ? error.message : 'benchmark_failed');
  process.exitCode = 1;
});
