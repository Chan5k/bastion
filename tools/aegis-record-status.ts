import { readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { evaluateRelease, ENGINE_VERSION, MODEL_VERSION } from '../packages/aegis/src/index.js';

async function json(path: string) {
  return JSON.parse(await readFile(path, 'utf8'));
}
async function proof(artifact: string) {
  return {
    artifact,
    sha256: createHash('sha256')
      .update(await readFile(artifact))
      .digest('hex'),
  };
}
async function main() {
  const tests = await json('artifacts/aegis-validation/tests.json');
  const benchmark = await json('artifacts/aegis-benchmark/summary.json');
  const foundation = await json('artifacts/aegis-foundation/summary.json');
  const runnerTests = await json('artifacts/aegis-validation/runner-tests.json');
  const frozenSeal = await json(
    'artifacts/aegis-external/owasp-heldout-candidate3/evaluation-seal.json',
  );
  const changedSinceSeal = [];
  for (const entry of frozenSeal.engineHashes) {
    const current = (await proof(entry.file)).sha256;
    if (current !== entry.sha256)
      changedSinceSeal.push({ file: entry.file, frozenHash: entry.sha256, currentHash: current });
  }
  if (changedSinceSeal.some((entry) => entry.file !== 'packages/aegis/src/docker-runner.ts'))
    throw new Error('analysis_changed_since_frozen_evaluation');
  const externalRuns = await Promise.all(
    [
      'owasp-development-candidate3',
      'owasp-heldout-candidate3',
      'juliet-candidate3',
      'findsecbugs-candidate3-heldout',
    ].map(async (name) => {
      const path = `artifacts/aegis-external/${name}/summary.json`,
        data = await json(path);
      return {
        name,
        artifact: path,
        proof: await proof(path),
        engineVersion: data.engineVersion ?? null,
        modelVersion: data.modelVersion ?? null,
        split: data.split ?? 'comparison',
        kind: data.kind ?? 'jar',
        unit: data.unit ?? 'CWE presence per servlet class',
        cases: data.results.length,
        metrics: data.metrics,
        evidenceReferenceValidity: data.evidenceReferenceValidity ?? null,
        limitations: data.limitations ?? [],
        sealHash: data.sealHash ?? data.evaluationSealHash ?? null,
      };
    }),
  );
  const isolation = await Promise.all(
    ['tenant-a', 'tenant-b'].map((t) => json(`artifacts/aegis-isolation/${t}/isolation.json`)),
  );
  const workloads = await Promise.all(
    ['WFly', 'LuckyBlockBattle'].map(async (name) => {
      const r = await json(`artifacts/aegis-workloads/${name}-candidate3.json`);
      return {
        name,
        artifactHash: r.report?.provenance.artifactHash ?? null,
        status: r.report?.status ?? 'failed',
        failure: r.failure ?? null,
        ...r.measurements,
        coverage: r.report?.coverage ?? null,
        classMetadataCount: r.program?.classes.length ?? 0,
        unknownCount: r.report?.unknowns.length ?? 0,
        incompleteness: [
          ...new Set([
            ...(r.program?.unknowns ?? []),
            ...(r.report?.unknowns ?? [])
              .filter((u: string) => /budget|deadline|cancelled/.test(u))
              .map((u: string) => u.split(':')[0]),
          ]),
        ],
        findings: r.report?.findings.length ?? 0,
        labels: 'unlabeled local workload; no vulnerability accuracy/safety conclusion',
      };
    }),
  );
  await writeFile(
    'artifacts/aegis-workloads/summary.json',
    JSON.stringify(
      {
        timestamp: new Date().toISOString(),
        memoryNote:
          'Node child high-water RSS, excludes Java child; graph import may be partial. AI disabled.',
        workloads,
      },
      null,
      2,
    ),
    { mode: 0o600 },
  );
  const testProof = await proof('artifacts/aegis-validation/tests.json');
  const benchmarkProof = await proof('artifacts/aegis-benchmark/summary.json');
  const evidence = {
    supportedCwes: ['CWE-89', 'CWE-78', 'CWE-22', 'CWE-470'],
    regressions: {
      source: tests.success ? testProof : null,
      jar: tests.success ? testProof : null,
      minecraft: tests.success ? testProof : null,
    },
    parserIsolation: await proof('artifacts/aegis-isolation/tenant-a/isolation.json'),
    tenantIsolation: null,
    aiFailureIsolation: tests.success ? testProof : null,
    limitationsSurfaced: tests.success ? testProof : null,
    reproducibleBenchmarks: benchmarkProof,
    representativePerformance: null,
    independentSecurityReview: null,
    knownCriticalTenantIssues: 0,
    evaluations: [
      ...benchmark.metrics.map(
        (m: {
          cwe: string;
          kind: string;
          split: string;
          precision: number;
          recall: number;
          tp: number;
          fn: number;
          fp: number;
          tn: number;
        }) => ({
          cwe: m.cwe,
          kind: m.kind,
          split: m.split,
          precision: m.precision,
          recall: m.recall,
          evidenceValidity: benchmark.evidenceReferenceValidity,
          positiveCases: m.tp + m.fn,
          negativeCases: m.fp + m.tn,
          proof: benchmarkProof,
        }),
      ),
      ...externalRuns
        .filter(
          (run) =>
            run.split === 'held-out' &&
            run.engineVersion === ENGINE_VERSION &&
            run.modelVersion === MODEL_VERSION,
        )
        .flatMap((run) =>
          run.metrics.map(
            (m: {
              cwe: string;
              precision: number;
              recall: number;
              tp: number;
              fp: number;
              fn: number;
              tn: number;
            }) => ({
              cwe: m.cwe,
              kind: run.kind,
              split: 'held-out',
              precision: m.precision,
              recall: m.recall,
              evidenceValidity: run.evidenceReferenceValidity,
              positiveCases: m.tp + m.fn,
              negativeCases: m.fp + m.tn,
              proof: run.proof,
            }),
          ),
        ),
    ],
  };
  // Development measurements can never satisfy the held-out release targets.
  const decision = evaluateRelease(evidence);
  const status = {
    date: '2026-10-17',
    status: 'release-candidate-blocked',
    engineVersion: ENGINE_VERSION,
    modelVersion: MODEL_VERSION,
    ...decision,
    tests: {
      passed: tests.numPassedTests,
      failed: tests.numFailedTests,
      total: tests.numTotalTests,
      skipped: tests.numPendingTests,
    },
    isolatedRunnerTests: {
      passed: runnerTests.numPassedTests,
      failed: runnerTests.numFailedTests,
      total: runnerTests.numTotalTests,
      artifact: 'artifacts/aegis-validation/runner-tests.json',
    },
    externalEvaluations: externalRuns,
    postEvaluationRuntimeChanges: {
      files: changedSinceSeal,
      reason:
        'Docker creation acknowledgement/cancellation race fixed after evaluation; analysis/model/producer/lock hashes remain unchanged. Updated real-container tests verify cleanup and absence of orphan containers.',
      tests: await proof('artifacts/aegis-validation/runner-tests.json'),
    },
    retainedFailedEvaluation: {
      artifact: 'artifacts/aegis-external/owasp-heldout-candidate2/summary.json',
      note: 'The metadata trust-boundary precision failure was retained. All 600 cases and their structural families were excluded before candidate 3 held-out evaluation.',
    },
    benchmark: {
      artifact: 'artifacts/aegis-benchmark/summary.json',
      cases: benchmark.results.length,
      unit: benchmark.unit,
      metrics: benchmark.metrics,
      evidenceReferenceValidity: benchmark.evidenceReferenceValidity,
      aiTokens: 0,
      aiCost: 0,
    },
    foundation: {
      artifact: 'artifacts/aegis-foundation/summary.json',
      classes: foundation.classes.length,
      samples: foundation.samples,
    },
    isolation: {
      artifactPattern: 'artifacts/aegis-isolation/tenant-*/isolation.json',
      runs: isolation,
    },
    workloadSummary: 'artifacts/aegis-workloads/summary.json',
    scopeNote:
      'Hosted integration, fresh-container recovery, selective Z3 checks, allocation-sensitive heap filtering and bounded incremental summary caching are implemented. OWASP structural-family hold-out covers JAR input for three CWEs; Juliet baseline methods are external validation, not a semantic-clone-free hold-out. Source/Minecraft held-out coverage, wider framework policy, independent tenant security review, accepted representative performance and trusted release attestations remain incomplete. knownCriticalTenantIssues=0 records currently known issues, not certification.',
    evidence,
  };
  await writeFile('docs/aegis/release-status.json', JSON.stringify(status, null, 2));
  console.log(
    JSON.stringify({
      productionReady: decision.productionReady,
      blockers: decision.blockers,
      tests: status.tests,
      workloads,
    }),
  );
}
main().catch((error) => {
  console.error(error instanceof Error ? error.message : 'status_failed');
  process.exitCode = 1;
});
