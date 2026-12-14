import { readFile, writeFile, rename } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { resolve, dirname, join } from 'node:path';
import { analyzeArtifact, sentinelConfig, type SentinelReport } from '@bastion/sentinel';
import { scanInWorker, mergeAegisReport } from '../packages/aegis/src/index.js';
async function main() {
  const [kind, input, output] = process.argv.slice(2);
  if (!['source', 'jar', 'minecraft'].includes(kind ?? '') || !input || !output)
    throw new Error('invalid_job_arguments');
  const bytes = await readFile(input),
    sha256 = createHash('sha256').update(bytes).digest('hex'),
    destination = resolve(output);
  const base = (): SentinelReport => ({
    schemaVersion: '1.0',
    toolVersion: '0.2.0',
    sha256,
    inputKind: kind as 'source' | 'jar' | 'minecraft',
    formats: [],
    coverage: { entries: 0, sourceFiles: 0, classes: 0, methods: 0, failedFiles: 0 },
    stages: [],
    findings: [],
    dependencies: [],
    methods: [],
    classIndex: [],
    limitations: [],
    ai: { status: 'disabled', investigations: [] },
  });
  const atomic = async (path: string, value: unknown) => {
    const pending = path + '.pending';
    await writeFile(pending, JSON.stringify(value), { mode: 0o600 });
    await rename(pending, path);
  };
  let legacy = base();
  try {
    legacy = await analyzeArtifact(bytes, kind as 'source' | 'jar' | 'minecraft', {
      config: {
        ...sentinelConfig({ SENTINEL_ENABLED: 'false', SENTINEL_AI_ENABLED: 'false' }),
        timeoutMs: 15000,
      },
      dependencyLookup: false,
    });
  } catch {
    legacy.limitations.push(
      'Legacy parsing was unavailable; Aegis analysis continues independently.',
    );
    legacy.stages.push({ name: 'legacy-analysis', status: 'partial' });
  }
  await atomic(join(dirname(destination), 'checkpoint.json'), legacy);
  const result = await scanInWorker(bytes, kind as 'source' | 'jar' | 'minecraft', {
    timeoutMs: 60000,
  });
  let report = legacy;
  if (result.report) report = mergeAegisReport(legacy, result.report);
  else {
    report.stages.push({
      name: 'aegis',
      status: 'partial',
      detail: result.failure ?? 'worker_failed',
    });
    report.limitations.push('Aegis did not produce a graph; this scan is incomplete.');
  }
  await atomic(destination, report);
  console.log(
    JSON.stringify({
      sha256,
      status: report.aegis?.status ?? 'partial',
      findings: report.findings.length,
    }),
  );
}
main().catch(() => {
  console.error('isolated_job_failed');
  process.exitCode = 1;
});
