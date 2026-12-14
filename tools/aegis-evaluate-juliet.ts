import { readFile, writeFile, mkdir, readdir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { fixtureZip } from '../packages/sentinel/src/test-zip.js';
import {
  importArtifact,
  analyze,
  validateEvidence,
  digest,
  ENGINE_VERSION,
  MODEL_VERSION,
} from '../packages/aegis/src/index.js';
async function main() {
  const root = resolve(process.argv[2] ?? 'artifacts/aegis-external/juliet'),
    output = resolve(process.argv[3] ?? 'artifacts/aegis-external/juliet-results'),
    compiled = join(root, 'compiled/classes');
  await mkdir(output, { recursive: false });
  const entries = (await readdir(compiled, { recursive: true, withFileTypes: true })).filter(
      (e) => e.isFile() && e.name.endsWith('.class'),
    ),
    helpers: { name: string; body: Buffer }[] = [],
    cases: { name: string; body: Buffer }[] = [];
  for (const e of entries) {
    const path = join(e.parentPath, e.name),
      entry = {
        name: path.slice(compiled.length + 1).replaceAll('\\', '/'),
        body: await readFile(path),
      };
    if (entry.name.startsWith('testcasesupport/')) helpers.push(entry);
    else cases.push(entry);
  }
  cases.sort((a, b) => a.name.localeCompare(b.name));
  const seal = {
    engineVersion: ENGINE_VERSION,
    modelVersion: MODEL_VERSION,
    kind: 'jar',
    split: 'external-validation',
    purpose:
      'First run on baseline Juliet cases; no benchmark-specific engine rules. Results are now exposed, not reusable as untouched hold-out after tuning.',
    datasetHash: digest(JSON.parse(await readFile(join(root, 'dataset.json'), 'utf8'))),
    compilationHash: digest(
      JSON.parse(await readFile(join(root, 'compiled/compilation.json'), 'utf8')),
    ),
    caseArtifacts: cases.map((c) => ({ name: c.name, sha256: digest(c.body.toString('base64')) })),
  };
  await writeFile(join(output, 'evaluation-seal.json'), JSON.stringify(seal, null, 2));
  const results: {
    method: string;
    cwe: string;
    expected: boolean;
    actual: boolean;
    status: string;
  }[] = [];
  let evidence = 0,
    valid = 0;
  for (let offset = 0; offset < cases.length; offset += 8) {
    const start = performance.now(),
      batch = cases.slice(offset, offset + 8),
      program = await importArtifact(fixtureZip([...helpers, ...batch]), {
        kind: 'jar',
        timeoutMs: 60000,
      }),
      report = analyze(program, { policy: { deadlineMs: 60000, maxSteps: 1000000 } });
    validateEvidence(report, program);
    evidence += report.findings.length;
    valid += report.findings.length;
    for (const method of program.methods) {
      if (
        !method.owner.startsWith('testcases/') ||
        !/^bad$|^good/.test(method.name) ||
        !method.entry
      )
        continue;
      if (
        method.name === 'good' &&
        method.nodes.some((n) => n.call?.owner === method.owner && n.call.name.startsWith('good'))
      )
        continue;
      const originalCwe = /\/CWE(\d+)_/.exec(method.owner)?.[1];
      if (!originalCwe) continue;
      const cwe = ['23', '36'].includes(originalCwe) ? '22' : originalCwe;
      results.push({
        method: method.id,
        cwe: 'CWE-' + cwe,
        expected: method.name === 'bad',
        actual: report.findings.some(
          (f) =>
            f.cwe === 'CWE-' + cwe && f.evidence.nodes.some((id) => id.startsWith(method.id + '@')),
        ),
        status: report.status,
      });
    }
    await writeFile(
      join(output, 'batch-' + offset + '.json'),
      JSON.stringify(
        {
          report,
          artifactHash: program.artifactHash,
          durationMs: performance.now() - start,
          nodePeakRssBytes: process.resourceUsage().maxRSS * 1024,
        },
        null,
        2,
      ),
    );
    console.log(
      JSON.stringify({
        completed: Math.min(offset + 8, cases.length),
        total: cases.length,
        findings: report.findings.length,
      }),
    );
  }
  const metrics = ['CWE-22', 'CWE-78', 'CWE-89', 'CWE-470'].map((cwe) => {
    const rows = results.filter((r) => r.cwe === cwe),
      tp = rows.filter((r) => r.expected && r.actual).length,
      fp = rows.filter((r) => !r.expected && r.actual).length,
      fn = rows.filter((r) => r.expected && !r.actual).length,
      tn = rows.filter((r) => !r.expected && !r.actual).length;
    return {
      cwe,
      cases: rows.length,
      tp,
      fp,
      fn,
      tn,
      precision: tp + fp ? tp / (tp + fp) : null,
      recall: tp + fn ? tp / (tp + fn) : null,
      f1: 2 * tp + fp + fn ? (2 * tp) / (2 * tp + fp + fn) : null,
    };
  });
  await writeFile(
    join(output, 'summary.json'),
    JSON.stringify(
      {
        ...seal,
        sealHash: digest(seal),
        unit: 'Labeled bad/good leaf method; wrapper good methods excluded; presence attributed by exact witness method IDs',
        metrics,
        evidenceReferenceValidity: evidence ? valid / evidence : null,
        nodePeakRssBytes: process.resourceUsage().maxRSS * 1024,
        aiTokens: 0,
        aiCost: 0,
        results,
      },
      null,
      2,
    ),
  );
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
