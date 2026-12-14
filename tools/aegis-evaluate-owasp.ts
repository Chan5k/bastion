import { readFile, writeFile, readdir, mkdir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { fixtureZip } from '../packages/sentinel/src/test-zip.js';
import {
  importArtifact,
  analyze,
  validateEvidence,
  ENGINE_VERSION,
  MODEL_VERSION,
  digest,
} from '../packages/aegis/src/index.js';
async function main() {
  const root = resolve(process.argv[2] ?? 'artifacts/aegis-external/owasp-source'),
    compiled = resolve(process.argv[3] ?? 'artifacts/aegis-external/owasp-complete/classes'),
    output = resolve(process.argv[4] ?? 'artifacts/aegis-external/owasp-results');
  const batchSize = Number(process.argv[5] ?? 40),
    maximum = Number(process.argv[6] ?? 100000);
  if (
    !Number.isSafeInteger(batchSize) ||
    batchSize < 1 ||
    batchSize > 100 ||
    !Number.isSafeInteger(maximum) ||
    maximum < 1
  )
    throw new Error('invalid_evaluation_budget');
  const split = process.argv[7] ?? 'development';
  if (!['development', 'held-out'].includes(split)) throw new Error('invalid_split');
  const labels = await readFile(join(root, 'expectedresults-1.2.csv'), 'utf8');
  const all = labels
    .split(/\r?\n/)
    .filter((l) => l && !l.startsWith('#'))
    .map((l) => {
      const [id, category, expected, cwe] = l.split(',');
      return { id: id!, category: category!, expected: expected === 'true', cwe: 'CWE-' + cwe };
    })
    .filter((c) => ['CWE-22', 'CWE-78', 'CWE-89'].includes(c.cwe))
    .sort((a, b) => a.id.localeCompare(b.id));
  const families = new Map<string, string>(),
    sources = new Map<string, string>();
  for (const c of all) {
    const source = await readFile(
      join(root, 'src/main/java/org/owasp/benchmark/testcode', c.id + '.java'),
      'utf8',
    );
    sources.set(c.id, digest(source));
    // Structural clone proxy: tokenize before dropping literals/comments, preserving API/control tokens.
    const tokens =
      source.match(
        /\/\*[\s\S]*?\*\/|\/\/[^\r\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[A-Za-z_$][\w$]*|\d+(?:\.\d+)?|[^\s]/g,
      ) ?? [];
    const normalized = tokens
      .filter((t) => !t.startsWith('/*') && !t.startsWith('//'))
      .map((t) => (/^["']/.test(t) ? 'LITERAL' : /^\d/.test(t) ? 'NUMBER' : t.replace(/\d+/g, '#')))
      .join(' ');
    families.set(c.id, digest(normalized));
  }
  const historyPath = process.argv[8],
    history = historyPath ? JSON.parse(await readFile(resolve(historyPath), 'utf8')) : null;
  const exposed = new Set<string>([
    ...all.slice(0, 120).map((c) => c.id),
    ...(history?.caseIds ?? []),
  ]);
  const developmentFamilies = new Set(
    all.filter((c) => exposed.has(c.id)).map((c) => families.get(c.id)!),
  );
  const pool =
    split === 'held-out'
      ? all.filter((c) => !exposed.has(c.id) && !developmentFamilies.has(families.get(c.id)!))
      : history
        ? all.filter((c) => exposed.has(c.id))
        : all;
  const cases = pool.slice(0, maximum);
  if (!cases.length) throw new Error('no_family_disjoint_evaluation_cases');
  const entries = (await readdir(compiled, { recursive: true, withFileTypes: true })).filter(
    (e) => e.isFile() && e.name.endsWith('.class'),
  );
  const helpers = [];
  const tests = new Map<string, { name: string; body: Buffer }[]>();
  for (const e of entries) {
    const full = join(e.parentPath, e.name),
      name = full.slice(compiled.length + 1).replaceAll('\\', '/'),
      body = await readFile(full),
      owner = e.name.replace(/(?:\$.*)?\.class$/, '');
    if (name.includes('/testcode/')) {
      if (!tests.has(owner)) tests.set(owner, []);
      tests.get(owner)!.push({ name, body });
    } else helpers.push({ name, body });
  }
  await mkdir(output, { recursive: false });
  const results: {
    id: string;
    category: string;
    expected: boolean;
    cwe: string;
    actual: boolean;
    status: string;
    graphHash?: string;
    error?: string;
  }[] = [];
  let valid = 0,
    total = 0;
  const engineFiles = (await readdir(resolve('packages/aegis/src')))
    .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
    .map((f) => 'packages/aegis/src/' + f)
    .concat([
      'packages/shared/src/aegis.ts',
      'tools/aegis-analyzer/src/bastion/aegis/Main.java',
      'tools/aegis-analyzer/aegis-analyzer.jar',
      'package-lock.json',
    ]);
  const engineHashes = await Promise.all(
    engineFiles.map(async (file) => ({
      file,
      sha256: createHash('sha256')
        .update(await readFile(file))
        .digest('hex'),
    })),
  );
  const compilation = JSON.parse(await readFile(join(compiled, '../compilation.json'), 'utf8'));
  const seal = {
    engineVersion: ENGINE_VERSION,
    modelVersion: MODEL_VERSION,
    engineHashes,
    compilationHash: digest(compilation),
    labelHash: createHash('sha256').update(labels).digest('hex'),
    licenseHash: digest(await readFile(join(root, 'LICENSE'), 'utf8')),
    batchSize,
    split,
    kind: 'jar',
    familyPolicy:
      'literal/comment/case-identifier normalized source token clones; conservative structural proxy, not a semantic-clone guarantee',
    excludedDevelopmentCases: split === 'held-out' ? exposed.size : 0,
    consumedEvaluationHash: history ? digest(history) : null,
    excludedDevelopmentFamilies: split === 'held-out' ? developmentFamilies.size : 0,
    caseIds: cases.map((c) => c.id),
    caseFamilies: Object.fromEntries(cases.map((c) => [c.id, families.get(c.id)])),
    sourceHashes: Object.fromEntries(cases.map((c) => [c.id, sources.get(c.id)])),
    purpose:
      split === 'held-out'
        ? 'Frozen engine; first evaluation of structurally disjoint cases; consuming results forbids reusing them as untouched held-out cases after tuning.'
        : 'external development evaluation; exposed labels must not be represented as untouched held-out data',
  };
  await writeFile(join(output, 'evaluation-seal.json'), JSON.stringify(seal, null, 2));
  for (let offset = 0; offset < cases.length; offset += batchSize) {
    const batch = cases.slice(offset, offset + batchSize),
      start = performance.now(),
      bytes = fixtureZip([...helpers, ...batch.flatMap((c) => tests.get(c.id) ?? [])]);
    try {
      const program = await importArtifact(bytes, { kind: 'jar', timeoutMs: 60000 }),
        report = analyze(program, { policy: { deadlineMs: 60000, maxSteps: 1000000 } });
      validateEvidence(report, program);
      total += report.findings.length;
      valid += report.findings.length;
      const ids = new Set(batch.map((c) => c.id)),
        actual = new Map<string, Set<string>>();
      for (const f of report.findings) {
        const owners = new Set(
          f.evidence.nodes.flatMap((n) => {
            const m = /org\/owasp\/benchmark\/testcode\/(BenchmarkTest\d+)/.exec(n);
            return m ? [m[1]!] : [];
          }),
        );
        for (const owner of owners)
          if (ids.has(owner)) {
            if (!actual.has(owner)) actual.set(owner, new Set());
            actual.get(owner)!.add(f.cwe);
          }
      }
      for (const c of batch)
        results.push({
          ...c,
          actual: actual.get(c.id)?.has(c.cwe) ?? false,
          status: report.status,
          graphHash: report.provenance.programHash,
        });
      await writeFile(
        join(output, `batch-${offset}.json`),
        JSON.stringify(
          {
            report,
            artifactHash: program.artifactHash,
            coverage: report.coverage,
            caseIds: batch.map((c) => c.id),
            durationMs: performance.now() - start,
            nodePeakRssBytes: process.resourceUsage().maxRSS * 1024,
          },
          null,
          2,
        ),
      );
      console.log(
        JSON.stringify({
          completed: Math.min(offset + batchSize, cases.length),
          total: cases.length,
          findings: report.findings.length,
          steps: report.coverage.steps,
          durationMs: performance.now() - start,
        }),
      );
    } catch (error) {
      for (const c of batch)
        results.push({
          ...c,
          actual: false,
          status: 'failed',
          error: error instanceof Error ? error.message.slice(0, 200) : 'failed',
        });
    }
    const metrics = ['CWE-22', 'CWE-78', 'CWE-89'].map((cwe) => {
      const rows = results.filter((c) => c.cwe === cwe),
        tp = rows.filter((c) => c.expected && c.actual).length,
        fp = rows.filter((c) => !c.expected && c.actual).length,
        fn = rows.filter((c) => c.expected && !c.actual).length,
        tn = rows.filter((c) => !c.expected && !c.actual).length;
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
          unit: 'CWE presence per labeled servlet class, attributed using actual witness identities; partial failures count missed positives',
          metrics,
          evidenceReferenceValidity: total ? valid / total : null,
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
  if (results.some((r) => r.status === 'failed')) process.exitCode = 1;
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
