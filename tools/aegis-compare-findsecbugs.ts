import { readFile, writeFile, mkdir, readdir } from 'node:fs/promises';
import { join, resolve, delimiter } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';
import { fixtureZip } from '../packages/sentinel/src/test-zip.js';
async function main() {
  const [evaluationArg, compiledArg, dependenciesArg, outputArg] = process.argv.slice(2);
  if (!evaluationArg || !compiledArg || !dependenciesArg || !outputArg)
    throw new Error(
      'Usage: EVALUATION_SUMMARY COMPILED_CLASSES DEPENDENCY_CLASSPATH OUTPUT_DIRECTORY',
    );
  const evaluation = JSON.parse(await readFile(resolve(evaluationArg), 'utf8')),
    compiled = resolve(compiledArg),
    output = resolve(outputArg);
  await mkdir(output, { recursive: false });
  const selected = new Set<string>(evaluation.caseIds),
    entries = [];
  for (const e of await readdir(compiled, { recursive: true, withFileTypes: true })) {
    if (!e.isFile() || !e.name.endsWith('.class')) continue;
    const full = join(e.parentPath, e.name),
      name = full.slice(compiled.length + 1).replaceAll('\\', '/');
    if (!name.includes('/testcode/') || selected.has(e.name.replace(/(?:\$.*)?\.class$/, '')))
      entries.push({ name, body: await readFile(full) });
  }
  const bytes = fixtureZip(entries),
    artifact = join(output, 'comparison.jar');
  await writeFile(artifact, bytes);
  const tools = (await readFile('tools/aegis-comparison/classpath.txt', 'utf8'))
      .trim()
      .split(delimiter),
    plugin = tools.find((f) => f.includes('findsecbugs-plugin-1.14.0.jar'));
  if (!plugin) throw new Error('comparison_plugin_missing');
  const auxiliary = join(output, 'auxiliary.txt');
  await writeFile(
    auxiliary,
    (await readFile(resolve(dependenciesArg), 'utf8')).trim().split(delimiter).join('\n'),
  );
  const xml = join(output, 'findsecbugs.xml'),
    args = [
      '-Xmx2g',
      '-cp',
      tools.filter((f) => f !== plugin).join(delimiter),
      'edu.umd.cs.findbugs.LaunchAppropriateUI',
      '-textui',
      '-pluginList',
      plugin,
      '-effort:max',
      '-low',
      '-xml:withMessages=' + xml,
      '-auxclasspathFromFile',
      auxiliary,
      artifact,
    ];
  const start = performance.now(),
    result = await promisify(execFile)('java', args, {
      timeout: 180000,
      maxBuffer: 8 * 1024 ** 2,
      windowsHide: true,
    });
  await writeFile(join(output, 'stderr.txt'), result.stderr);
  const raw = await readFile(xml, 'utf8'),
    actual = new Map<string, Set<string>>();
  const mapping = (type: string) =>
    type.startsWith('SQL_INJECTION')
      ? 'CWE-89'
      : type === 'COMMAND_INJECTION'
        ? 'CWE-78'
        : /^PATH_TRAVERSAL_(IN|OUT)$/.test(type)
          ? 'CWE-22'
          : undefined;
  const unmapped = new Set<string>();
  for (const match of raw.matchAll(
    /<BugInstance\b[^>]*\btype="([^"]+)"[^>]*>([\s\S]*?)<\/BugInstance>/g,
  )) {
    const cwe = mapping(match[1]!);
    if (!cwe) {
      unmapped.add(match[1]!);
      continue;
    }
    const owner =
      /<Class\b[^>]*\bclassname="org\.owasp\.benchmark\.testcode\.(BenchmarkTest\d+)"/.exec(
        match[2]!,
      )?.[1];
    if (owner && selected.has(owner)) {
      if (!actual.has(owner)) actual.set(owner, new Set());
      actual.get(owner)!.add(cwe);
    }
  }
  const rows = evaluation.results.map((r: { id: string; cwe: string; expected: boolean }) => ({
    ...r,
    actual: actual.get(r.id)?.has(r.cwe) ?? false,
  }));
  const metrics = ['CWE-22', 'CWE-78', 'CWE-89'].map((cwe) => {
    const samples = rows.filter((r: { cwe: string }) => r.cwe === cwe),
      tp = samples.filter(
        (r: { expected: boolean; actual: boolean }) => r.expected && r.actual,
      ).length,
      fp = samples.filter(
        (r: { expected: boolean; actual: boolean }) => !r.expected && r.actual,
      ).length,
      fn = samples.filter(
        (r: { expected: boolean; actual: boolean }) => r.expected && !r.actual,
      ).length,
      tn = samples.filter(
        (r: { expected: boolean; actual: boolean }) => !r.expected && !r.actual,
      ).length;
    return {
      cwe,
      cases: samples.length,
      tp,
      fp,
      fn,
      tn,
      precision: tp + fp ? tp / (tp + fp) : null,
      recall: tp + fn ? tp / (tp + fn) : null,
      f1: 2 * tp + fp + fn ? (2 * tp) / (2 * tp + fp + fn) : null,
    };
  });
  const toolHashes = await Promise.all(
    tools.map(async (f) => ({
      file: f.split(/[\\/]/).at(-1),
      sha256: createHash('sha256')
        .update(await readFile(f))
        .digest('hex'),
    })),
  );
  const summary = {
    tool: 'SpotBugs 4.10.5 + Find Security Bugs 1.14.0',
    licenses: 'LGPL; local evaluation dependencies only; see Maven artifact license metadata',
    artifactHash: createHash('sha256').update(bytes).digest('hex'),
    caseIds: evaluation.caseIds,
    evaluationSealHash: evaluation.sealHash,
    flags: ['-effort:max', '-low'],
    toolHashes,
    durationMs: performance.now() - start,
    metrics,
    unmappedRuleTypes: [...unmapped].sort(),
    missingClassWarnings: /missing|could not|error/i.test(result.stderr),
    analysisErrors: Number(/<Errors\b[^>]*errors="(\d+)"/.exec(raw)?.[1] ?? 0),
    limitations: [
      'Single combined artifact for comparator versus bounded Aegis batches; not an independent comparative study.',
      'CWE presence per servlet class; rule mapping explicit in harness; no evidence-path-equivalence assertion.',
      'Java process runtime excludes setup and JVM peak RSS was not measured. No superiority claim.',
    ],
    results: rows,
  };
  await writeFile(join(output, 'summary.json'), JSON.stringify(summary, null, 2));
  console.log(
    JSON.stringify({
      tool: summary.tool,
      metrics,
      analysisErrors: summary.analysisErrors,
      durationMs: summary.durationMs,
    }),
  );
}
main().catch((e) => {
  console.error(e instanceof Error ? e.message.slice(0, 1500) : 'comparison_failed');
  process.exitCode = 1;
});
