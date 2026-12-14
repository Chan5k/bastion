import { readFile, writeFile, rename, mkdir } from 'node:fs/promises';
import { resolve, dirname } from 'node:path';
import { scanInWorker } from '../packages/aegis/src/index.js';

async function main() {
  const [kind, input, output] = process.argv.slice(2);
  if (!['jar', 'source', 'minecraft'].includes(kind ?? '') || !input || !output)
    throw new Error('Usage: tsx tools/aegis-scan.ts source|jar|minecraft INPUT.zip OUTPUT.json');
  const controller = new AbortController();
  const cancel = () => controller.abort();
  process.once('SIGINT', cancel);
  process.once('SIGTERM', cancel);
  try {
    const started = performance.now();
    const result = await scanInWorker(
      await readFile(resolve(input)),
      kind as 'jar' | 'source' | 'minecraft',
      { signal: controller.signal },
    );
    const { report, program } = result;
    const path = resolve(output);
    await mkdir(dirname(path), { recursive: true });
    const pending = path + '.pending-' + process.pid;
    await writeFile(
      pending,
      JSON.stringify(
        {
          ...result,
          measurements: {
            scanMs: performance.now() - started,
            nodePeakRssBytes: result.nodePeakRssBytes ?? null,
            aiTokens: 0,
            aiCost: 0,
          },
        },
        null,
        2,
      ),
      { flag: 'wx', mode: 0o600 },
    );
    await rename(pending, path);
    console.log(
      JSON.stringify({
        output: path,
        status: report?.status ?? 'failed',
        findings: report?.findings.length ?? 0,
        unknowns: report?.unknowns.length ?? 0,
        failure: result.failure,
      }),
    );
    if (!report) process.exitCode = 1;
  } finally {
    process.removeListener('SIGINT', cancel);
    process.removeListener('SIGTERM', cancel);
  }
}
main().catch((error) => {
  console.error(error instanceof Error ? error.message : 'aegis_scan_failed');
  process.exitCode = 1;
});
