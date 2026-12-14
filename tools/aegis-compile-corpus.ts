import { readFile, writeFile, mkdir, readdir } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { promisify } from 'node:util';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
const run = promisify(execFile);
async function main() {
  const [sourceArg, classpathArg, outputArg] = process.argv.slice(2);
  if (!sourceArg || !classpathArg || !outputArg)
    throw new Error(
      'Usage: tsx tools/aegis-compile-corpus.ts SOURCE_DIRECTORY CLASSPATH_FILE OUTPUT_DIRECTORY',
    );
  const source = resolve(sourceArg),
    output = resolve(outputArg),
    cp = (await readFile(resolve(classpathArg), 'utf8')).trim();
  const files = (await readdir(source, { recursive: true, withFileTypes: true }))
    .filter((e) => e.isFile() && e.name.endsWith('.java'))
    .map((e) => join(e.parentPath, e.name))
    .sort();
  await mkdir(output, { recursive: true });
  const quote = (s: string) => '"' + s.replaceAll('\\', '/').replaceAll('"', '\\"') + '"';
  const args = join(output, 'javac.args');
  await writeFile(
    args,
    [
      '-proc:none',
      '-implicit:none',
      '-encoding',
      'UTF-8',
      '--release',
      '8',
      '-g',
      '-classpath',
      quote(cp),
      '-d',
      quote(join(output, 'classes')),
      ...files.map(quote),
    ].join('\n'),
  );
  const start = performance.now();
  try {
    await run('javac', ['-J-Xmx1g', '@' + args], {
      timeout: 180000,
      windowsHide: true,
      maxBuffer: 4 * 1024 ** 2,
    });
    const hashes = [];
    for (const file of files)
      hashes.push({
        file: file.slice(source.length + 1).replaceAll('\\', '/'),
        sha256: createHash('sha256')
          .update(await readFile(file))
          .digest('hex'),
      });
    const dependencies = [];
    for (const path of cp.split(process.platform === 'win32' ? ';' : ':'))
      dependencies.push({
        file: path.split(/[\\/]/).at(-1),
        sha256: createHash('sha256')
          .update(await readFile(path))
          .digest('hex'),
      });
    await writeFile(
      join(output, 'compilation.json'),
      JSON.stringify(
        {
          files: hashes,
          dependencies,
          durationMs: performance.now() - start,
          processors: false,
          release: 8,
        },
        null,
        2,
      ),
    );
    console.log(
      JSON.stringify({ output, compiled: files.length, durationMs: performance.now() - start }),
    );
  } catch (error) {
    if (error && typeof error === 'object' && 'stderr' in error)
      await writeFile(join(output, 'compile-errors.txt'), String(error.stderr));
    throw error;
  }
}
main().catch((e) => {
  console.error(e instanceof Error ? e.message.slice(0, 1500) : 'compilation_failed');
  process.exitCode = 1;
});
