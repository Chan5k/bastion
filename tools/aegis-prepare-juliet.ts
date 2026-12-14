import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { join, resolve, dirname, delimiter } from 'node:path';
import { createHash } from 'node:crypto';
import unzipper from 'unzipper';
async function main() {
  const archive = resolve(process.argv[2] ?? 'artifacts/sentinel-juliet-java-1.3.zip'),
    output = resolve(process.argv[3] ?? 'artifacts/aegis-external/juliet');
  const bytes = await readFile(archive),
    directory = await unzipper.Open.buffer(bytes);
  await mkdir(output, { recursive: false });
  const selected = directory.files.filter(
    (f) =>
      f.type === 'File' &&
      (/^Java\/src\/testcasesupport\/[^/]+\.java$/.test(f.path) ||
        /^Java\/src\/testcases\/CWE(?:22|23|36|78|89|470)_[\w/]+_01\.java$/.test(f.path)),
  );
  const manifest = [];
  for (const entry of selected) {
    const name = entry.path.slice('Java/src/'.length);
    if (name.split('/').some((p) => p === '..' || p === '.' || !p) || !/^[\w/]+\.java$/.test(name))
      throw new Error('invalid_corpus_path');
    const body = await entry.buffer(),
      path = join(output, 'source', name);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, body, { flag: 'wx' });
    manifest.push({ file: name, sha256: createHash('sha256').update(body).digest('hex') });
  }
  const dependencies = [];
  for (const [index, entry] of directory.files
    .filter((f) => /^Java\/lib\/[^/]+\.jar$/.test(f.path))
    .entries()) {
    const body = await entry.buffer(),
      path = join(output, 'lib', index + '.jar');
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, body, { flag: 'wx' });
    dependencies.push({
      path,
      name: entry.path,
      sha256: createHash('sha256').update(body).digest('hex'),
    });
  }
  await writeFile(join(output, 'classpath.txt'), dependencies.map((d) => d.path).join(delimiter));
  await writeFile(
    join(output, 'dataset.json'),
    JSON.stringify(
      {
        suite: 'NIST Juliet Java 1.3',
        archiveSha256: createHash('sha256').update(bytes).digest('hex'),
        selection:
          'All baseline _01.java cases for CWE-22/23/36/78/89/470 and original testcasesupport; CWE-23/36 are evaluated in the CWE-22 parent category; no target execution',
        labelConvention:
          'bad method vulnerable; good and good* methods patched; wrapper good method excluded from site count',
        sourceLicense:
          'See original per-file source headers and archive manifest; corpus retained only for local evaluation',
        files: manifest,
        dependencies,
      },
      null,
      2,
    ),
  );
  console.log(
    JSON.stringify({ output, sources: manifest.length, dependencies: dependencies.length }),
  );
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
