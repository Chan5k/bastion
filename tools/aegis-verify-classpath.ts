import { readFile } from 'node:fs/promises';
import { delimiter, resolve } from 'node:path';
import { createHash } from 'node:crypto';
async function main() {
  const [expectedArg, classpathArg] = process.argv.slice(2);
  if (!expectedArg || !classpathArg) throw new Error('Usage: EXPECTED_JAR_MANIFEST CLASSPATH_FILE');
  const expected = JSON.parse(await readFile(resolve(expectedArg), 'utf8'))
      .entries.map((e: { sha256: string }) => e.sha256)
      .sort(),
    actual = [];
  for (const file of (await readFile(resolve(classpathArg), 'utf8')).trim().split(delimiter))
    actual.push(
      createHash('sha256')
        .update(await readFile(file))
        .digest('hex'),
    );
  actual.sort();
  if (JSON.stringify(expected) !== JSON.stringify(actual))
    throw new Error('dependency_classpath_hash_mismatch');
  console.log(JSON.stringify({ verified: true, jars: actual.length }));
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
