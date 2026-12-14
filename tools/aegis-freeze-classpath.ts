import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { resolve, join, delimiter, basename } from 'node:path';
import { createHash } from 'node:crypto';
async function main() {
  const [input, outputArg] = process.argv.slice(2);
  if (!input || !outputArg) throw new Error('Usage: MAVEN_CLASSPATH_FILE OUTPUT_DIRECTORY');
  const output = resolve(outputArg);
  await mkdir(output, { recursive: true });
  const entries = [];
  for (const file of (await readFile(resolve(input), 'utf8')).trim().split(delimiter)) {
    const path = file.replaceAll('\\', '/'),
      match = /\/repository\/(.+)\/([^/]+)\/([^/]+)\/([^/]+\.jar)$/.exec(path);
    if (!match) throw new Error('maven_repository_layout_required');
    const group = match[1]!.replaceAll('/', '.'),
      artifact = match[2]!,
      version = match[3]!,
      base = artifact + '-' + version,
      filename = match[4]!;
    if (!filename.startsWith(base) || !/^[\w.-]+$/.test(group + artifact + version + filename))
      throw new Error('invalid_maven_coordinate');
    const classifier = filename.slice(base.length, -4).replace(/^-/, '');
    entries.push({
      group,
      artifact,
      version,
      ...(classifier ? { classifier } : {}),
      sha256: createHash('sha256')
        .update(await readFile(file))
        .digest('hex'),
    });
  }
  const deps = entries
    .map(
      (e) =>
        `<dependency><groupId>${e.group}</groupId><artifactId>${e.artifact}</artifactId><version>${e.version}</version>${e.classifier ? `<classifier>${e.classifier}</classifier>` : ''}<exclusions><exclusion><groupId>*</groupId><artifactId>*</artifactId></exclusion></exclusions></dependency>`,
    )
    .join('\n');
  await writeFile(
    join(output, 'pom.xml'),
    `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>bastion.research</groupId><artifactId>frozen-owasp-classpath</artifactId><version>1</version><description>Resolved dependency coordinates only; no benchmark lifecycle, profiles, extensions or customer builds.</description><dependencies>\n${deps}\n</dependencies></project>\n`,
  );
  await writeFile(
    join(output, 'expected-jars.json'),
    JSON.stringify({ source: basename(input), hashAlgorithm: 'SHA-256', entries }, null, 2),
  );
  console.log(JSON.stringify({ output, jars: entries.length }));
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
