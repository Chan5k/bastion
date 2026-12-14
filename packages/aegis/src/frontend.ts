import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, writeFile, rm, mkdir, readdir, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname, delimiter, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readArchive, sentinelConfig } from '@bastion/sentinel';
import { createHash } from 'node:crypto';
import { validateProgram, type Program } from './ir.js';
import { decodeWire } from './wire.js';

const run = promisify(execFile);
const toolHome = fileURLToPath(new URL('../../../tools/aegis-analyzer/', import.meta.url));
const asmHome = fileURLToPath(new URL('../../../tools/sentinel-analyzer/lib/*', import.meta.url));
export interface FrontendOptions {
  kind: 'source' | 'jar' | 'minecraft';
  signal?: AbortSignal;
  timeoutMs?: number;
  // Dependency bytes are caller-supplied artifacts, never paths or downloaded builds.
  dependencies?: { name: string; version: string; bytes: Buffer; analyze?: boolean }[];
}
export async function importArtifact(bytes: Buffer, options: FrontendOptions): Promise<Program> {
  // Production callers must use the credential-free, resource-limited parser container.
  if (
    process.env.NODE_ENV === 'production' &&
    (process.env.AEGIS_SANDBOX !== 'container' ||
      [
        'DATABASE_URL',
        'GEMINI_API_KEY',
        'S3_SECRET_ACCESS_KEY',
        'WORKER_API_TOKEN',
        'SENTINEL_WORKER_API_TOKEN',
      ].some((k) => process.env[k]))
  )
    throw new Error('aegis_isolated_parser_required');
  const timeout = options.timeoutMs ?? 30_000;
  const signal = options.signal
    ? AbortSignal.any([options.signal, AbortSignal.timeout(timeout)])
    : AbortSignal.timeout(timeout);
  const config = sentinelConfig({ SENTINEL_ENABLED: 'false', SENTINEL_AI_ENABLED: 'false' });
  const entries = await readArchive(bytes, config, signal, {
    identity: options.kind === 'source' ? 'portable' : 'jvm-memory-only',
  });
  const home = await mkdtemp(join(tmpdir(), 'bastion-aegis-'));
  const javaHome = process.env.JAVA_HOME;
  const executable = (name: string) =>
    javaHome ? join(javaHome, 'bin', name + (process.platform === 'win32' ? '.exe' : '')) : name;
  const env = {
    PATH: process.env.PATH,
    TEMP: home,
    TMP: home,
    LANG: 'C.UTF-8',
    ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
  };
  const unknowns: string[] = [],
    manifest: string[] = [];
  const dependencies: Program['dependencies'] = [];
  const addClass = async (name: string, body: Buffer) => {
    const path = join(home, `class-${manifest.length}.class`);
    await writeFile(path, body, { flag: 'wx', mode: 0o600 });
    manifest.push(
      Buffer.from(name).toString('base64') + '\t' + Buffer.from(path).toString('base64'),
    );
  };
  try {
    const classpath: string[] = [];
    const embedded =
      options.kind === 'source'
        ? entries
            .filter((e) => e.path.endsWith('.jar') && !e.path.includes('!/'))
            .map((e) => ({ name: e.path, version: 'unknown', bytes: e.bytes, analyze: false }))
        : [];
    const deps = [...(options.dependencies ?? []), ...embedded];
    let expandedBytes = entries.reduce((sum, e) => sum + e.bytes.length, 0),
      expandedEntries = entries.length;
    if (
      deps.length > 256 ||
      deps.reduce((sum, d) => sum + d.bytes.length, 0) > config.maxExpandedBytes
    )
      throw new Error('dependency_budget');
    for (const [i, d] of deps.entries()) {
      signal.throwIfAborted();
      const depEntries = await readArchive(d.bytes, config, signal, {
        identity: 'jvm-memory-only',
      });
      expandedBytes += depEntries.reduce((sum, e) => sum + e.bytes.length, 0);
      expandedEntries += depEntries.length;
      if (expandedBytes > config.maxExpandedBytes || expandedEntries > config.maxEntries)
        throw new Error('aggregate_dependency_expansion_budget');
      const path = join(home, `dependency-${i}.jar`);
      await writeFile(path, d.bytes, { flag: 'wx', mode: 0o600 });
      classpath.push(path);
      dependencies.push({
        name: d.name,
        version: d.version,
        sha256: createHash('sha256').update(d.bytes).digest('hex'),
      });
      for (const e of depEntries.filter((e) => d.analyze !== false && e.path.endsWith('.class')))
        await addClass(`dependency-${i}/${e.path}`, e.bytes);
    }
    if (options.kind === 'source') {
      const sources = entries.filter((e) => e.path.endsWith('.java'));
      if (!sources.length) throw new Error('no_java_source');
      const sourceHome = join(home, 'source'),
        output = join(home, 'compiled');
      await mkdir(output);
      const paths: string[] = [];
      for (const entry of sources) {
        signal.throwIfAborted();
        const path = resolve(sourceHome, entry.path);
        if (!path.startsWith(sourceHome + (process.platform === 'win32' ? '\\' : '/')))
          throw new Error('unsafe_source_path');
        await mkdir(dirname(path), { recursive: true });
        await writeFile(path, entry.bytes, { flag: 'wx', mode: 0o600 });
        paths.push(path);
      }
      // Argument file avoids OS command length limits. No processors, plugins, or customer builds.
      const argsPath = join(home, 'javac.args');
      const quote = (s: string) => '"' + s.replaceAll('\\', '/').replaceAll('"', '\\"') + '"';
      await writeFile(
        argsPath,
        [
          '-proc:none',
          '-implicit:none',
          '-g',
          '-encoding',
          'UTF-8',
          '-d',
          quote(output),
          '-classpath',
          quote(classpath.join(delimiter) || output),
          ...paths.map(quote),
        ].join('\n'),
      );
      try {
        await run(executable('javac'), ['-J-Xmx384m', '@' + argsPath], {
          signal,
          timeout,
          maxBuffer: 1024 ** 2,
          windowsHide: true,
          env,
          cwd: home,
        });
        const collect = async (path: string): Promise<void> => {
          for (const e of await readdir(path, { withFileTypes: true })) {
            if (e.isDirectory()) await collect(join(path, e.name));
            else if (e.name.endsWith('.class'))
              await addClass(
                join(path, e.name)
                  .slice(output.length + 1)
                  .replaceAll('\\', '/'),
                await readFile(join(path, e.name)),
              );
          }
        };
        await collect(output);
      } catch (error) {
        signal.throwIfAborted();
        // Diagnostics can contain source secrets; retain a generic limitation only.
        unknowns.push(
          'source_compilation_failed_or_compiler_unavailable; supply complete dependencies and a compatible JDK',
        );
      }
    } else {
      const classes = entries.filter(
        (e) => e.path.endsWith('.class') && !e.path.endsWith('module-info.class'),
      );
      if (!classes.length) throw new Error('no_java_classes');
      for (const c of classes) await addClass(c.path, c.bytes);
      if (
        options.kind === 'minecraft' &&
        !entries.some((e) => ['plugin.yml', 'paper-plugin.yml'].includes(e.path))
      )
        throw new Error('plugin_descriptor_missing');
    }
    const manifestPath = join(home, 'manifest.txt');
    await writeFile(manifestPath, manifest.join('\n'), { mode: 0o600 });
    const hash = createHash('sha256').update(bytes).digest('hex');
    const result = await run(
      executable('java'),
      [
        '-Xmx384m',
        '-XX:MaxMetaspaceSize=128m',
        '-cp',
        [join(toolHome, 'aegis-analyzer.jar'), asmHome].join(delimiter),
        'bastion.aegis.Main',
        manifestPath,
        hash,
        '--compact',
      ],
      { signal, timeout, maxBuffer: 64 * 1024 ** 2, windowsHide: true, env, cwd: home },
    );
    const program = decodeWire(JSON.parse(result.stdout));
    if (options.kind === 'source')
      for (const method of program.methods) {
        const matches = entries.filter(
          (e) =>
            e.path.endsWith('.java') &&
            method.sourceFile &&
            (e.path === method.sourceFile || e.path.endsWith('/' + method.sourceFile)),
        );
        if (matches.length === 1) method.file = matches[0]!.path;
        else program.unknowns.push('source_mapping_unresolved:' + method.id);
      }
    program.toolchain.libraries.push({
      name: 'aegis-analyzer.jar',
      sha256: createHash('sha256')
        .update(await readFile(join(toolHome, 'aegis-analyzer.jar')))
        .digest('hex'),
    });
    const libDirectory = fileURLToPath(
      new URL('../../../tools/sentinel-analyzer/lib/', import.meta.url),
    );
    for (const name of (await readdir(libDirectory)).filter((n) => n.endsWith('.jar')).sort()) {
      program.toolchain.libraries.push({
        name,
        sha256: createHash('sha256')
          .update(await readFile(join(libDirectory, name)))
          .digest('hex'),
      });
    }
    program.dependencies = dependencies.sort(
      (a, b) => a.name.localeCompare(b.name) || a.sha256.localeCompare(b.sha256),
    );
    program.unknowns.push(
      ...unknowns,
      'Reflection, dynamic class loading, native code and unavailable dependencies may introduce unrecorded behavior.',
    );
    return validateProgram(program);
  } finally {
    await rm(home, { recursive: true, force: true });
  }
}
