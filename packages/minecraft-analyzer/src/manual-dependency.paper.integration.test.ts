import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { runServerLoadTest } from './load-test.js';

const run = promisify(execFile);
const server = process.env.BASTION_PAPER_LIFECYCLE_SERVER_JAR;
const api = process.env.BASTION_PAPER_LIFECYCLE_API_JAR;
const suite = server && api ? describe : describe.skip;

suite('real Paper manually supplied plugin dependencies', () => {
  it.each(['depend', 'softdepend'])('loads %s with a local versioned provider and protects the main plugin filename', async (kind) => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-manual-dependency-'));
    const providerClasses = join(dir, 'provider'), mainClasses = join(dir, 'main'), local = join(dir, 'local');
    await mkdir(providerClasses); await mkdir(mainClasses); await mkdir(local);
    await writeFile(join(dir, 'PrivateProvider.java'),
      'public final class PrivateProvider extends org.bukkit.plugin.java.JavaPlugin { public static int value() { return 42; } }');
    const cp = [api!, ...(process.env.BASTION_PAPER_LIFECYCLE_COMPILE_JARS ?? '').split(';').filter(Boolean)].join(delimiter);
    await run('javac', ['--release', '17', '-cp', cp, '-d', providerClasses, join(dir, 'PrivateProvider.java')]);
    await writeFile(join(providerClasses, 'plugin.yml'), 'name: PrivateProvider\nversion: 7.8.9\nmain: PrivateProvider\napi-version: "1.21"\n');
    // The supplied filename must never overwrite the tested plugin.jar.
    await run('jar', ['cf', join(local, 'plugin.jar'), '-C', providerClasses, '.']);
    await writeFile(join(dir, 'DependencyConsumer.java'), `public final class DependencyConsumer extends org.bukkit.plugin.java.JavaPlugin {
      public void onEnable() { getLogger().info("MANUAL_PROVIDER_RESULT=" + PrivateProvider.value()); }
    }`);
    await run('javac', ['--release', '17', '-cp', `${cp}${delimiter}${providerClasses}`, '-d', mainClasses, join(dir, 'DependencyConsumer.java')]);
    await writeFile(join(mainClasses, 'plugin.yml'), `name: DependencyConsumer\nversion: 1.0\nmain: DependencyConsumer\napi-version: "1.21"\n${kind}: [PrivateProvider]\n`);
    const plugin = join(dir, 'consumer.jar'), work = join(dir, 'server');
    await run('jar', ['cf', plugin, '-C', mainClasses, '.']);
    const result = await runServerLoadTest({ serverJar: server, targetMinecraftVersion: '26.2',
      requiredJavaVersion: 25, pluginJar: plugin, pluginName: 'DependencyConsumer', workDir: work,
      dependencyPluginDir: local,
      dependencies: kind === 'depend' ? ['PrivateProvider'] : [],
      optionalDependencies: kind === 'softdepend' ? ['PrivateProvider'] : [],
    });
    expect(result.status, result.detail).toBe('passed');
    expect(await readFile(join(work, 'logs', 'latest.log'), 'utf8')).toContain('MANUAL_PROVIDER_RESULT=42');
    const hash = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');
    expect(hash(await readFile(join(work, 'plugins', 'plugin.jar')))).toBe(hash(await readFile(plugin)));
  }, 180_000);
});
