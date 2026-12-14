import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { Open } from 'unzipper';
import { PRESETS } from '@bastion/shared';
import { runServerLoadTest } from '@bastion/minecraft-analyzer';
import { packWholeJar } from './wholejar-loader.js';

const run = promisify(execFile);
const server = process.env.BASTION_PAPER_LIFECYCLE_SERVER_JAR;
const api = resolve('libraries/io/papermc/paper/paper-api/1.21.11-R0.1-SNAPSHOT/paper-api-1.21.11-R0.1-SNAPSHOT.jar');

describe.skipIf(!server || !existsSync(api))('encrypted Bukkit compatibility conversion on real Paper', () => {
  it('converts renamed Material fields in encrypted classes in both loader modes', async () => {
    const home = await mkdtemp(join(tmpdir(), 'bastion-wholejar-conversion-'));
    const classes = join(home, 'classes');
    await mkdir(classes);
    // Compile the historical field reference without shipping a replacement
    // Bukkit class. New API jars no longer declare Material.CHAIN.
    const legacyApi = join(home, 'legacy-api');
    await mkdir(legacyApi);
    await writeFile(join(home, 'Material.java'), 'package org.bukkit; public enum Material { CHAIN }');
    await run('javac', ['--release', '21', '-d', legacyApi, join(home, 'Material.java')]);
    await writeFile(join(home, 'Plugin.java'), `package demo;
      public final class Plugin extends org.bukkit.plugin.java.JavaPlugin {
        public void onEnable() { getLogger().info("CONVERSION_OK=" + Cold.value()); }
      }`);
    await writeFile(join(home, 'Cold.java'), `package demo;
      public final class Cold {
        private static final org.bukkit.Material VALUE = org.bukkit.Material.CHAIN;
        public static String value() { return VALUE.name(); }
      }`);
    const compileClasspath = [legacyApi, api, process.env.BASTION_PAPER_LIFECYCLE_COMPILE_JARS].filter(Boolean).join(delimiter);
    await run('javac', ['--release', '21', '-cp', compileClasspath, '-d', classes,
      join(home, 'Plugin.java'), join(home, 'Cold.java')]);
    await writeFile(join(classes, 'plugin.yml'),
      "name: ConversionTest\nversion: '1'\nmain: demo.Plugin\napi-version: '1.20'\n");
    const original = join(home, 'original.jar');
    await run('jar', ['cf', original, '-C', classes, '.']);
    const ctx = { workspaceDir: home, inputDir: home, outputDir: home,
      config: PRESETS.strong, log: async () => {} };
    for (const mode of ['original', 'self_contained', 'startup_agent'] as const) {
      const encrypted = join(home, `${mode}.jar`);
      const agent = join(home, `${mode}-agent.jar`);
      if (mode !== 'original') {
        await packWholeJar(ctx, {}, original, encrypted, mode, agent, 'demo/Cold');
        const zip = await Open.file(encrypted);
        const stub = await zip.files.find((file) => file.path === 'demo/Cold.class')!.buffer();
        expect(stub.includes(Buffer.from('CHAIN'))).toBe(false);
        expect(zip.files.some((file) => /\/[A-Za-z0-9_-]{22}$/.test(file.path))).toBe(true);
      }
      const lines: string[] = [];
      const result = await runServerLoadTest({
        pluginJar: mode === 'original' ? original : encrypted,
        pluginName: 'ConversionTest', targetMinecraftVersion: '26.2',
        requiredJavaVersion: '25', serverJar: server, timeoutMs: 120_000,
        workDir: join(home, `paper-${mode}`),
        javaAgentJar: mode === 'startup_agent' ? agent : undefined,
        log: (line) => { lines.push(line); },
      });
      expect(result.status, lines.join('\n')).toBe('passed');
      expect(lines.join('\n')).toContain('CONVERSION_OK=IRON_CHAIN');
      expect(result.crashes).toEqual([]);
    }
  }, 180_000);
});
