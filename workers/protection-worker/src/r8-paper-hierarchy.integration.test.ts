import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { PRESETS } from '@bastion/shared';
import type { EngineContext } from '@bastion/protection-engine';
import { runR8 } from './r8-runner.js';

const run = promisify(execFile);
const r8Jar = process.env.R8_JAR;
const suite = r8Jar && existsSync(r8Jar) ? describe : describe.skip;

suite('R8 external exception hierarchy', () => {
  it('keeps a multi-catch value assignable to Throwable in the emitted stack map', async () => {
    const root = await mkdtemp(join(tmpdir(), 'bastion-r8-exception-'));
    const apiSrc = join(root, 'api-src', 'example');
    const appSrc = join(root, 'app-src', 'example');
    const apiClasses = join(root, 'api-classes');
    const appClasses = join(root, 'app-classes');
    const outputDir = join(root, 'output');
    await Promise.all([apiSrc, appSrc, apiClasses, appClasses, outputDir].map((p) => mkdir(p, { recursive: true })));
    await writeFile(join(apiSrc, 'ApiException.java'), 'package example; public class ApiException extends Exception {}');
    await writeFile(join(apiSrc, 'Api.java'),
      'package example; public class Api { public static void load() throws ApiException, java.io.IOException {} }');
    await run('javac', ['--release', '17', '-d', apiClasses, join(apiSrc, 'ApiException.java'), join(apiSrc, 'Api.java')]);
    await writeFile(join(appSrc, 'Plugin.java'), `package example;
      public class Plugin {
        public static void load() {
          try { Api.load(); }
          catch (java.io.IOException | ApiException e) {
            throw new IllegalStateException("load failed", e);
          }
        }
        public static void main(String[] args) { System.out.println("OK"); }
      }`);
    await run('javac', ['--release', '17', '-cp', apiClasses, '-d', appClasses, join(appSrc, 'Plugin.java')]);
    const apiJar = join(root, 'api.jar');
    const appJar = join(root, 'plugin.jar');
    await run('jar', ['cf', apiJar, '-C', apiClasses, '.']);
    await run('jar', ['cf', appJar, '-C', appClasses, '.']);
    const rules = join(root, 'rules.pro');
    await writeFile(rules, '-dontshrink\n-dontobfuscate\n-dontwarn **\n-keepattributes *\n');
    const ctx: EngineContext = {
      workspaceDir: root, inputDir: root, outputDir,
      config: PRESETS.strong, log: async () => {},
    };
    const result = await runR8(ctx, {
      r8Jar: r8Jar!, javaHome: process.env.JAVA_HOME,
      minApi: 24, libraryJars: [apiJar],
    }, rules, [appJar], 'classfile');
    const cp = [result.outputPath, apiJar].join(process.platform === 'win32' ? ';' : ':');
    const verified = await run('java', ['-Xverify:all', '-cp', cp, 'example.Plugin']);
    expect(verified.stdout.trim()).toBe('OK');
    const bytecode = (await run('javap', ['-v', '-p', '-cp', result.outputPath, 'example.Plugin'])).stdout;
    expect(bytecode).toContain('locals = [ class java/lang/Exception ]');
  }, 120_000);
});
