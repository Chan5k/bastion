import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { PRESETS } from '@bastion/shared';
import type { EngineContext } from '@bastion/protection-engine';
import { AndroidToolchain } from './toolchain.js';
import { nativeAotAvailability } from './tier3-hardening.js';

const run = promisify(execFile);
const r8 = process.env.R8_JAR;
const sp = process.env.STRING_PROTECTOR_HOME;
const enabled =
  !!r8 &&
  existsSync(r8) &&
  !!sp &&
  existsSync(join(sp, 'string-protector.jar')) &&
  nativeAotAvailability().available &&
  process.platform === 'linux';
const suite = enabled ? describe : describe.skip;

suite('per-build native driver through the production toolchain', () => {
  it('ships a loadable native library and removes the Java body in native-only mode', async () => {
    const root = await mkdtemp(join(tmpdir(), 'bastion-native-e2e-'));
    const inputDir = join(root, 'input');
    const outputDir = join(root, 'output');
    const srcDir = join(root, 'src', 'com', 'demo');
    const classes = join(root, 'classes');
    await mkdir(srcDir, { recursive: true });
    await mkdir(inputDir, { recursive: true });
    await mkdir(outputDir, { recursive: true });
    await writeFile(
      join(srcDir, 'App.java'),
      `package com.demo;
      public class App {
        private static int secret(int a, int b) {
          int x = a * b + 7;
          return (x ^ a) << 3;
        }
        public static void main(String[] args) {
          System.out.println(secret(Integer.MIN_VALUE, 17) + ":" + secret(12345, -9988));
        }
      }`,
    );
    await run('javac', ['--release', '17', '-d', classes, join(srcDir, 'App.java')]);
    const inputJar = join(inputDir, 'app.jar');
    await run('jar', ['cfe', inputJar, 'com.demo.App', '-C', classes, '.']);
    const expected = (await run('java', ['-jar', inputJar])).stdout.trim();

    const config = {
      ...PRESETS.standard,
      target: 'jvm' as const,
      code: {
        ...PRESETS.standard.code,
        identifierRenaming: false,
        repackageClasses: false,
        virtualization: true,
        controlFlowObfuscation: true,
        stringEncryption: true,
      },
      nativeAot: {
        enabled: true,
        sensitiveMethods: ['com/demo/App#secret(II)I'],
        nativeOnly: true,
      },
    };
    const ctx: EngineContext = {
      workspaceDir: root,
      inputDir,
      outputDir,
      config,
      log: async () => undefined,
    };
    const toolchain = new AndroidToolchain({
      r8Jar: r8,
      androidJar: process.env.ANDROID_JAR,
      javaHome: process.env.JAVA_HOME,
      stringProtectorHome: sp,
    });
    const outcome = await toolchain.runProtection(ctx, '');
    expect(outcome.appliedTransformIds).toContain('native-driver');
    expect(outcome.metrics.nativeDriverMethods).toBe(1);
    expect(outcome.metrics.nativeDriverTarget).toBe('linux-x64');
    const protectedJar = outcome.artifacts.protected_jar!;
    const listing = (await run('jar', ['tf', protectedJar])).stdout;
    expect(listing).toMatch(/META-INF\/[a-f0-9]{16}\/native\/linux-x64\/driver\.so/);
    const disassembly = (await run('javap', ['-c', '-p', '-cp', protectedJar, 'com.demo.App']))
      .stdout;
    expect(disassembly).toMatch(
      /invokestatic\s+#\d+\s+\/\/ Method p[a-f0-9]{8}\/D[a-f0-9]{8}\.run:/,
    );
    expect(disassembly).not.toMatch(/\bishl\b/);

    expect((await run('java', ['-cp', protectedJar, 'com.demo.App'])).stdout.trim()).toBe(expected);
    await expect(
      run('java', ['-Dos.arch=unsupported', '-cp', protectedJar, 'com.demo.App']),
    ).rejects.toThrow(/Native driver is required on this platform/);
  }, 240_000);
});
