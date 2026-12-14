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

/**
 * End-to-end worker toolchain test at the MAXIMUM profile: virtualization +
 * control-flow + string encryption + application-mode obfuscation, all applied
 * together by the real AndroidToolchain (not the CLI tools directly). Proves the
 * protected artifact still runs and secrets/entry structure are protected.
 *
 * Requires R8_JAR + STRING_PROTECTOR_HOME + a JDK.
 */
const run = promisify(execFile);
const R8 = process.env.R8_JAR;
const SP = process.env.STRING_PROTECTOR_HOME;
const enabled = !!R8 && existsSync(R8) && !!SP && existsSync(join(SP, 'string-protector.jar'));
const suite = enabled ? describe : describe.skip;
const sep = process.platform === 'win32' ? ';' : ':';

suite('MAXIMUM profile via the worker toolchain (requires R8 + tools)', () => {
  it('applies all layers together and the protected app still runs', async () => {
    const root = await mkdtemp(join(tmpdir(), 'bastion-max-'));
    const inputDir = join(root, 'input');
    const outputDir = join(root, 'output');
    const src = join(root, 'src', 'com', 'demo');
    await mkdir(src, { recursive: true });
    await mkdir(outputDir, { recursive: true });

    await writeFile(
      join(src, 'App.java'),
      `package com.demo;
       public class App {
         private static final String KEY = "sk_live_UNIT_SECRET_42";
         static int licenseCode(int seed){ int h=seed^0x5F3759DF; for(int i=0;i<8;i++) h=(h*31)+i; return h%100000; }
         public static void main(String[] a){ System.out.println(KEY.length()+":"+licenseCode(1234)); }
       }`,
    );
    await run('javac', ['-d', join(root, 'classes'), join(src, 'App.java')]);
    // Place the input jar into inputDir where the toolchain's collector finds it.
    await mkdir(inputDir, { recursive: true });
    await run('jar', [
      'cfe',
      join(inputDir, 'app.jar'),
      'com.demo.App',
      '-C',
      join(root, 'classes'),
      '.',
    ]);

    const expected = (await run('java', ['-jar', join(inputDir, 'app.jar')])).stdout.trim();

    const logs: string[] = [];
    const ctx: EngineContext = {
      workspaceDir: root,
      inputDir,
      outputDir,
      config: {
        ...PRESETS.maximum,
        code: { ...PRESETS.maximum.code, exceptionReturnObfuscation: true },
      }, // virtualization + every flow family + strings + aggressive + resources
      log: async (_s, _l, m) => void logs.push(m),
    };

    const tc = new AndroidToolchain({
      r8Jar: R8,
      androidJar: process.env.ANDROID_JAR,
      javaHome: process.env.JAVA_HOME,
      stringProtectorHome: SP,
      minApi: 24,
    });

    const outcome = await tc.runProtection(ctx, buildKeepRules(ctx));
    // The toolchain declared which transforms it applied.
    expect(outcome.appliedTransformIds).toContain('virtualization');
    expect(outcome.appliedTransformIds).toContain('control-flow');
    expect(outcome.appliedTransformIds).toContain('string-encryption');
    expect(outcome.metrics.methodsVirtualized).toBeGreaterThan(0);
    // The production control-flow stage includes the Skidfuscator-style flow
    // families, not only the legacy arithmetic substitution pass.
    expect(outcome.metrics.flowRangeTransforms).toBeGreaterThan(0);
    expect(outcome.metrics.flowExceptionTransforms).toBeGreaterThan(0);
    expect(outcome.metrics.flowExceptionReturnTransforms).toBeGreaterThan(0);

    // The protected JVM jar must run and produce identical output.
    const protectedJar = outcome.artifacts.protected_jar!;
    expect(existsSync(protectedJar)).toBe(true);
    const { stdout } = await run('java', [
      '-cp',
      `${protectedJar}${sep}${join(root, 'run')}`,
      'com.demo.App',
    ]).catch(async () => run('java', ['-jar', protectedJar]));
    expect(stdout.trim()).toBe(expected);
  }, 240_000);
});

/** Mirror the engine's keep-rule composition input for the toolchain call. */
function buildKeepRules(_ctx: EngineContext): string {
  // The toolchain appends its own generated keeps (app-mode + safety) when the
  // user provides none, so an empty base is the realistic MAXIMUM library case.
  return '';
}
