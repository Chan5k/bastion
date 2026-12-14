import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { PRESETS } from '@bastion/shared';
import { composeKeepRules } from '@bastion/protection-engine';
import type { EngineContext } from '@bastion/protection-engine';
import { AndroidToolchain } from './toolchain.js';

/**
 * Real R8 integration. Requires R8_JAR (and a JDK with javac). When absent — the
 * default in CI — the suite skips. Locally, with R8_JAR set, it compiles a class,
 * runs the actual toolchain, and asserts genuine obfuscation output.
 */
const run = promisify(execFile);
const R8 = process.env.R8_JAR;
const enabled = !!R8 && existsSync(R8);
const suite = enabled ? describe : describe.skip;

suite('AndroidToolchain r8-direct mode (requires R8_JAR)', () => {
  it('obfuscates a compiled jar to DEX with a real mapping', async () => {
    const root = await mkdtemp(join(tmpdir(), 'bastion-r8-'));
    const inputDir = join(root, 'input');
    const outputDir = join(root, 'output');
    const srcDir = join(inputDir, 'src', 'com', 'acme');
    const classesDir = join(inputDir, 'classes');
    await mkdir(srcDir, { recursive: true });
    await mkdir(classesDir, { recursive: true });
    await mkdir(outputDir, { recursive: true });

    await writeFile(
      join(srcDir, 'SecretAlgorithm.java'),
      `package com.acme;
       public class SecretAlgorithm {
         private final String apiKey = "super-secret-key-12345";
         public int computeLicenseHash(int seed) {
           int h = seed;
           for (int i = 0; i < 8; i++) h = (h * 31) ^ apiKey.charAt(i % apiKey.length());
           return h;
         }
       }`,
    );
    await run('javac', ['-d', classesDir, join(srcDir, 'SecretAlgorithm.java')]);
    // Jar the classes so the toolchain picks them up as a program input.
    await run('jar', ['cf', join(inputDir, 'app.jar'), '-C', classesDir, '.']);

    const config = structuredClone(PRESETS.strong);
    // Keep the class as an entry point (otherwise R8 correctly strips unreferenced
    // code) while still allowing member obfuscation — the realistic app case.
    config.keepRules = '-keep,allowobfuscation class com.acme.SecretAlgorithm { public *; }';
    const { text: keepRules } = composeKeepRules(config);

    const ctx: EngineContext = {
      workspaceDir: root,
      inputDir,
      outputDir,
      config,
      log: async () => {},
    };

    const tc = new AndroidToolchain({
      r8Jar: R8,
      androidJar: process.env.ANDROID_JAR,
      javaHome: process.env.JAVA_HOME,
      minApi: 24,
    });

    const outcome = await tc.runProtection(ctx, keepRules);
    expect(tc.toolVersions().mode).toBe('r8-direct');

    // Real DEX zip produced.
    expect(outcome.artifacts.protected_aab).toBeTruthy();
    expect(existsSync(outcome.artifacts.protected_aab!)).toBe(true);

    // Real mapping produced by R8.
    const mapping = await readFile(outcome.artifacts.mapping!, 'utf8');
    expect(mapping).toContain('# compiler: R8');
    expect(mapping).toContain('com.acme.SecretAlgorithm');

    const validation = await tc.inspectArtifact(ctx, outcome);
    expect(validation.ok).toBe(true);
  }, 120_000);
});
