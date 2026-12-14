import { existsSync } from 'node:fs';
import { copyFile, mkdir, mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { MINECRAFT_PRESETS } from '@bastion/shared';
import type { EngineContext } from '@bastion/protection-engine';
import { AndroidToolchain } from './toolchain.js';
import { readJarEntries } from './minecraft/index.js';
import { collectArtifactMetrics } from '@bastion/minecraft-analyzer';

const plugin = process.env.BASTION_TEST_PLUGIN_JAR;
const server = process.env.BASTION_MC_SERVER_JAR;
const r8 = process.env.R8_JAR;
const sp = process.env.STRING_PROTECTOR_HOME;
const enabled = !!plugin && existsSync(plugin) && !!server && existsSync(server)
  && !!r8 && existsSync(r8) && !!sp && existsSync(join(sp, 'string-protector.jar'));

describe.skipIf(!enabled)('real Paper load after maximum protection', () => {
  it('passes static verification and reaches ENABLED on the configured server', async () => {
    const root = await mkdtemp(join(tmpdir(), 'bastion-paper-real-'));
    const inputDir = join(root, 'input');
    const outputDir = join(root, 'output');
    await mkdir(inputDir);
    await mkdir(outputDir);
    const input = join(inputDir, 'plugin.jar');
    await copyFile(plugin!, input);
    const config = MINECRAFT_PRESETS.minecraft_maximum;
    const ctx: EngineContext = {
      workspaceDir: root, inputDir, outputDir,
      config: { ...config, minecraft: { ...config.minecraft, loadTest: true } },
      seed: 'paper-regression-seed',
      log: async () => {},
    };
    const toolchain = new AndroidToolchain({
      r8Jar: r8, androidJar: process.env.ANDROID_JAR,
      javaHome: process.env.JAVA_HOME,
      stringProtectorHome: sp, minApi: 24,
    });
    const outcome = await toolchain.runProtection(ctx, '');
    const protectedJar = outcome.artifacts.protected_jar!;
    expect(existsSync(protectedJar)).toBe(true);
    expect(outcome.minecraft?.loadTest.status).toBe('passed');
    expect(outcome.minecraft?.verificationStatus).toBe('VERIFIED');
    const before = collectArtifactMetrics(await readJarEntries(input));
    const after = collectArtifactMetrics(await readJarEntries(protectedJar));
    expect(after.semanticIdentifiers).toBeLessThan(before.semanticIdentifiers);
    expect(outcome.minecraft?.semanticLeakage).toBeDefined();
    expect(outcome.minecraft?.semanticLeakage?.lineNumberClasses).toBe(0);
    console.log(JSON.stringify({ before: before.semanticIdentifiers,
      after: after.semanticIdentifiers, vm: outcome.metrics.methodsVirtualized,
      status: outcome.minecraft?.verificationStatus }));
  }, 180_000);
});
