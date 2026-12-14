import { existsSync } from 'node:fs';
import { copyFile, mkdir, mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { Open } from 'unzipper';
import { MINECRAFT_PRESETS } from '@bastion/shared';
import { collectArtifactMetrics, compareArtifacts } from '@bastion/minecraft-analyzer';
import type { EngineContext } from '@bastion/protection-engine';
import { AndroidToolchain } from './toolchain.js';

async function readEntries(jar: string): Promise<Array<{ path: string; data: Buffer }>> {
  const dir = await Open.file(jar);
  const out: Array<{ path: string; data: Buffer }> = [];
  for (const f of dir.files) {
    if (f.type !== 'File') continue;
    out.push({ path: f.path.replace(/\\/g, '/'), data: await f.buffer() });
  }
  return out;
}

/**
 * Live end-to-end build of a REAL Minecraft plugin through the worker toolchain,
 * exercising the advanced-IR engine + whole-artifact integrity. Requires the
 * external harness (R8 + string-protector + JDK) and the plugin jar; skips
 * otherwise. Never fakes results.
 */
const R8 = process.env.R8_JAR;
const SP = process.env.STRING_PROTECTOR_HOME;
const PLUGIN = process.env.BASTION_TEST_PLUGIN_JAR;
const enabled =
  !!R8 && existsSync(R8) &&
  !!SP && existsSync(join(SP, 'string-protector.jar')) &&
  !!PLUGIN && existsSync(PLUGIN);
const suite = enabled ? describe : describe.skip;

suite('real plugin build (requires R8 + tools + BASTION_TEST_PLUGIN_JAR)', () => {
  it('applies integrity (whole-artifact) and advanced IR on a real plugin', async () => {
    const root = await mkdtemp(join(tmpdir(), 'bastion-real-'));
    const inputDir = join(root, 'input');
    const outputDir = join(root, 'output');
    await mkdir(inputDir, { recursive: true });
    await mkdir(outputDir, { recursive: true });
    await copyFile(PLUGIN!, join(inputDir, 'plugin.jar'));

    const logs: string[] = [];
    const base = MINECRAFT_PRESETS.minecraft_maximum;
    const ctx: EngineContext = {
      workspaceDir: root,
      inputDir,
      outputDir,
      config: {
        ...base,
        minecraft: {
          ...base.minecraft,
          controlFlowEngine: 'advanced', // exercise the advanced-IR emitter
          loadTest: false,               // no server jar in this harness
        },
      },
      log: async (_s, _l, m) => void logs.push(m),
    };

    const tc = new AndroidToolchain({
      r8Jar: R8!,
      androidJar: process.env.ANDROID_JAR,
      javaHome: process.env.JAVA_HOME,
      stringProtectorHome: SP!,
      minApi: 24,
    });

    const outcome = await tc.runProtection(ctx, '');
    const applied = outcome.appliedTransformIds ?? [];

    // Surface the key facts for the run.
    console.log('APPLIED TRANSFORMS:', applied.join(', '));
    console.log('METRICS:', JSON.stringify({
      classes: outcome.metrics.classesProcessed,
      identifiersRenamed: outcome.metrics.identifiersRenamed,
      stringsProtected: outcome.metrics.stringsProtected,
      controlFlow: outcome.metrics.methodsControlFlowObfuscated,
      advancedIr: (outcome.metrics as unknown as Record<string, unknown>).methodsAdvancedIr,
      virtualized: outcome.metrics.methodsVirtualized,
    }));
    console.log('INTEGRITY LOG LINES:', logs.filter((l) => /integrity/i.test(l)).join(' | '));

    const protectedJar = outcome.artifacts.protected_jar!;
    expect(existsSync(protectedJar)).toBe(true);

    // Before/after: sensitive-string metric must NOT count encrypted ciphertext
    // blobs (which would make encryption look like a massive regression).
    const beforeM = collectArtifactMetrics(await readEntries(join(inputDir, 'plugin.jar')));
    const afterM = collectArtifactMetrics(await readEntries(protectedJar));
    const cmp = compareArtifacts(beforeM, afterM, { protectedStrings: outcome.metrics.stringsProtected });
    const sens = cmp.observedChanges.find((d) => d.metric === 'sensitiveStrings')!;
    const plain = cmp.observedChanges.find((d) => d.metric === 'plaintextStrings')!;
    console.log('BEFORE/AFTER sensitiveStrings:', sens.before, '→', sens.after,
      '| plaintextStrings:', plain.before, '→', plain.after);
    console.log('INTERPRETATION:', cmp.interpretation.join(' || '));
    // Encryption should not INFLATE the readable-sensitive-string count.
    expect(sens.after).toBeLessThanOrEqual(sens.before);

    // The whole point of the fix: integrity must be reported applied.
    expect(applied).toContain('integrity');
    // Advanced IR should have restructured at least some methods on a real plugin.
    expect((outcome.metrics as unknown as Record<string, number>).methodsAdvancedIr ?? 0).toBeGreaterThan(0);
  }, 600_000);
});
