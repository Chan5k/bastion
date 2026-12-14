import { mkdtemp, mkdir, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import { PRESETS } from '@bastion/shared';
import type { EngineContext } from '@bastion/protection-engine';
import { AndroidToolchain, bundledMinecraftLibraries } from './toolchain.js';

describe('bundled Minecraft libraries', () => {
  it('resolves from the repository when the worker runs from its package directory', () => {
    const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
    const cwd = vi.spyOn(process, 'cwd').mockReturnValue(join(root, 'workers', 'protection-worker'));
    try {
      expect(bundledMinecraftLibraries('1.21.11').apiJar).toBe(join(
        root, 'libraries', 'io', 'papermc', 'paper', 'paper-api',
        '1.21.11-R0.1-SNAPSHOT', 'paper-api-1.21.11-R0.1-SNAPSHOT.jar',
      ));
    } finally {
      cwd.mockRestore();
    }
  });
});

describe('AndroidToolchain simulation mode', () => {
  it('produces labelled test fixtures that cannot pass artifact validation', async () => {
    const root = await mkdtemp(join(tmpdir(), 'bastion-tc-'));
    const inputDir = join(root, 'input');
    const outputDir = join(root, 'output');
    await mkdir(join(inputDir, 'src'), { recursive: true });
    await writeFile(
      join(inputDir, 'src', 'A.kt'),
      'class Alpha { fun a() {} fun b() {}; val x = 1 }\ninterface Beta { fun c() }',
    );

    const logs: string[] = [];
    const ctx: EngineContext = {
      workspaceDir: root,
      inputDir,
      outputDir,
      config: PRESETS.strong,
      log: async (_s, level, m) => void logs.push(`${level}:${m}`),
    };

    const tc = new AndroidToolchain({}); // no r8Jar → simulation
    expect(tc.toolVersions().mode).toBe('simulation');

    const outcome = await tc.runProtection(ctx, '-keep class Foo { *; }');
    expect(outcome.artifacts.protected_aab).toBeTruthy();
    expect(outcome.metrics.classesProcessed).toBeGreaterThan(0);
    expect(outcome.warnings.some((w) => w.code === 'toolchain.simulation')).toBe(true);
    // It labels itself as a simulation — never claims to be a real protected build.
    const content = await readFile(outcome.artifacts.protected_aab!, 'utf8');
    expect(content).toContain('simulation');

    const validation = await tc.inspectArtifact(ctx, outcome);
    expect(validation.ok).toBe(false);
    expect(validation.warnings.some((warning) => warning.code === 'validate.simulated_output')).toBe(true);
    expect(logs.some((l) => l.startsWith('warn:') && /SIMULATION/i.test(l))).toBe(true);
  });
});
