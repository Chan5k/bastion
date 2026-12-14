import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { EngineContext } from '@bastion/protection-engine';
import { describe, expect, it } from 'vitest';
import { advancedIrJar } from './advanced-ir.js';
import { flattenJar } from './flattening.js';

// Valid empty ZIP/JAR: no classes means neither pass can select a method.
const EMPTY_JAR = Buffer.from('504b0506000000000000000000000000000000000000', 'hex');

describe('no-op JAR passes', () => {
  it('materializes the promised output for advanced IR and flattening', async () => {
    const workspaceDir = await mkdtemp(join(tmpdir(), 'bastion-noop-'));
    try {
      const inputJar = join(workspaceDir, 'input.jar');
      const irJar = join(workspaceDir, 'ir-input.jar');
      const flattenedJar = join(workspaceDir, 'fl-ir-input.jar');
      await writeFile(inputJar, EMPTY_JAR);
      const ctx = { workspaceDir, log: () => {} } as unknown as EngineContext;

      expect(await advancedIrJar(ctx, {}, inputJar, irJar, 'adaptive')).toEqual({
        applied: 0,
        skipped: 0,
      });
      expect(await readFile(irJar)).toEqual(EMPTY_JAR);

      expect(await flattenJar(ctx, {}, irJar, flattenedJar, 'test-seed')).toMatchObject({
        flattened: 0,
      });
      expect(await readFile(flattenedJar)).toEqual(EMPTY_JAR);
    } finally {
      await rm(workspaceDir, { recursive: true, force: true });
    }
  });
});
