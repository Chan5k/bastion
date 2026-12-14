import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { auxEnv, buildAuxClasspath, registerCriticalRuntimes, withAuxClasspath } from './aux-classpath.js';

describe('per-build auxiliary classpath', () => {
  it('passes required plugin dependencies to Java without leaking them to another build', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-aux-'));
    const input = join(dir, 'input.jar');
    const dependency = join(dir, 'packetevents.jar');
    await writeFile(input, '');
    await writeFile(dependency, '');

    await withAuxClasspath([dependency], async () => {
      registerCriticalRuntimes(['q/r/Security']);
      expect(buildAuxClasspath(input).split(delimiter)).toContain(dependency);
      expect(auxEnv(input).BASTION_CRITICAL_RUNTIME_CLASSES).toBe('q/r/Security');
      expect(auxEnv(input).BASTION_AUX_CLASSPATH?.split(delimiter)).toContain(dependency);
      await Promise.resolve();
      expect(buildAuxClasspath(input).split(delimiter)).toContain(dependency);
    });

    expect(buildAuxClasspath(input).split(delimiter)).not.toContain(dependency);
    expect(auxEnv(input).BASTION_CRITICAL_RUNTIME_CLASSES).toBe('');
  });

  it('isolates protection policy across concurrent builds', async () => {
    const results = await Promise.all(['a/A', 'b/B'].map((owner) => withAuxClasspath([], async () => {
      registerCriticalRuntimes([owner]);
      await Promise.resolve();
      return auxEnv('').BASTION_CRITICAL_RUNTIME_CLASSES;
    })));
    expect(results).toEqual(['a/A', 'b/B']);
  });
});
