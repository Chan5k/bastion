import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import { isEligibleNativeSelector, wholeJarLoaderAvailability } from './tier3-hardening.js';
import { wholeJarLoaderPath } from './wholejar-loader.js';

describe('Tier-3 hardening safety gates', () => {
  it('accepts only primitive-in/primitive-out method selectors', () => {
    expect(isEligibleNativeSelector('example/Secret#mix(II)I')).toBe(true);
    expect(isEligibleNativeSelector('example/Secret#hash([B)I')).toBe(false);
    expect(isEligibleNativeSelector('example/Secret#plugin(Lorg/bukkit/Server;)V')).toBe(false);
  });

  it('reports the bundled startup agent as available', () => {
    const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
    const workerDir = join(root, 'workers', 'protection-worker');
    const cwd = vi.spyOn(process, 'cwd').mockReturnValue(workerDir);
    try {
      const expected = join(root, 'tools', 'wholejar-loader', 'wholejar-loader.jar');
      expect(wholeJarLoaderPath({})).toBe(expected);
      expect(wholeJarLoaderAvailability()).toMatchObject({ available: true, tool: expected });
    } finally {
      cwd.mockRestore();
    }
  });
});
