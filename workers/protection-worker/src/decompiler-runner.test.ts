import { describe, it, expect } from 'vitest';
import { makeDecompilerRunner } from './decompiler-runner.js';

describe('makeDecompilerRunner', () => {
  it('returns null (never fabricates) for an engine with no configured path', async () => {
    const runner = makeDecompilerRunner({}, undefined);
    expect(await runner('cfr', 'anything.jar')).toBeNull();
    expect(await runner('jadx', 'anything.jar')).toBeNull();
  });

  it('returns null for a configured path that does not exist', async () => {
    const runner = makeDecompilerRunner({ cfr: '/no/such/cfr.jar' }, undefined);
    expect(await runner('cfr', 'anything.jar')).toBeNull();
  });
});
