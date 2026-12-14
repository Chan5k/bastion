import { describe, expect, it } from 'vitest';
import { parseFlatteningOutput } from './flattening.js';

describe('parseFlatteningOutput', () => {
  it('parses truthful counts and skip reasons from the tool line', () => {
    const line =
      'flattening: considered=16 eligible=14 flattened=11 skipped=2 rolledBack=1 regions=125 edges=128 ' +
      'skipReasons{synchronized=1,exceptionHandlers=1}';
    const r = parseFlatteningOutput(line);
    expect(r.considered).toBe(16);
    expect(r.eligible).toBe(14);
    expect(r.flattened).toBe(11);
    expect(r.skipped).toBe(2);
    expect(r.rolledBack).toBe(1);
    expect(r.regions).toBe(125);
    expect(r.edges).toBe(128);
    expect(r.skipReasons).toEqual({ synchronized: 1, exceptionHandlers: 1 });
  });

  it('returns zeros (no fabricated data) for empty/garbage output', () => {
    const r = parseFlatteningOutput('');
    expect(r.flattened).toBe(0);
    expect(r.considered).toBe(0);
    expect(r.skipReasons).toEqual({});
  });
});
