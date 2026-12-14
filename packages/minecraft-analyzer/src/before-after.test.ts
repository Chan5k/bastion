import { describe, it, expect } from 'vitest';
import {
  collectArtifactMetrics,
  compareArtifacts,
  isOpaqueBlob,
  isSemanticIdentifier,
  isSensitiveString,
} from './before-after.js';
import { buildMockPluginClassBytes } from './dependency-provisioner.js';
import type { JarEntry } from './types.js';

describe('isSemanticIdentifier', () => {
  it('accepts readable names', () => {
    expect(isSemanticIdentifier('PlayerManager')).toBe(true);
    expect(isSemanticIdentifier('handleLogin')).toBe(true);
    expect(isSemanticIdentifier('com.example.PlayerManager')).toBe(true);
  });
  it('rejects R8-style short/obfuscated names', () => {
    expect(isSemanticIdentifier('a')).toBe(false);
    expect(isSemanticIdentifier('aa')).toBe(false);
    expect(isSemanticIdentifier('a1')).toBe(false);
    expect(isSemanticIdentifier('bcd')).toBe(false); // no vowel
  });
  it('rejects constructors', () => {
    expect(isSemanticIdentifier('<init>')).toBe(false);
    expect(isSemanticIdentifier('<clinit>')).toBe(false);
  });
});

describe('isSensitiveString', () => {
  it('flags human-readable urls, secrets, and sql', () => {
    expect(isSensitiveString('https://api.example.com/verify')).toBe(true);
    expect(isSensitiveString('my-secret-token')).toBe(true);
    expect(isSensitiveString('SELECT * FROM users WHERE id = ?')).toBe(true);
  });
  it('does NOT flag opaque high-entropy blobs (e.g. encrypted string ciphertext)', () => {
    // This is exactly what string protection turns readable secrets into; counting
    // it as sensitive would score encryption output as leaked secrets.
    expect(isSensitiveString('QUJDREVGR0hJSktMTU5PUFFSU1RV=')).toBe(false);
    expect(isOpaqueBlob('QUJDREVGR0hJSktMTU5PUFFSU1RV=')).toBe(true);
  });
  it('does not flag ordinary short strings', () => {
    expect(isSensitiveString('hello')).toBe(false);
    expect(isSensitiveString('ok')).toBe(false);
  });
});

describe('collectArtifactMetrics', () => {
  it('counts classes/methods and does not crash on a real plugin class', () => {
    const entries: JarEntry[] = [
      { path: 'com/example/MyPlugin.class', data: buildMockPluginClassBytes('com/example/MyPlugin') },
      { path: 'plugin.yml', data: Buffer.from('name: X') },
      { path: 'config.yml', data: Buffer.from('a: 1') },
    ];
    const m = collectArtifactMetrics(entries, { entryPoints: ['com.example.MyPlugin'] });
    expect(m.totalClasses).toBe(1);
    expect(m.totalMethods).toBe(1); // the <init>
    expect(m.minecraftEntryPoints).toBe(1);
    expect(m.resources).toBe(2); // plugin.yml + config.yml
    expect(m.semanticClassNames).toBe(1); // "MyPlugin" is readable
  });
});

describe('compareArtifacts', () => {
  const before = collectArtifactMetrics([
    { path: 'com/example/PlayerManager.class', data: buildMockPluginClassBytes('com/example/PlayerManager') },
  ]);
  // Simulate a protected artifact whose class was renamed to "a".
  const after = collectArtifactMetrics([
    { path: 'a.class', data: buildMockPluginClassBytes('a') },
  ]);

  it('reports observed identifier reduction as a measurement', () => {
    const report = compareArtifacts(before, after, { renamedClasses: 1 });
    const semantic = report.observedChanges.find((d) => d.metric === 'semanticClassNames')!;
    expect(semantic.before).toBe(1);
    expect(semantic.after).toBe(0);
    expect(semantic.reductionPct).toBe(1);
  });

  it('derives coverage from pipeline counts, not guesses', () => {
    const report = compareArtifacts(before, after, { renamedClasses: 1 });
    const cov = report.coverage.find((c) => c.label === 'Class renaming')!;
    expect(cov.covered).toBe(1);
    expect(cov.total).toBe(before.totalClasses);
    expect(cov.pct).toBe(1);
  });

  it('omits coverage rows for transforms that were not reported', () => {
    const report = compareArtifacts(before, after, {});
    expect(report.coverage.find((c) => c.label === 'Class renaming')).toBeUndefined();
  });

  it('keeps interpretation separate from measurements', () => {
    const report = compareArtifacts(before, after, { renamedClasses: 1 });
    expect(Array.isArray(report.interpretation)).toBe(true);
    // interpretation is prose; observedChanges is numbers
    expect(report.observedChanges.every((d) => typeof d.change === 'number')).toBe(true);
  });
});
