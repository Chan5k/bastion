import { describe, it, expect } from 'vitest';
import {
  detectDecompilers,
  extractStringLiterals,
  extractSemanticIdentifiers,
  measureRecovery,
  runResistanceBenchmark,
  type DecompileRun,
  type DecompilerRunner,
} from './resistance.js';
import { collectArtifactMetrics, type ArtifactMetrics } from './before-after.js';

const emptyMetrics: ArtifactMetrics = collectArtifactMetrics([]);

describe('detectDecompilers', () => {
  it('reports AVAILABLE only for configured, existing paths', () => {
    const statuses = detectDecompilers(
      { cfr: '/tools/cfr.jar', jadx: '/tools/jadx' },
      (p) => p === '/tools/cfr.jar',
    );
    const cfr = statuses.find((s) => s.engine === 'cfr')!;
    const jadx = statuses.find((s) => s.engine === 'jadx')!;
    const vf = statuses.find((s) => s.engine === 'vineflower')!;
    expect(cfr.availability).toBe('AVAILABLE');
    expect(jadx.availability).toBe('UNAVAILABLE'); // configured but not found
    expect(vf.availability).toBe('UNAVAILABLE'); // not configured
    expect(vf.detail).toMatch(/No path configured/);
  });
});

describe('source parsing', () => {
  it('extracts string literals', () => {
    const src = 'String a = "hello"; String b = "with \\"quote\\"";';
    expect(extractStringLiterals(src)).toEqual(['hello', 'with \\"quote\\"']);
  });
  it('extracts semantic identifiers but not keywords or string contents', () => {
    const src = 'public class PlayerManager { void handleLogin() { String x = "secretPlayer"; } }';
    const ids = extractSemanticIdentifiers(src);
    expect(ids.has('PlayerManager')).toBe(true);
    expect(ids.has('handleLogin')).toBe(true);
    expect(ids.has('public')).toBe(false); // keyword
    expect(ids.has('secretPlayer')).toBe(false); // inside a string literal
  });
});

describe('measureRecovery', () => {
  it('returns decompiled=false and fabricates nothing for a null run', () => {
    const m = measureRecovery('cfr', null, emptyMetrics);
    expect(m.decompiled).toBe(false);
    expect(m.identifiersRecovered).toBe(0);
    expect(m.identifierRecoveryPct).toBeNull();
  });

  it('measures identifier and string recovery from decompiled sources', () => {
    const original: ArtifactMetrics = { ...emptyMetrics, semanticIdentifiers: 4, plaintextStrings: 2 };
    const run: DecompileRun = {
      ok: true,
      log: '',
      sources: [
        { path: 'A.java', content: 'class PlayerManager { void handleLogin(){ String s = "hi"; String t="yo"; } }' },
      ],
    };
    const m = measureRecovery('vineflower', run, original);
    expect(m.decompiled).toBe(true);
    expect(m.classesRecovered).toBe(1);
    expect(m.identifiersRecovered).toBeGreaterThanOrEqual(2);
    expect(m.stringsRecovered).toBe(2);
    expect(m.stringRecoveryPct).toBe(1);
  });

  it('scores control-flow recovery LOW when generated markers are dense', () => {
    const run: DecompileRun = {
      ok: true,
      log: '',
      sources: [
        { path: 'A.java', content: 'var10000 = 1;\nlabel10: goto label10;\nvar10001=2;\ngoto label10;' },
      ],
    };
    const m = measureRecovery('fernflower', run, emptyMetrics);
    expect(m.controlFlowRecovery).toBe('LOW');
  });
});

describe('runResistanceBenchmark', () => {
  it('reports every engine UNAVAILABLE and fabricates nothing when no runner is given', async () => {
    const report = await runResistanceBenchmark({
      originalJar: 'a.jar',
      protectedJar: 'b.jar',
      originalMetrics: emptyMetrics,
      locations: {},
      exists: () => false,
    });
    expect(report.engines.every((e) => e.availability === 'UNAVAILABLE')).toBe(true);
    expect(report.protected.every((m) => m.decompiled === false)).toBe(true);
    expect(report.compileBack).toBe('UNAVAILABLE');
    expect(report.notes.length).toBeGreaterThan(0);
  });

  it('runs only available engines through the injected runner', async () => {
    const calls: string[] = [];
    const runner: DecompilerRunner = async (engine, jar) => {
      calls.push(`${engine}:${jar}`);
      return { ok: true, log: '', sources: [{ path: 'A.java', content: 'class Aa {}' }] };
    };
    const report = await runResistanceBenchmark({
      originalJar: 'orig.jar',
      protectedJar: 'prot.jar',
      originalMetrics: { ...emptyMetrics, semanticIdentifiers: 1 },
      locations: { cfr: '/cfr.jar' },
      exists: (p) => p === '/cfr.jar',
      runner,
    });
    // Only cfr available → 2 runs (original + protected).
    expect(calls).toEqual(['cfr:orig.jar', 'cfr:prot.jar']);
    const cfrProt = report.protected.find((m) => m.engine === 'cfr')!;
    expect(cfrProt.decompiled).toBe(true);
    const otherProt = report.protected.find((m) => m.engine === 'jadx')!;
    expect(otherProt.decompiled).toBe(false);
  });
});
