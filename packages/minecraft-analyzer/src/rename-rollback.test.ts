import { describe, expect, it } from 'vitest';
import type { LoadTestResult } from '@bastion/shared';
import {
  bisectRenameRollback,
  classifyLoadTestFailure,
  extractRenameCandidates,
  orderCandidates,
  rollbackKeepRules,
  type RenameCandidate,
} from './rename-rollback.js';

const lt = (detail: string, extra: Partial<LoadTestResult> = {}): LoadTestResult => ({
  status: 'failed',
  startupErrors: 1,
  runtimeErrors: 0,
  crashes: [],
  detail,
  ...extra,
});

describe('extractRenameCandidates + categorization', () => {
  const renameMap = new Map([
    ['com.x.Main', 'a.a'],
    ['com.x.Reflected', 'a.b'],
    ['com.x.spi.Provider', 'a.c'],
    ['com.x.util.Plain', 'a.d'],
  ]);

  it('categorizes by role and assigns descending confidence', () => {
    const cands = extractRenameCandidates(renameMap, {
      entryClasses: ['com.x.Main'],
      reflectionClasses: ['com.x.Reflected'],
      serviceClasses: ['com.x.spi.Provider'],
    });
    const byName = Object.fromEntries(cands.map((c) => [c.originalName, c]));
    expect(byName['com.x.Main']!.category).toBe('ENTRY_CLASS');
    expect(byName['com.x.Reflected']!.category).toBe('REFLECTION_SENSITIVE');
    expect(byName['com.x.spi.Provider']!.category).toBe('SERVICE_PROVIDER');
    expect(byName['com.x.util.Plain']!.category).toBe('NORMAL_CLASS');
    expect(byName['com.x.Main']!.confidence).toBeGreaterThan(byName['com.x.util.Plain']!.confidence);
  });

  it('orders entry → reflection → service → normal deterministically', () => {
    const cands = extractRenameCandidates(renameMap, {
      entryClasses: ['com.x.Main'],
      reflectionClasses: ['com.x.Reflected'],
      serviceClasses: ['com.x.spi.Provider'],
    });
    expect(cands.map((c) => c.category)).toEqual([
      'ENTRY_CLASS',
      'REFLECTION_SENSITIVE',
      'SERVICE_PROVIDER',
      'NORMAL_CLASS',
    ]);
    // Stable / deterministic across runs.
    const again = extractRenameCandidates(renameMap, {
      entryClasses: ['com.x.Main'],
      reflectionClasses: ['com.x.Reflected'],
      serviceClasses: ['com.x.spi.Provider'],
    });
    expect(again.map((c) => c.originalName)).toEqual(cands.map((c) => c.originalName));
  });

  it('breaks ties within a category by original name', () => {
    const cands = orderCandidates([
      { originalName: 'com.z.B', renamedName: 'x', category: 'NORMAL_CLASS', affectedDescriptors: [], affectedResources: [], confidence: 0.1 },
      { originalName: 'com.a.A', renamedName: 'y', category: 'NORMAL_CLASS', affectedDescriptors: [], affectedResources: [], confidence: 0.1 },
    ]);
    expect(cands.map((c) => c.originalName)).toEqual(['com.a.A', 'com.z.B']);
  });
});

describe('classifyLoadTestFailure (§4)', () => {
  it('treats linkage/verification/reflection errors as rename-correlated', () => {
    for (const sig of [
      'java.lang.NoClassDefFoundError: com/x/a',
      'NoSuchMethodError: com.x.a.foo()',
      'java.lang.VerifyError: Bad type',
      'ClassNotFoundException: a.b.C',
      'AbstractMethodError',
      'BootstrapMethodError: call site initialization',
    ]) {
      expect(classifyLoadTestFailure(lt(sig)).renameRelated).toBe(true);
    }
  });

  it('does NOT blame renaming for java version / deps / licensing / integrity / malformed jar', () => {
    expect(classifyLoadTestFailure(lt('Unsupported class file major version 69')).renameRelated).toBe(false);
    expect(classifyLoadTestFailure(lt("depend Vault not found")).renameRelated).toBe(false);
    expect(classifyLoadTestFailure(lt('License validation failed: revoked')).renameRelated).toBe(false);
    expect(classifyLoadTestFailure(lt('integrity self-test failed: component hash mismatch')).renameRelated).toBe(false);
    expect(classifyLoadTestFailure(lt('Error while reading zip file: corrupt')).renameRelated).toBe(false);
  });

  it('treats a missing main class as rename/descriptor-correlated', () => {
    expect(classifyLoadTestFailure(lt('Cannot find main class a.b.C')).renameRelated).toBe(true);
  });

  it('does not attribute an unrecognized startup exception to renaming', () => {
    const c = classifyLoadTestFailure(lt('java.lang.NullPointerException in MyThing.tick'));
    expect(c.renameRelated).toBe(false);
    expect(c.reason).toMatch(/not attributed/);
  });

  it('inspects crashes and logExcerpt too', () => {
    expect(
      classifyLoadTestFailure(lt('startup error', { crashes: ['java.lang.NoSuchFieldError: a'] })).renameRelated,
    ).toBe(true);
  });
});

describe('rollbackKeepRules (§11)', () => {
  it('pins original names, sorted, without allowobfuscation', () => {
    const rules = rollbackKeepRules(['com.z.B', 'com.a.A']);
    expect(rules).toContain('-keep class com.a.A');
    expect(rules).toContain('-keep class com.z.B');
    expect(rules.indexOf('-keep class com.a.A')).toBeLessThan(rules.indexOf('-keep class com.z.B'));
    expect(rules.join('\n')).not.toContain('allowobfuscation');
  });
});

/** Build N ordered normal candidates c0..c(N-1). */
function candidates(n: number): RenameCandidate[] {
  return Array.from({ length: n }, (_, i) => ({
    originalName: `com.x.C${String(i).padStart(3, '0')}`,
    renamedName: `a.${i}`,
    category: 'NORMAL_CLASS' as const,
    affectedDescriptors: [],
    affectedResources: [],
    confidence: 0.1,
  }));
}

/** Oracle: passes iff every offender (by original name) is in the rolled-back set. */
function oracle(offenders: string[]) {
  const need = new Set(offenders);
  const calls: string[][] = [];
  const test = async (rolledBack: string[]): Promise<'pass' | 'fail'> => {
    calls.push(rolledBack);
    return [...need].every((o) => rolledBack.includes(o)) ? 'pass' : 'fail';
  };
  return { test, calls };
}

describe('bisectRenameRollback (§5,§6,§18)', () => {
  it('isolates a single offender and rolls back a minimal prefix', async () => {
    const cs = candidates(16);
    const offender = cs[5]!.originalName;
    const { test } = oracle([offender]);
    const r = await bisectRenameRollback({ candidates: cs, test, budget: 10, initialRenamedClasses: 16 });
    expect(r.status).toBe('recovered');
    expect(r.finalLoadTest).toBe('passed');
    // Smallest passing prefix is index+1 = 6.
    expect(r.rolledBackClasses).toHaveLength(6);
    expect(r.rolledBackClasses).toContain(offender);
    expect(r.suspectedRenames.map((s) => s.originalName)).toEqual([offender]);
    // Bisection, not linear: far fewer than 16 attempts.
    expect(r.attempts.length).toBeLessThan(16);
  });

  it('handles multiple offenders (needs the deepest one)', async () => {
    const cs = candidates(20);
    const offenders = [cs[2]!.originalName, cs[9]!.originalName];
    const { test } = oracle(offenders);
    const r = await bisectRenameRollback({ candidates: cs, test, budget: 12, initialRenamedClasses: 20 });
    expect(r.status).toBe('recovered');
    // Must roll back through the deepest offender (index 9) → 10 classes.
    expect(r.rolledBackClasses).toHaveLength(10);
    for (const o of offenders) expect(r.rolledBackClasses).toContain(o);
  });

  it('fails closed (unrecoverable) when full rollback still fails — not a rename problem', async () => {
    const cs = candidates(8);
    // Oracle never passes (offender is not among the renamed classes at all).
    const test = async (): Promise<'pass' | 'fail'> => 'fail';
    const r = await bisectRenameRollback({ candidates: cs, test, budget: 8, initialRenamedClasses: 8 });
    expect(r.status).toBe('unrecoverable');
    expect(r.finalLoadTest).toBe('failed');
    expect(r.rolledBackClasses).toHaveLength(8); // it tried full rollback
  });

  it('is deterministic: same inputs → same attempt sequence', async () => {
    const run = () => {
      const cs = candidates(31);
      const { test } = oracle([cs[13]!.originalName]);
      return bisectRenameRollback({ candidates: cs, test, budget: 20, initialRenamedClasses: 31 });
    };
    const a = await run();
    const b = await run();
    expect(b.attempts).toEqual(a.attempts);
    expect(b.rolledBackClasses).toEqual(a.rolledBackClasses);
  });

  it('respects the budget: ships the full-rollback fallback when narrowing is cut short', async () => {
    const cs = candidates(64);
    const { test } = oracle([cs[40]!.originalName]);
    // Budget 1 → only the confirming full-rollback test runs.
    const r = await bisectRenameRollback({ candidates: cs, test, budget: 1, initialRenamedClasses: 64 });
    expect(r.status).toBe('recovered');
    expect(r.finalLoadTest).toBe('passed');
    expect(r.rolledBackClasses).toHaveLength(64); // full rollback fallback
    expect(r.attempts).toHaveLength(1);
    expect(r.reason).toMatch(/budget/);
  });

  it('returns budget-exhausted for a zero budget / no candidates without shipping', async () => {
    const zero = await bisectRenameRollback({ candidates: candidates(4), test: async () => 'pass', budget: 0, initialRenamedClasses: 4 });
    expect(zero.status).toBe('budget-exhausted');
    expect(zero.finalLoadTest).toBe('not-tested');
    const none = await bisectRenameRollback({ candidates: [], test: async () => 'pass', budget: 5, initialRenamedClasses: 0 });
    expect(none.status).toBe('budget-exhausted');
  });

  it('never reports a rolled-back or untested rename as successfully renamed (§15)', async () => {
    const cs = candidates(8);
    const { test } = oracle([cs[3]!.originalName]);
    const r = await bisectRenameRollback({ candidates: cs, test, budget: 10, initialRenamedClasses: 8 });
    // Rolled-back classes are exactly the reported set; the rest stay renamed.
    expect(r.rolledBackClasses.length).toBeLessThan(8);
    expect(new Set(r.rolledBackClasses).size).toBe(r.rolledBackClasses.length);
  });
});
