import { describe, expect, it } from 'vitest';
import { PRESETS, ProtectionConfig } from '@bastion/shared';
import { composeKeepRules, validateKeepRules } from './keeprules.js';
import { enabledTransforms } from './transforms/index.js';
import { R8ProtectionEngine, type ToolchainRunner } from './r8-engine.js';
import { emptyMetrics, type EngineContext } from './engine.js';

describe('keep-rule composition', () => {
  it('keeps generated, target and user rules in separate blocks', () => {
    const config = ProtectionConfig.parse({
      preset: 'custom',
      code: { identifierRenaming: true, stringEncryption: true },
      targets: [{ id: 't1', kind: 'package', pattern: 'com.acme.payment.*', level: 'maximum' }],
      keepRules: '-keep class com.acme.KeepMe { *; }',
    });
    const { blocks, text } = composeKeepRules(config);
    expect(blocks.map((b) => b.origin)).toEqual(['generated', 'target', 'user']);
    expect(text).toContain('generated rules');
    expect(text).toContain('com.acme.payment');
    expect(text).toContain('KeepMe');
  });

  it('flags unbalanced braces and unknown directives', () => {
    const issues = validateKeepRules('-keep class Foo {\n-notarealdirective Bar');
    expect(issues.some((i) => i.severity === 'error')).toBe(true);
    expect(issues.some((i) => i.message.includes('Unknown directive'))).toBe(true);
  });

  it('accepts a clean rule set', () => {
    expect(validateKeepRules('-keep class Foo { *; }\n-dontwarn com.bar.**')).toEqual([]);
  });
});

describe('preset → transform mapping', () => {
  it('standard has no control-flow; maximum does', () => {
    expect(enabledTransforms(PRESETS.standard).map((t) => t.id)).not.toContain('control-flow');
    expect(enabledTransforms(PRESETS.maximum).map((t) => t.id)).toContain('control-flow');
  });
});

describe('R8ProtectionEngine report', () => {
  const fakeToolchain: ToolchainRunner = {
    async runProtection() {
      return {
        artifacts: { protected_aab: '/out/app.aab', mapping: '/out/mapping.txt' },
        metrics: { ...emptyMetrics(), classesProcessed: 4281, methodsProcessed: 31204 },
        warnings: [],
      };
    },
    async inspectArtifact() {
      return { ok: true, warnings: [{ code: 'x', severity: 'info', message: 'note' }] };
    },
    toolVersions: () => ({ r8: '8.5.35' }),
  };

  it('produces a factual report with counted warnings', async () => {
    const engine = new R8ProtectionEngine(fakeToolchain);
    const ctx = {
      config: PRESETS.strong,
      log: async () => {},
    } as unknown as EngineContext;
    const outcome = await engine.protect(ctx);
    const validation = await engine.validate(ctx, outcome);
    const report = engine.generateReport({
      buildNumber: 184,
      version: '4.2.1',
      config: PRESETS.strong,
      outcome,
      validation,
    });
    expect(report.metrics.classesProcessed).toBe(4281);
    expect(report.metrics.warnings).toBe(1);
    expect(report.toolVersions.r8).toBe('8.5.35');
    expect(report.enabledTransformations).toContain('Identifier protection');
    // Honesty: string/integrity are placeholders, so they must NOT be reported as
    // applied — they belong in configuredNotApplied instead.
    expect(report.enabledTransformations).not.toContain('String protection');
    expect(report.configuredNotApplied).toContain('String protection');
    // No opaque score field exists on the report.
    expect((report as unknown as Record<string, unknown>).score).toBeUndefined();
  });

  it('reports integrity as APPLIED when the toolchain pushes its transform id', async () => {
    // Regression: the toolchain must push the Transform id 'integrity' (not
    // 'integrity-protection'); otherwise integrity shows configured-but-not-
    // applied even though it ran.
    const toolchain: ToolchainRunner = {
      async runProtection() {
        return {
          artifacts: { protected_jar: '/out/app.jar', mapping: '/out/mapping.txt' },
          metrics: { ...emptyMetrics() },
          warnings: [],
          appliedTransformIds: ['identifier-renaming', 'integrity'],
        };
      },
      async inspectArtifact() {
        return { ok: true, warnings: [] };
      },
      toolVersions: () => ({ r8: '8.5.35' }),
    };
    const engine = new R8ProtectionEngine(toolchain);
    const ctx = { config: PRESETS.strong, log: async () => {} } as unknown as EngineContext;
    const outcome = await engine.protect(ctx);
    const validation = await engine.validate(ctx, outcome);
    const report = engine.generateReport({
      buildNumber: 1,
      version: '1.0.0',
      config: PRESETS.strong,
      outcome,
      validation,
    });
    expect(report.enabledTransformations).toContain('Integrity protection');
    expect(report.configuredNotApplied).not.toContain('Integrity protection');
  });
});
