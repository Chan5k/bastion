import { describe, expect, it } from 'vitest';
import { renderBuildReportHtml } from './report-html.js';
import type { ProtectionReport } from './builds.js';
import type { SecurityReport } from './security.js';

function baseReport(): ProtectionReport {
  return {
    buildNumber: 7,
    version: '2.7.4',
    enabledTransformations: [
      'identifier-renaming',
      'string-encryption',
      'control-flow-flattening',
      'virtualization',
    ],
    metrics: {
      classesProcessed: 134,
      methodsProcessed: 7507,
      fieldsProcessed: 0,
      identifiersRenamed: 7641,
      stringsProtected: 1714,
      methodsControlFlowObfuscated: 404,
      methodsVirtualized: 264,
      sizeOverheadPct: null,
      warnings: 0,
      methodsAdvancedIr: 230,
      dataFlowTransforms: 2756,
      flowRangeTransforms: 401,
      flowConditionTransforms: 905,
      flowExceptionTransforms: 401,
      flowExceptionReturnTransforms: 0,
      flowSwitchTransforms: 87,
      methodsFlattened: 169,
      flatteningRolledBack: 37,
      flatteningRegions: 2013,
    },
    warnings: [],
    toolVersions: {},
    generatedAt: '2026-09-03T16:22:00.000Z',
  };
}

describe('renderBuildReportHtml', () => {
  it('renders a full, self-contained HTML page with real technique counts', () => {
    const html = renderBuildReportHtml({ report: baseReport(), security: null });
    expect(html.startsWith('<!doctype html>')).toBe(true);
    expect(html).toContain('</html>');
    // Real, committed counts appear.
    expect(html).toContain('169 methods · 2,013 regions · 37 rolled back');
    expect(html).toContain('264 methods'); // virtualization
    expect(html).toContain('1,714 strings');
    expect(html).toContain('401 range');
    expect(html).toContain('905 condition');
    expect(html).toContain('87 switch');
    // No external assets except Google Fonts.
    expect(html).not.toMatch(/src="https?:\/\/(?!fonts\.)/);
    expect(html).toContain('build #7');
  });

  it('includes before/after charts, score and load-test verdict when a security report is present', () => {
    const security = {
      version: 1,
      buildId: 'b',
      buildNumber: 7,
      profile: 'maximum',
      buildSeed: 'BAS-X',
      score: { value: 73, band: 'strong', dimensions: [], notEvaluated: [] },
      strings: {
        analyzed: 1507,
        protected: 1426,
        excluded: 81,
        sensitiveRemaining: 0,
        sensitiveSamples: [],
        mechanismSignatures: [],
      },
      identifiers: {
        classesTransformed: 134,
        methodsTransformed: 3962,
        fieldsTransformed: 0,
        semanticRemaining: 810,
      },
      beforeAfter: {
        originalSemanticNames: [],
        remainingSemanticNames: [],
        originalSemanticCount: 2726,
        remainingSemanticCount: 810,
      },
      coverage: { eligibleMethods: 0, protectedMethods: 0, excludedMethods: 0, pct: 0 },
      minecraft: {
        pluginName: 'BedrockAntiDupe',
        pluginVersion: '2.7.4',
        platform: 'paper',
        apiVersion: '26.2',
        javaVersion: '25',
        loadTest: { status: 'passed' },
      },
    } as unknown as SecurityReport;

    const html = renderBuildReportHtml({ report: baseReport(), security });
    expect(html).toContain('BedrockAntiDupe');
    expect(html).toContain('73');
    expect(html).toContain('strong protection');
    expect(html).toContain('Load test — PASSED');
    expect(html).toContain('Readable identifiers');
    expect(html).toContain('2,726'); // before
    expect(html).toContain('810'); // after
  });

  it('escapes untrusted plugin names', () => {
    const security = {
      beforeAfter: {
        originalSemanticNames: [],
        remainingSemanticNames: [],
        originalSemanticCount: 0,
        remainingSemanticCount: 0,
      },
      strings: {
        analyzed: 0,
        protected: 0,
        excluded: 0,
        sensitiveRemaining: 0,
        sensitiveSamples: [],
        mechanismSignatures: [],
      },
      minecraft: {
        pluginName: '<script>x</script>',
        pluginVersion: '1',
        platform: 'paper',
        loadTest: { status: 'skipped' },
      },
    } as unknown as SecurityReport;
    const html = renderBuildReportHtml({ report: baseReport(), security });
    expect(html).not.toContain('<script>x</script>');
    expect(html).toContain('&lt;script&gt;');
  });
});
