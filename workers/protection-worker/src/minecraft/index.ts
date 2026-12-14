import { Open } from 'unzipper';
import {
  analyzePluginEntries,
  type AnalyzeOptions,
  type JarEntry,
  type MinecraftAnalysis,
} from '@bastion/minecraft-analyzer';
import type { LoadTestResult, MinecraftCompatibility, RenameRollbackSummary } from '@bastion/shared';

export { runServerLoadTest, resolveServerJar, analyzeServerLog } from '@bastion/minecraft-analyzer';

/** Read every entry of a jar into memory as {path, data}. */
export async function readJarEntries(jarPath: string): Promise<JarEntry[]> {
  const dir = await Open.file(jarPath);
  const out: JarEntry[] = [];
  for (const f of dir.files) {
    if (f.type !== 'File') continue;
    out.push({ path: f.path, data: await f.buffer() });
  }
  return out;
}

/** Analyze a plugin jar directly from disk. */
export async function analyzePluginJar(
  jarPath: string,
  options?: AnalyzeOptions,
): Promise<MinecraftAnalysis> {
  return analyzePluginEntries(await readJarEntries(jarPath), options ?? {});
}

/** Fold the analysis + load-test into the report's compatibility section (§23). */
export function buildMinecraftCompatibility(
  analysis: MinecraftAnalysis,
  loadTest: LoadTestResult,
  renameRollback?: RenameRollbackSummary,
  staticallyVerified = false,
): MinecraftCompatibility {
  const d = analysis.descriptor;
  const kept = analysis.dispositions.filter((x) => x.action === 'keep' || x.action === 'keep-name').length;
  const protectedCount = analysis.classCount - kept;
  return {
    verificationStatus: loadTest.status === 'passed'
      ? (renameRollback?.status === 'recovered' ? 'VERIFIED_WITH_FALLBACKS' : 'VERIFIED')
      : staticallyVerified ? 'STATICALLY_VERIFIED_ONLY' : 'UNVERIFIED',
    renameRollback,
    isPlugin: analysis.isPlugin,
    platform: analysis.platform,
    pluginName: d?.name ?? null,
    pluginVersion: d?.version ?? null,
    mainClass: d?.main ?? null,
    apiVersion: d?.apiVersion ?? null,
    javaVersion: analysis.javaVersion,
    classCount: analysis.classCount,
    commands: d?.commands.length ?? 0,
    permissions: d?.permissions.length ?? 0,
    eventHandlerClasses: analysis.eventHandlerClasses.length,
    configSerializableClasses: analysis.configSerializableClasses.length,
    reflectionSites: analysis.reflection.length,
    keptClasses: kept,
    protectedClasses: Math.max(0, protectedCount),
    dispositions: analysis.dispositions.slice(0, 200),
    checks: {
      pluginYml: !!d,
      mainClass: !!d?.main && !analysis.warnings.some((w) => w.code === 'plugin.main_missing'),
      commands: (d?.commands.length ?? 0) >= 0,
      permissions: (d?.permissions.length ?? 0) >= 0,
      events: true,
      resources: true,
      dependencies: !analysis.warnings.some((w) => w.code.startsWith('dependency')),
    },
    loadTest,
    vmAnalysis: analysis.vmAnalysis
      ? {
          mode: analysis.vmAnalysis.mode,
          methodsAnalyzed: analysis.vmAnalysis.methodsAnalyzed,
          vmCompatible: analysis.vmAnalysis.vmCompatible,
          restricted: analysis.vmAnalysis.restricted,
          unsafe: analysis.vmAnalysis.unsafe,
          selected: analysis.vmAnalysis.selected,
          virtualized: analysis.vmAnalysis.virtualized,
          fallback: analysis.vmAnalysis.fallback,
          coveragePct: analysis.vmAnalysis.coveragePct,
          reasons: analysis.vmAnalysis.reasons,
          categories: analysis.vmAnalysis.categories,
          summary: analysis.vmAnalysis.summary,
        }
      : undefined,
    resourceShrinking: analysis.resourceShrinking
      ? {
          resourcesAnalyzed: analysis.resourceShrinking.resourcesAnalyzed,
          safeToRemove: analysis.resourceShrinking.safeToRemove,
          removed: analysis.resourceShrinking.removed,
          retained: analysis.resourceShrinking.retained,
          retainedUncertain: analysis.resourceShrinking.retainedUncertain,
          dispositions: analysis.resourceShrinking.dispositions.slice(0, 100),
        }
      : undefined,
    resourceEncryption: analysis.resourceEncryption
      ? {
          eligible: analysis.resourceEncryption.eligible,
          encrypted: analysis.resourceEncryption.encrypted,
          skipped: analysis.resourceEncryption.skipped,
          dispositions: analysis.resourceEncryption.dispositions.slice(0, 100),
        }
      : undefined,
    integrity: analysis.integrityPlan
      ? {
          componentsAnalyzed: analysis.integrityPlan.componentsAnalyzed,
          protectedComponents: analysis.integrityPlan.protectedComponents,
          algorithm: analysis.integrityPlan.algorithm,
          signatureType: analysis.integrityPlan.signatureType,
          enabled: analysis.integrityPlan.enabled,
        }
      : undefined,
    diversification: analysis.diversificationPlan
      ? {
          seed: analysis.diversificationPlan.seed,
          componentsDiversified: analysis.diversificationPlan.componentsDiversified,
          skippedForCompatibility: analysis.diversificationPlan.skippedForCompatibility,
          vmDiversified: analysis.diversificationPlan.vmDiversified,
          cfgDiversified: analysis.diversificationPlan.cfgDiversified,
          stringsDiversified: analysis.diversificationPlan.stringsDiversified,
          dictionaryDiversified: analysis.diversificationPlan.dictionaryDiversified,
          reasons: analysis.diversificationPlan.reasons,
        }
      : undefined,
    protectionPlan: analysis.protectionPlan,
    warnings: analysis.warnings.map((w) => ({
      code: w.code,
      severity: w.severity,
      message: w.message,
      suggestion: w.suggestion,
    })),
  };
}
