import { readFile, stat } from 'node:fs/promises';
import { Open } from 'unzipper';
import { ProtectionConfig, type SecurityReport } from '@bastion/shared';
import { analyzeSecurity, type ClassEntry } from '@bastion/security-analyzer';
import type { JarEntry } from '@bastion/minecraft-analyzer';
import type { ProtectOutcome } from '@bastion/protection-engine';
import { runAdvancedAnalysis } from './run-advanced-analysis.js';

/** Read all .class entries from a jar into memory for analysis. */
async function readJarClasses(jarPath: string): Promise<ClassEntry[]> {
  const dir = await Open.file(jarPath);
  const out: ClassEntry[] = [];
  for (const file of dir.files) {
    if (file.type !== 'File' || !file.path.endsWith('.class')) continue;
    out.push({ name: file.path.replace(/\\/g, '/'), bytes: await file.buffer() });
  }
  return out;
}

/** Read ALL entries (classes + resources) from a jar for advanced analysis. */
async function readAllJarEntries(jarPath: string): Promise<JarEntry[]> {
  const dir = await Open.file(jarPath);
  const out: JarEntry[] = [];
  for (const file of dir.files) {
    if (file.type !== 'File') continue;
    out.push({ path: file.path.replace(/\\/g, '/'), data: await file.buffer() });
  }
  return out;
}

async function sizeOf(path: string): Promise<number> {
  try {
    return (await stat(path)).size;
  } catch {
    return 0;
  }
}

/**
 * Runs the security analyzer over the build's real artifacts (original jar(s)
 * vs the R8-obfuscated jar + mapping) and returns a structured SecurityReport.
 * Returns null when the inputs required for analysis are unavailable (e.g. an
 * apk/aab/simulation build), so the pipeline degrades gracefully.
 */
export async function runSecurityAnalysis(
  outcome: ProtectOutcome,
  ctx: { buildId: string; buildNumber: number; profileName: string; config: ProtectionConfig },
): Promise<SecurityReport | null> {
  const inputs = outcome.analyzerInputs;
  if (!inputs || !inputs.protectedJar) return null;

  const originalClasses: ClassEntry[] = [];
  let originalBytes = 0;
  for (const jar of inputs.originalJars) {
    if (!jar.endsWith('.jar')) continue;
    originalClasses.push(...(await readJarClasses(jar)));
    originalBytes += await sizeOf(jar);
  }
  const protectedClasses = await readJarClasses(inputs.protectedJar);
  const protectedBytes = await sizeOf(inputs.protectedJar);
  const mappingText = await readFile(inputs.mappingPath, 'utf8').catch(() => '');

  // Per-build seed: stable id derived from build + mapping hash.
  const seed = `BAS-${ctx.buildId.replace(/-/g, '').slice(0, 6).toUpperCase()}`;

  const report = analyzeSecurity({
    buildId: ctx.buildId,
    buildNumber: ctx.buildNumber,
    profile: ctx.profileName,
    buildSeed: seed,
    originalClasses,
    protectedClasses,
    mappingText,
    originalBytes,
    protectedBytes,
    appliedTransformIds: outcome.appliedTransformIds ?? [],
    virtualizedMethods: outcome.metrics.methodsVirtualized ?? 0,
    controlFlowMethods: outcome.metrics.methodsControlFlowObfuscated ?? 0,
    protectedResources: outcome.protectedResources ?? 0,
    config: {
      stringEncryption: ctx.config.code.stringEncryption,
      controlFlow: ctx.config.code.controlFlowObfuscation,
      integrity:
        ctx.config.integrity.signatureVerification ||
        ctx.config.integrity.packageIdentityCheck ||
        ctx.config.integrity.tamperDetection,
    },
  });

  // Opt-in advanced analysis (Parts 1–4). Only runs when a minecraft.* flag is
  // enabled AND the target is a Minecraft plugin. Additive — never mutates the
  // artifact and never changes the base report on default builds.
  if (ctx.config.target === 'minecraft') {
    try {
      const firstOriginalJar = inputs.originalJars.find((j) => j.endsWith('.jar'));
      if (firstOriginalJar) {
        const originalEntries = await readAllJarEntries(firstOriginalJar);
        const protectedEntries = await readAllJarEntries(inputs.protectedJar);
        const advanced = await runAdvancedAnalysis({
          originalEntries,
          protectedEntries,
          config: ctx.config,
          transforms: {
            renamedClasses: report.identifiers.classesTransformed,
            renamedMembers: report.identifiers.methodsTransformed + report.identifiers.fieldsTransformed,
            stringsProtected: report.strings.protected,
            protectedResources: outcome.protectedResources ?? 0,
            virtualizedMethods: outcome.metrics.methodsVirtualized ?? 0,
            controlFlowMethods: outcome.metrics.methodsControlFlowObfuscated ?? 0,
            advancedIrMethods: outcome.metrics.methodsAdvancedIr ?? 0,
          },
        });
        if (advanced) report.advancedAnalysis = advanced;
      }
    } catch {
      // Advanced analysis is best-effort reporting; never fail a build over it.
    }
  }

  return report;
}
