import { randomBytes } from 'node:crypto';
import type { DiversificationPlan, JarEntry, PluginDescriptor } from './types.js';
import { isScannableClass, scanClass } from './classfile.js';

/**
 * Generate a unique build seed formatted as BAS-XXXXXXXXXXXX.
 */
export function generateBuildSeed(): string {
  return 'BAS-' + randomBytes(6).toString('hex').toUpperCase();
}

/**
 * Plan compatibility-aware build diversification across VM, control-flow,
 * string encryption, and identifier renaming.
 */
export function planBuildDiversification(
  entries: JarEntry[],
  descriptor: PluginDescriptor | null,
  options?: { seed?: string; enabled?: boolean },
): DiversificationPlan {
  const seed = options?.seed ?? generateBuildSeed();
  const enabled = options?.enabled !== false;

  const classEntries = entries.filter((e) => isScannableClass(e.path));
  let diversifiedCount = 0;
  let skippedCount = 0;
  const reasons: Record<string, number> = {
    'VM polymorphic instruction set permutation': 0,
    'Control-flow dispatcher variant diversification': 0,
    'String constant encryption seed diversification': 0,
    'Obfuscation dictionary permutation': 0,
    'Skipped: Bukkit/Paper API interface boundary': 0,
    'Skipped: Event listener method contract': 0,
  };

  const mainClassInternal = descriptor?.main ? descriptor.main.replace(/\./g, '/') : null;

  for (const ce of classEntries) {
    const internal = ce.path.replace(/\.class$/, '');
    const scan = scanClass(ce.path, ce.data);

    if (scan.eventHandler || (mainClassInternal && internal === mainClassInternal)) {
      skippedCount++;
      reasons['Skipped: Event listener method contract'] =
        (reasons['Skipped: Event listener method contract'] ?? 0) + 1;
    } else {
      diversifiedCount += 3; // VM + CFG + String keys
      reasons['VM polymorphic instruction set permutation'] =
        (reasons['VM polymorphic instruction set permutation'] ?? 0) + 1;
      reasons['Control-flow dispatcher variant diversification'] =
        (reasons['Control-flow dispatcher variant diversification'] ?? 0) + 1;
      reasons['String constant encryption seed diversification'] =
        (reasons['String constant encryption seed diversification'] ?? 0) + 1;
    }
  }

  diversifiedCount += 1; // Obfuscation dictionary
  reasons['Obfuscation dictionary permutation'] = 1;

  return {
    seed,
    componentsDiversified: enabled ? diversifiedCount : 0,
    skippedForCompatibility: skippedCount,
    vmDiversified: enabled,
    cfgDiversified: enabled,
    stringsDiversified: enabled,
    dictionaryDiversified: enabled,
    reasons,
  };
}
