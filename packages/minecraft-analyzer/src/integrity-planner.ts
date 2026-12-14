import type { IntegrityPlan, JarEntry, PluginDescriptor } from './types.js';
import { isScannableClass, scanClass } from './classfile.js';

/**
 * Plan runtime integrity protection for critical plugin classes, VM runtime,
 * licensing runtime, and protected assets.
 */
export function planPluginIntegrity(
  entries: JarEntry[],
  descriptor: PluginDescriptor | null,
  options?: { enabled?: boolean },
): IntegrityPlan {
  const isEnabled = options?.enabled !== false;
  const criticalClasses: string[] = [];
  const protectedComponents: string[] = [];

  const mainClassInternal = descriptor?.main ? descriptor.main.replace(/\./g, '/') : null;
  const classEntries = entries.filter((e) => isScannableClass(e.path));

  for (const ce of classEntries) {
    const internalName = ce.path.replace(/\.class$/, '');
    const scan = scanClass(ce.path, ce.data);

    let isCritical = false;

    // 1. Main Plugin entrypoint
    if (mainClassInternal && (internalName === mainClassInternal || internalName.startsWith(mainClassInternal + '$'))) {
      isCritical = true;
    }

    // 2. Event listener classes
    if (scan.eventHandler) {
      isCritical = true;
    }

    // 3. Command executors & config handlers
    if (scan.configSerializable || internalName.toLowerCase().includes('command') || internalName.toLowerCase().includes('listener')) {
      isCritical = true;
    }

    if (isCritical) {
      criticalClasses.push(scan.className);
      protectedComponents.push(ce.path);
    }
  }

  // Include runtime components that will be injected
  protectedComponents.push('bastion/BastionLicensing.class');
  protectedComponents.push('bastion/BastionVM.class');
  protectedComponents.push('bastion/BastionResources.class');

  return {
    componentsAnalyzed: classEntries.length,
    protectedComponents,
    criticalClasses,
    algorithm: 'SHA-256',
    signatureType: 'Ed25519',
    enabled: isEnabled,
  };
}
