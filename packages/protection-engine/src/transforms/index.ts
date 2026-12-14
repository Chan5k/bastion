import { debugMetadataMode, type ProtectionConfig } from '@bastion/shared';
import type { Transform } from '../engine.js';

/**
 * The transform registry. Each transform is small, independently toggleable and
 * versioned by its module. Adding a new protection technique means adding an
 * entry here — nothing else in the platform changes. Transforms that translate
 * to R8/ProGuard directives contribute `rules`; heavier bytecode passes provide
 * `apply` (implemented incrementally in the worker).
 */

const identifierRenaming: Transform = {
  id: 'identifier-renaming',
  label: 'Identifier protection',
  enabled: (c) => c.code.identifierRenaming,
  rules: (c) => {
    const out = ['-obfuscationdictionary bastion-dict.txt', '-classobfuscationdictionary bastion-dict.txt', '-packageobfuscationdictionary bastion-dict.txt'];
    if (c.code.repackageClasses) out.push('-repackageclasses \'\'', '-allowaccessmodification');
    return out;
  },
};

const shrinking: Transform = {
  id: 'code-shrinking',
  label: 'Code shrinking',
  // R8 shrinks by default when minifyEnabled=true; a "dontshrink" flag disables it.
  enabled: (c) => c.code.shrinkCode,
  rules: (c) => (c.code.shrinkCode ? [] : ['-dontshrink']),
};

const optimization: Transform = {
  id: 'optimization',
  label: 'Optimization',
  enabled: (c) => c.code.optimize,
  rules: (c) => (c.code.optimize ? [] : ['-dontoptimize']),
};

const removeSourceMetadata: Transform = {
  id: 'remove-source-metadata',
  label: 'Debug metadata policy',
  enabled: () => true,
  rules: (c) => {
    const mode = debugMetadataMode(c.code);
    if (mode === 'preserve') {
      return ['-keepattributes SourceFile,LineNumberTable,LocalVariableTable,LocalVariableTypeTable,MethodParameters'];
    }
    if (mode === 'minimal') {
      return ['-renamesourcefileattribute SourceFile', '-keepattributes SourceFile,LineNumberTable'];
    }
    return [];
  },
};

const resourceShrinking: Transform = {
  id: 'resource-shrinking',
  label: 'Resource shrinking',
  enabled: (c) => c.resources.shrinkResources,
  // Resource shrinking is toggled via the Gradle build type, surfaced here for
  // reporting. No direct R8 rule.
  rules: () => [],
};

const resourceProtection: Transform = {
  id: 'resource-protection',
  label: 'Resource/asset encryption',
  enabled: (c) => c.resources.encryptAssets,
  rules: () => ['-keep,allowobfuscation class **.BastionResources { *; }'],
};

const stringEncryption: Transform = {
  id: 'string-encryption',
  label: 'String protection',
  enabled: (c) => c.code.stringEncryption,
  // Applied as a targeted bytecode pass; see worker implementation. Keeps the
  // decryptor from being inlined/removed.
  rules: () => ['-keep,allowobfuscation class **.BastionStrings { *; }'],
};

const controlFlow: Transform = {
  id: 'control-flow',
  label: 'Control-flow transformation',
  enabled: (c) => c.code.controlFlowObfuscation,
  rules: () => [],
};

const virtualization: Transform = {
  id: 'virtualization',
  label: 'Code virtualization',
  enabled: (c) => c.code.virtualization,
  // Realized by the ASM virtualizer in the worker (selected int methods → VM).
  rules: () => ['-keep,allowobfuscation class **.BastionVM { *; }'],
};

const wholeJarEncryption: Transform = {
  id: 'whole-jar-encryption',
  label: 'Agent-backed class payload encryption',
  enabled: (c) => c.target === 'minecraft' && c.wholeJarEncryption.enabled,
  rules: () => [],
};

const integrity: Transform = {
  id: 'integrity',
  label: 'Integrity protection',
  enabled: (c) =>
    c.integrity.signatureVerification || c.integrity.packageIdentityCheck || c.integrity.tamperDetection,
  // Integrity runs via the Bastion integrity SDK (dev.bastion.integrity.BastionIntegrity),
  // not an injected class, so no keep rule is emitted here.
  rules: () => [],
};

const buildDiversification: Transform = {
  id: 'build-diversification',
  label: 'Build diversification',
  enabled: (c) => c.code.buildDiversification,
  // Realized by a randomized per-build obfuscation dictionary in the worker, so
  // the renamed identifiers differ between builds (polymorphism).
  rules: () => [],
};

export const TRANSFORMS: Transform[] = [
  identifierRenaming,
  shrinking,
  optimization,
  removeSourceMetadata,
  resourceShrinking,
  resourceProtection,
  stringEncryption,
  controlFlow,
  virtualization,
  wholeJarEncryption,
  integrity,
  buildDiversification,
];

export function enabledTransforms(config: ProtectionConfig): Transform[] {
  return TRANSFORMS.filter((t) => t.enabled(config));
}
