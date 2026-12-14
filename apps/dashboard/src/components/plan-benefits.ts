import type { ProtectionCapability } from '@bastion/shared';

export const PLAN_BENEFITS: Record<ProtectionCapability, { label: string; detail: string }> = {
  stringEncryption: {
    label: 'String encryption',
    detail: 'Protect embedded strings from direct inspection.',
  },
  fingerprintMinimization: {
    label: 'Protector fingerprint minimization',
    detail: 'Reduce build, debug and vendor markers that identify the protection toolchain.',
  },
  removeSourceMetadata: {
    label: 'Source metadata removal',
    detail: 'Strip eligible source and debug metadata.',
  },
  identifierRenaming: {
    label: 'Class, method and field renaming',
    detail: 'Rename eligible identifiers while preserving compatibility rules.',
  },
  shrinkCode: { label: 'Code shrinking', detail: 'Remove eligible unused code.' },
  optimize: {
    label: 'Code optimization',
    detail: 'Apply supported bytecode and code optimizations.',
  },
  shrinkResources: { label: 'Resource shrinking', detail: 'Remove eligible unused resources.' },
  repackageClasses: {
    label: 'Class repackaging',
    detail: 'Move eligible classes into a less revealing package structure.',
  },
  controlFlow: {
    label: 'Control-flow protection',
    detail: 'Transform eligible method flow to make analysis harder.',
  },
  encryptAssets: { label: 'Asset encryption', detail: 'Encrypt supported application assets.' },
  obfuscateResourceNames: {
    label: 'Resource name obfuscation',
    detail: 'Obfuscate eligible resource identifiers.',
  },
  integrity: {
    label: 'Runtime integrity and recovery',
    detail:
      'Signature, identity and tamper checks, with automatic recovery for supported deployments.',
  },
  buildDiversification: {
    label: 'Per-build diversification',
    detail: 'Vary protected output across builds.',
  },
  beforeAfterAnalysis: {
    label: 'Before-and-after protection report',
    detail: 'Review how protection changes the artifact.',
  },
  licenseTelemetry: {
    label: 'Signed security telemetry',
    detail: 'Opt-in activation, tamper and integrity events without arbitrary personal data.',
  },
  virtualization: {
    label: 'Code virtualization',
    detail: 'Virtualize eligible code paths using the supported protection engine.',
  },
  minecraftAdvanced: {
    label: 'Advanced Minecraft protection engine',
    detail:
      'Advanced intermediate-representation transforms and compatible rename handling for Minecraft plugins.',
  },
  referenceGraphAnalysis: {
    label: 'Reference and reflection analysis',
    detail: 'Inspect reference graphs, reflective usage and rename risks.',
  },
  remoteLicenseHardening: {
    label: 'Remote license hardening',
    detail:
      'Signed online activation and revocation checks, stable server fingerprints and configured offline grace.',
  },
  aggressiveObfuscation: {
    label: 'Aggressive application protection',
    detail: 'Broader obfuscation in application mode, subject to compatibility and keep rules.',
  },
  controlFlowFlattening: {
    label: 'Control-flow flattening',
    detail: 'State-machine dispatch transforms for eligible methods.',
  },
  wholeJarEncryption: {
    label: 'Whole-JAR payload encryption',
    detail:
      'Encrypt the plugin payload for supported Minecraft loader layouts; unsupported layouts are left unchanged and reported.',
  },
  adaptiveControlFlow: {
    label: 'Adaptive per-method protection',
    detail:
      'Choose supported control-flow transforms for individual methods using the adaptive engine.',
  },
  stringClassification: {
    label: 'Contextual string classification',
    detail: 'Classify strings by their usage to guide protection decisions.',
  },
  nativeAot: {
    label: 'Native driver hardening',
    detail:
      'Per-build JNI drivers for eligible pure integer methods, with Java fallback by default.',
  },
  resistanceBenchmark: {
    label: 'Resistance benchmark',
    detail: 'Legacy capability; not currently executed or offered.',
  },
};
