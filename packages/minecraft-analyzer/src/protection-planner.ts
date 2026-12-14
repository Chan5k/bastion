import type {
  DiversificationPlan,
  IntegrityPlan,
  JarEntry,
  PluginDescriptor,
  PolymorphicVmAnalysis,
  ProtectionPlan,
  ResourceEncryptionAnalysis,
  ResourceShrinkingAnalysis,
  TransformationPlanEntry,
} from './types.js';

export interface ProtectionPlannerInput {
  entries: JarEntry[];
  descriptor: PluginDescriptor | null;
  vmAnalysis?: PolymorphicVmAnalysis;
  resourceShrinking: ResourceShrinkingAnalysis;
  resourceEncryption: ResourceEncryptionAnalysis;
  integrityPlan: IntegrityPlan;
  diversificationPlan: DiversificationPlan;
  options?: {
    shrinkResources?: boolean;
    encryptAssets?: boolean;
    integrityProtection?: boolean;
    buildDiversification?: boolean;
    virtualization?: boolean;
    controlFlow?: boolean;
    stringEncryption?: boolean;
  };
}

/**
 * Master Protection Planner: coordinates decisions across all protection layers
 * following the principle: PLUGIN COMPATIBILITY > CORRECTNESS > VALIDATION > COVERAGE.
 */
export function buildProtectionPlan(input: ProtectionPlannerInput): ProtectionPlan {
  const opts = input.options ?? {};

  // 1. Resource Shrinking Layer
  const shrinkEligible = input.resourceShrinking.resourcesAnalyzed > 0;
  const shrinkSelected = opts.shrinkResources !== false && input.resourceShrinking.safeToRemove > 0;
  const resourceShrinkingLayer: TransformationPlanEntry = {
    layer: 'Resource Shrinking',
    eligible: shrinkEligible,
    compatibility: 'SAFE',
    selected: shrinkSelected,
    applied: false,
    validated: false,
    fallbackStrategy: 'Retain all unreferenced resources in JAR (no files deleted)',
    exclusionReason:
      input.resourceShrinking.safeToRemove === 0
        ? 'All resources are either directly referenced or preserved under conservative safety guarantee'
        : undefined,
  };

  // 2. Resource / Asset Encryption Layer
  const encEligible = input.resourceEncryption.eligible > 0;
  const encSelected = opts.encryptAssets !== false && input.resourceEncryption.encrypted > 0;
  const resourceEncryptionLayer: TransformationPlanEntry = {
    layer: 'Resource Encryption',
    eligible: encEligible,
    compatibility: input.resourceEncryption.encrypted > 0 ? 'SAFE' : 'RESTRICTED',
    selected: encSelected,
    applied: false,
    validated: false,
    fallbackStrategy: 'Retain sensitive assets in plaintext without encryption',
    exclusionReason:
      input.resourceEncryption.encrypted === 0
        ? 'All resources are framework-managed metadata or require direct server access'
        : undefined,
  };

  // 3. Runtime Integrity Protection Layer
  const integrityEligible = input.integrityPlan.componentsAnalyzed > 0;
  const integritySelected = opts.integrityProtection !== false && input.integrityPlan.enabled;
  const integrityLayer: TransformationPlanEntry = {
    layer: 'Integrity Protection',
    eligible: integrityEligible,
    compatibility: 'SAFE',
    selected: integritySelected,
    applied: false,
    validated: false,
    fallbackStrategy: 'Graceful degradation: disable integrity check on runtime mismatch or log warning',
  };

  // 4. Build Diversification Layer
  const divEligible = true;
  const divSelected = opts.buildDiversification !== false && input.diversificationPlan.componentsDiversified > 0;
  const diversificationLayer: TransformationPlanEntry = {
    layer: 'Build Diversification',
    eligible: divEligible,
    compatibility: 'SAFE',
    selected: divSelected,
    applied: false,
    validated: false,
    fallbackStrategy: 'Revert to standard deterministic VM and control-flow layouts',
  };

  // 5. Polymorphic VM Layer
  const vmEligible = (input.vmAnalysis?.vmCompatible ?? 0) > 0;
  const vmSelected = opts.virtualization !== false && vmEligible;
  const virtualizationLayer: TransformationPlanEntry = {
    layer: 'Polymorphic Virtualization',
    eligible: vmEligible,
    compatibility: input.vmAnalysis?.hasCompatibleMethods ? 'SAFE' : 'RESTRICTED',
    selected: vmSelected,
    applied: false,
    validated: false,
    fallbackStrategy: 'Keep bytecode as standard JVM instructions with control-flow obfuscation',
    exclusionReason: !vmEligible ? 'No methods met polymorphic VM safety criteria' : undefined,
  };

  // 6. Control-Flow Obfuscation Layer
  const cfgSelected = opts.controlFlow !== false;
  const controlFlowLayer: TransformationPlanEntry = {
    layer: 'Control-Flow Obfuscation',
    eligible: true,
    compatibility: 'SAFE',
    selected: cfgSelected,
    applied: false,
    validated: false,
    fallbackStrategy: 'Preserve natural control flow graph',
  };

  // 7. String Encryption Layer
  const strSelected = opts.stringEncryption !== false;
  const stringEncryptionLayer: TransformationPlanEntry = {
    layer: 'String Encryption',
    eligible: true,
    compatibility: 'SAFE',
    selected: strSelected,
    applied: false,
    validated: false,
    fallbackStrategy: 'Leave string literals as plaintext in class constant pool',
  };

  return {
    planId: 'PLAN-' + input.diversificationPlan.seed.replace('BAS-', ''),
    target: 'minecraft',
    seed: input.diversificationPlan.seed,
    layers: {
      resourceShrinking: resourceShrinkingLayer,
      resourceEncryption: resourceEncryptionLayer,
      integrity: integrityLayer,
      diversification: diversificationLayer,
      virtualization: virtualizationLayer,
      controlFlow: controlFlowLayer,
      stringEncryption: stringEncryptionLayer,
    },
    resourceShrinking: input.resourceShrinking,
    resourceEncryption: input.resourceEncryption,
    integrity: input.integrityPlan,
    diversification: input.diversificationPlan,
    vmAnalysis: input.vmAnalysis,
  };
}
