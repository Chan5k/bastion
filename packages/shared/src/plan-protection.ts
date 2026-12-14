/**
 * Plan-based protection entitlements.
 *
 * Each billing plan (free / developer / pro / team / enterprise) unlocks a set of
 * obfuscation capabilities. A customer's effective build protection is DERIVED
 * from their plan — customers cannot hand-tune individual protection settings;
 * platform owners/admins manage plans. The FREE plan intentionally offers only
 * string protection.
 *
 * `clampConfigToPlan` is the enforcement primitive: whatever a stored profile
 * says, the effective config for a build is reduced to what the plan allows. This
 * is applied server-side at build time, so no client can exceed its plan.
 *
 * NOTE: this governs the OBFUSCATION profile only. Licensing enforcement
 * (licensing_enabled) is a separate, platform-managed setting that is on for
 * everyone regardless of plan.
 */

import { z } from 'zod';
import { PLANS, type Plan } from './billing.js';
import { MINECRAFT_PRESETS, PRESETS, type ProtectionConfig } from './protection.js';

/** All protection capabilities, in ladder order. Runtime list mirrors the union. */
export const PROTECTION_CAPABILITIES = [
  'stringEncryption',
  'removeSourceMetadata',
  'identifierRenaming',
  'shrinkCode',
  'optimize',
  'shrinkResources',
  'repackageClasses',
  'controlFlow',
  'encryptAssets',
  'obfuscateResourceNames',
  'integrity',
  'buildDiversification',
  'virtualization',
  'minecraftAdvanced',
  // Vendor/toolchain fingerprint minimization — strip build/debug/vendor metadata
  // and neutralize protector markers so an analyst cannot even tell which (or any)
  // protector was used. Anti-attribution BASELINE: granted on every plan, on by default.
  'fingerprintMinimization',
  'aggressiveObfuscation',
  // True control-flow flattening (state-machine dispatch) — strongest CFG
  // transform; top-tier, opt-in.
  'controlFlowFlattening',
  // Analysis / insight deliverables — distributed across tiers to give each a
  // distinct headline report (these measure the artifact; they do not change
  // protection strength).
  'beforeAfterAnalysis',
  'referenceGraphAnalysis',
  'resistanceBenchmark',
  // Supreme-tier only (Bastion MAX): the adaptive per-method IR engine and
  // contextual string classification.
  'adaptiveControlFlow',
  'stringClassification',
  'wholeJarEncryption',
  'remoteLicenseHardening',
  'licenseTelemetry',
  'nativeAot',
] as const;
export type ProtectionCapability = (typeof PROTECTION_CAPABILITIES)[number];

/**
 * Optional per-plan capability overrides. When a plan is present here, its
 * capability set REPLACES the code default — this is how platform owners edit the
 * ladder at runtime (persisted in platform_settings). Absent plans use the
 * built-in default.
 */
export type PlanCapabilityOverrides = Partial<Record<Plan, ProtectionCapability[]>>;

/** Zod schema for validating a stored/incoming overrides object. */
export const PlanCapabilityOverridesSchema = z.record(
  z.enum(PLANS),
  z.array(z.enum(PROTECTION_CAPABILITIES)),
) as z.ZodType<PlanCapabilityOverrides>;

/** Parse an untrusted overrides value, returning {} on anything invalid. */
export function parsePlanCapabilityOverrides(value: unknown): PlanCapabilityOverrides {
  const r = PlanCapabilityOverridesSchema.safeParse(value);
  return r.success ? r.data : {};
}

// FREE — string protection + fingerprint minimization. The latter is on EVERY plan
// by design: no customer, free or paid, should ship a build that reveals a protector
// (Bastion) was used. It is an anti-attribution baseline, not an upsell.
const FREE: ProtectionCapability[] = ['stringEncryption', 'fingerprintMinimization'];
// DEVELOPER — string + identifier renaming + basic shrinking/optimization.
const DEVELOPER: ProtectionCapability[] = [
  ...FREE,
  'removeSourceMetadata',
  'identifierRenaming',
  'shrinkCode',
  'optimize',
  'shrinkResources',
];
// PRO — adds control-flow, packaging, resource/asset encryption, integrity,
// diversification, and its signature insight: the BEFORE/AFTER protection report.
const PRO: ProtectionCapability[] = [
  ...DEVELOPER,
  'repackageClasses',
  'controlFlow',
  'encryptAssets',
  'obfuscateResourceNames',
  'integrity',
  'buildDiversification',
  'beforeAfterAnalysis',
  'licenseTelemetry',
];
// TEAM — adds virtualization + the advanced Minecraft IR engine, and its
// signature insight: the reference/reflection GRAPH + rename-risk report.
const TEAM: ProtectionCapability[] = [
  ...PRO,
  'virtualization',
  'minecraftAdvanced',
  'referenceGraphAnalysis',
  'remoteLicenseHardening',
];
// ENTERPRISE — application-mode "obfuscate everything" plus control-flow
// flattening. Whole-jar encryption remains unavailable on stock Bukkit/Paper.
const ENTERPRISE: ProtectionCapability[] = [
  ...TEAM,
  'aggressiveObfuscation',
  'controlFlowFlattening',
  'wholeJarEncryption',
];
// BASTION MAX — supreme tier: enterprise + the adaptive per-method IR engine and
// contextual string classification (exclusive to this tier).
const BASTION_MAX: ProtectionCapability[] = [
  ...ENTERPRISE,
  'adaptiveControlFlow',
  'stringClassification',
  'nativeAot',
];

export const PLAN_CAPABILITIES: Record<Plan, ReadonlySet<ProtectionCapability>> = {
  free: new Set(FREE),
  developer: new Set(DEVELOPER),
  pro: new Set(PRO),
  team: new Set(TEAM),
  enterprise: new Set(ENTERPRISE),
  bastion_max: new Set(BASTION_MAX),
};

/** The EFFECTIVE capability set for a plan: a runtime override if present, else the default. */
export function effectivePlanCapabilities(
  plan: Plan,
  overrides?: PlanCapabilityOverrides,
): ReadonlySet<ProtectionCapability> {
  const ov = overrides?.[plan];
  return ov ? new Set(ov) : PLAN_CAPABILITIES[plan];
}

export const planAllows = (
  plan: Plan,
  cap: ProtectionCapability,
  overrides?: PlanCapabilityOverrides,
): boolean => effectivePlanCapabilities(plan, overrides).has(cap);

export const capabilitiesForPlan = (
  plan: Plan,
  overrides?: PlanCapabilityOverrides,
): ProtectionCapability[] => [...effectivePlanCapabilities(plan, overrides)];

/**
 * Reduce a protection config to what a plan permits. Any capability the plan does
 * not include is forced OFF; the Minecraft advanced controlFlow engine falls back
 * to `existing`. Everything else (target, keepRules, targeting rules) is preserved.
 */
export function clampConfigToPlan(
  config: ProtectionConfig,
  plan: Plan,
  overrides?: PlanCapabilityOverrides,
): ProtectionConfig {
  const caps = effectivePlanCapabilities(plan, overrides);
  const on = (cap: ProtectionCapability): boolean => caps.has(cap);
  const mcAdvanced = on('minecraftAdvanced');
  const integrityOn = on('integrity');
  const adaptiveOn = on('adaptiveControlFlow');
  const stringClassOn = on('stringClassification');
  const fingerprintOn = on('fingerprintMinimization');

  // The adaptive control-flow engine is supreme-tier only. Lower advanced tiers
  // clamp a requested `adaptive` engine down to `advanced`; tiers without the
  // Minecraft advanced suite fall back to `existing`.
  const clampedEngine: ProtectionConfig['minecraft']['controlFlowEngine'] = !mcAdvanced
    ? 'existing'
    : config.minecraft.controlFlowEngine === 'adaptive' && !adaptiveOn
      ? 'advanced'
      : config.minecraft.controlFlowEngine;

  return {
    ...config,
    wholeJarEncryption: {
      ...config.wholeJarEncryption,
      enabled: config.wholeJarEncryption.enabled && on('wholeJarEncryption'),
    },
    remoteLicenseHardening: {
      ...config.remoteLicenseHardening,
      enabled: config.remoteLicenseHardening.enabled && on('remoteLicenseHardening'),
      telemetry: config.remoteLicenseHardening.telemetry && on('licenseTelemetry'),
    },
    nativeAot: {
      ...config.nativeAot,
      enabled: config.nativeAot.enabled && on('nativeAot'),
    },
    // Vendor/toolchain fingerprint minimization is a Team+ anti-attribution feature;
    // when the plan lacks it the whole suite is forced off (sub-flags only matter
    // when enabled). Metadata-preservation guards are left intact.
    artifactFingerprintMinimization: {
      ...config.artifactFingerprintMinimization,
      enabled: config.artifactFingerprintMinimization.enabled && fingerprintOn,
    },
    code: {
      ...config.code,
      identifierRenaming: config.code.identifierRenaming && on('identifierRenaming'),
      repackageClasses: config.code.repackageClasses && on('repackageClasses'),
      aggressiveObfuscation: config.code.aggressiveObfuscation && on('aggressiveObfuscation'),
      shrinkCode: config.code.shrinkCode && on('shrinkCode'),
      optimize: config.code.optimize && on('optimize'),
      controlFlowObfuscation: config.code.controlFlowObfuscation && on('controlFlow'),
      exceptionReturnObfuscation: config.code.exceptionReturnObfuscation && on('controlFlow'),
      controlFlowFlattening: config.code.controlFlowFlattening && on('controlFlowFlattening'),
      virtualization: config.code.virtualization && on('virtualization'),
      stringEncryption: config.code.stringEncryption && on('stringEncryption'),
      removeSourceMetadata: config.code.removeSourceMetadata && on('removeSourceMetadata'),
      buildDiversification: config.code.buildDiversification && on('buildDiversification'),
    },
    resources: {
      ...config.resources,
      shrinkResources: config.resources.shrinkResources && on('shrinkResources'),
      obfuscateResourceNames:
        config.resources.obfuscateResourceNames && on('obfuscateResourceNames'),
      encryptAssets: config.resources.encryptAssets && on('encryptAssets'),
    },
    integrity: {
      ...config.integrity,
      signatureVerification: config.integrity.signatureVerification && integrityOn,
      packageIdentityCheck: config.integrity.packageIdentityCheck && integrityOn,
      tamperDetection: config.integrity.tamperDetection && integrityOn,
      autoRecovery: {
        ...config.integrity.autoRecovery,
        enabled: config.integrity.autoRecovery.enabled && integrityOn,
      },
    },
    minecraft: {
      ...config.minecraft,
      controlFlowEngine: clampedEngine,
      renameEntryClasses: config.minecraft.renameEntryClasses && mcAdvanced,
      renameRollback: config.minecraft.renameRollback && mcAdvanced,
      // Keep the legacy resistance flag in the schema for saved-profile
      // compatibility, but never execute or expose that uncertain benchmark.
      beforeAfterAnalysis: config.minecraft.beforeAfterAnalysis && on('beforeAfterAnalysis'),
      referenceGraphAnalysis:
        config.minecraft.referenceGraphAnalysis && on('referenceGraphAnalysis'),
      resistanceBenchmark: false,
      // Contextual string classification is a Bastion MAX exclusive.
      stringClassification: config.minecraft.stringClassification && stringClassOn,
    },
  };
}

/**
 * The canonical protection config a plan grants for a target — the strongest
 * preset for that target, clamped to the plan. This is what a customer profile is
 * pinned to (they cannot hand-tune it); the plan is the single source of truth.
 */
export function canonicalPlanConfig(
  plan: Plan,
  target: ProtectionConfig['target'],
  overrides?: PlanCapabilityOverrides,
): ProtectionConfig {
  const base = target === 'minecraft' ? MINECRAFT_PRESETS.minecraft_maximum : PRESETS.maximum;
  return clampConfigToPlan({ ...base, target }, plan, overrides);
}

export interface PlanProtectionSummary {
  plan: Plan;
  capabilities: ProtectionCapability[];
  /** Human tagline for the plan's protection tier. */
  summary: string;
  /** The single headline feature that first appears at this tier. */
  signature: string;
  /** Why choose this tier — what it adds over the one below it. */
  reason: string;
  /** True when a runtime override is replacing the built-in default for this plan. */
  overridden: boolean;
  /** The built-in default capabilities (for comparison / reset). */
  defaults: ProtectionCapability[];
}

/**
 * Per-tier display info shown on the pricing/plans UI:
 *  - `signature` — the ONE headline feature that first unlocks at this tier, so
 *    every tier has a distinct identity rather than "more of the same".
 *  - `summary`   — the capability tagline.
 *  - `reason`    — why choose this tier (what it adds over the one below).
 */
export interface PlanTierInfo {
  signature: string;
  summary: string;
  reason: string;
}

export const PLAN_TIER_INFO: Record<Plan, PlanTierInfo> = {
  free: {
    signature: 'String encryption + anti-attribution',
    summary: 'String protection, plus fingerprint minimization included on every plan.',
    reason:
      'Free forever. Ship with your strings encrypted so casual snoopers cannot read your secrets straight out of the jar — and with fingerprint minimization on by default (included on every plan) so nobody can even tell a protector was used.',
  },
  developer: {
    signature: 'Identifier renaming',
    summary: 'String protection + identifier renaming + shrinking/optimization.',
    reason:
      'Renames your classes, methods and fields and strips debug metadata — your decompiled source stops being self-documenting.',
  },
  pro: {
    signature: 'Control-flow + signed security telemetry',
    summary:
      'Developer + control-flow, packaging, integrity, diversification, reporting, and opt-in signed security telemetry.',
    reason:
      'Adds control-flow and resource protection, integrity and per-build diversification, plus privacy-respecting signed tamper and integrity telemetry.',
  },
  team: {
    signature: 'Virtualization + reflection/reference-graph insight',
    summary:
      'Pro + code virtualization, advanced Minecraft IR, remote activation/revocation, and reference-graph insight.',
    reason:
      'Adds code virtualization, the advanced Minecraft IR engine, activation limits and signed remote revocation with offline grace.',
  },
  enterprise: {
    signature: 'Obfuscate-everything + control-flow flattening',
    summary: 'Team + application-mode protection and control-flow flattening.',
    reason:
      'Application-mode protection for whole studios, plus verified control-flow flattening for eligible methods.',
  },
  bastion_max: {
    signature: 'Adaptive per-method engine + contextual string intelligence',
    summary:
      'Everything in Enterprise + adaptive IR, string intelligence, and per-build native driver hardening.',
    reason:
      'The strongest protection tier adds per-build JNI drivers for eligible pure integer methods, with a Java fallback on other platforms.',
  },
};

/** Back-compat: the capability tagline per plan. */
const PLAN_SUMMARY: Record<Plan, string> = Object.fromEntries(
  (Object.entries(PLAN_TIER_INFO) as Array<[Plan, PlanTierInfo]>).map(([p, info]) => [
    p,
    info.summary,
  ]),
) as Record<Plan, string>;

export function planProtectionSummary(
  plan: Plan,
  overrides?: PlanCapabilityOverrides,
): PlanProtectionSummary {
  return {
    plan,
    capabilities: capabilitiesForPlan(plan, overrides),
    summary: PLAN_SUMMARY[plan],
    signature: PLAN_TIER_INFO[plan].signature,
    reason: PLAN_TIER_INFO[plan].reason,
    overridden: overrides?.[plan] !== undefined,
    defaults: [...PLAN_CAPABILITIES[plan]],
  };
}
