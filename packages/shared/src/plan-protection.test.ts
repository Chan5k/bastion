import { describe, expect, it } from 'vitest';
import { MINECRAFT_PRESETS, PRESETS } from './protection.js';
import { PLAN_LIMITS, PLANS } from './billing.js';
import {
  canonicalPlanConfig,
  clampConfigToPlan,
  effectivePlanCapabilities,
  parsePlanCapabilityOverrides,
  planAllows,
  type PlanCapabilityOverrides,
} from './plan-protection.js';

describe('maximum presets include repackage + application mode', () => {
  it('android maximum turns on repackageClasses and aggressiveObfuscation', () => {
    expect(PRESETS.maximum.code.repackageClasses).toBe(true);
    expect(PRESETS.maximum.code.aggressiveObfuscation).toBe(true);
  });
  it('minecraft maximum turns on repackageClasses and aggressiveObfuscation', () => {
    expect(MINECRAFT_PRESETS.minecraft_maximum.code.repackageClasses).toBe(true);
    expect(MINECRAFT_PRESETS.minecraft_maximum.code.aggressiveObfuscation).toBe(true);
  });
  it('keeps experimental flow exception-return disabled by default', () => {
    expect(PRESETS.maximum.code.exceptionReturnObfuscation).toBe(false);
    expect(MINECRAFT_PRESETS.minecraft_maximum.code.exceptionReturnObfuscation).toBe(false);
  });
});

describe('Bastion MAX is the supreme tier', () => {
  it('is the last (highest-rank) plan', () => {
    expect(PLANS[PLANS.length - 1]).toBe('bastion_max');
  });
  it('meets or exceeds every enterprise limit', () => {
    const ent = PLAN_LIMITS.enterprise;
    const max = PLAN_LIMITS.bastion_max;
    for (const k of Object.keys(ent) as Array<keyof typeof ent>) {
      if (typeof ent[k] === 'number') {
        expect(max[k] as number).toBeGreaterThanOrEqual(ent[k] as number);
      }
    }
    // ...and is strictly larger on the headroom-defining limits.
    expect(max.maxArtifactBytes).toBeGreaterThan(ent.maxArtifactBytes);
    expect(max.apiRequestsPerMinute).toBeGreaterThan(ent.apiRequestsPerMinute);
  });
});

describe('clampConfigToPlan', () => {
  it('gates flow exception-return with the control-flow capability', () => {
    const requested = {
      ...MINECRAFT_PRESETS.minecraft_maximum,
      code: {
        ...MINECRAFT_PRESETS.minecraft_maximum.code,
        exceptionReturnObfuscation: true,
      },
    };
    expect(clampConfigToPlan(requested, 'developer').code.exceptionReturnObfuscation).toBe(false);
    expect(clampConfigToPlan(requested, 'pro').code.exceptionReturnObfuscation).toBe(true);
  });
  it('FREE keeps only string protection + the fingerprint-minimization baseline', () => {
    const clamped = clampConfigToPlan(MINECRAFT_PRESETS.minecraft_maximum, 'free');
    expect(clamped.code.stringEncryption).toBe(true);
    // Fingerprint minimization is an anti-attribution baseline on every plan:
    expect(clamped.artifactFingerprintMinimization.enabled).toBe(true);
    // Everything else is off:
    expect(clamped.code.identifierRenaming).toBe(false);
    expect(clamped.code.repackageClasses).toBe(false);
    expect(clamped.code.aggressiveObfuscation).toBe(false);
    expect(clamped.code.controlFlowObfuscation).toBe(false);
    expect(clamped.code.virtualization).toBe(false);
    expect(clamped.code.buildDiversification).toBe(false);
    expect(clamped.resources.shrinkResources).toBe(false);
    expect(clamped.resources.encryptAssets).toBe(false);
    expect(clamped.integrity.signatureVerification).toBe(false);
    expect(clamped.integrity.tamperDetection).toBe(false);
    expect(clamped.minecraft.controlFlowEngine).toBe('existing');
  });

  it('DEVELOPER adds identifier renaming + shrink/optimize but not virtualization/controlflow', () => {
    const c = clampConfigToPlan(MINECRAFT_PRESETS.minecraft_maximum, 'developer');
    expect(c.code.identifierRenaming).toBe(true);
    expect(c.code.shrinkCode).toBe(true);
    expect(c.code.optimize).toBe(true);
    expect(c.resources.shrinkResources).toBe(true);
    expect(c.code.controlFlowObfuscation).toBe(false);
    expect(c.code.virtualization).toBe(false);
    expect(c.resources.encryptAssets).toBe(false);
    expect(c.integrity.tamperDetection).toBe(false);
  });

  it('PRO adds control-flow, encryption, integrity, but not virtualization', () => {
    const c = clampConfigToPlan(MINECRAFT_PRESETS.minecraft_maximum, 'pro');
    expect(c.code.controlFlowObfuscation).toBe(true);
    expect(c.code.repackageClasses).toBe(true);
    expect(c.resources.encryptAssets).toBe(true);
    expect(c.integrity.tamperDetection).toBe(true);
    expect(c.code.buildDiversification).toBe(true);
    expect(c.code.virtualization).toBe(false);
    expect(c.minecraft.controlFlowEngine).toBe('existing'); // minecraftAdvanced is team+
  });

  it('TEAM adds virtualization + advanced Minecraft IR, but clamps adaptive engine down to advanced', () => {
    const src = {
      ...MINECRAFT_PRESETS.minecraft_maximum,
      minecraft: {
        ...MINECRAFT_PRESETS.minecraft_maximum.minecraft,
        controlFlowEngine: 'adaptive' as const,
        stringClassification: true,
      },
    };
    const c = clampConfigToPlan(src, 'team');
    expect(c.code.virtualization).toBe(true);
    // The adaptive engine + string classification are Bastion MAX exclusives.
    expect(c.minecraft.controlFlowEngine).toBe('advanced');
    expect(c.minecraft.stringClassification).toBe(false);
    expect(c.code.aggressiveObfuscation).toBe(false); // enterprise-only
  });

  it('fingerprintMinimization is an anti-attribution baseline: on EVERY plan (incl. free)', () => {
    const src = {
      ...MINECRAFT_PRESETS.minecraft_maximum,
      artifactFingerprintMinimization: {
        ...MINECRAFT_PRESETS.minecraft_maximum.artifactFingerprintMinimization,
        enabled: true,
      },
    };
    for (const plan of ['free', 'developer', 'pro', 'team', 'enterprise', 'bastion_max'] as const) {
      expect(clampConfigToPlan(src, plan).artifactFingerprintMinimization.enabled).toBe(true);
    }
    // ...and it is ON BY DEFAULT (schema default), so a fresh maximum preset already has it.
    expect(MINECRAFT_PRESETS.minecraft_maximum.artifactFingerprintMinimization.enabled).toBe(true);
  });

  it('ENTERPRISE preserves the full maximum preset but still clamps the supreme-tier extras', () => {
    const src = {
      ...MINECRAFT_PRESETS.minecraft_maximum,
      minecraft: {
        ...MINECRAFT_PRESETS.minecraft_maximum.minecraft,
        controlFlowEngine: 'adaptive' as const,
        stringClassification: true,
      },
    };
    const c = clampConfigToPlan(src, 'enterprise');
    expect(c.code.aggressiveObfuscation).toBe(true);
    expect(c.code.repackageClasses).toBe(true);
    expect(c.code.virtualization).toBe(true);
    expect(c.code.controlFlowObfuscation).toBe(true);
    expect(c.integrity.tamperDetection).toBe(true);
    // Enterprise is not the supreme tier: adaptive → advanced, classification off.
    expect(c.minecraft.controlFlowEngine).toBe('advanced');
    expect(c.minecraft.stringClassification).toBe(false);
  });

  it('clamps supported analysis reports and always disables the legacy resistance benchmark', () => {
    // A source config that requests every analysis report + advanced engine.
    const src = {
      ...MINECRAFT_PRESETS.minecraft_maximum,
      minecraft: {
        ...MINECRAFT_PRESETS.minecraft_maximum.minecraft,
        beforeAfterAnalysis: true,
        referenceGraphAnalysis: true,
        resistanceBenchmark: true,
      },
    };
    const pro = clampConfigToPlan(src, 'pro').minecraft;
    expect(pro.beforeAfterAnalysis).toBe(true);
    expect(pro.referenceGraphAnalysis).toBe(false);
    expect(pro.resistanceBenchmark).toBe(false);

    const team = clampConfigToPlan(src, 'team').minecraft;
    expect(team.beforeAfterAnalysis).toBe(true); // inherited
    expect(team.referenceGraphAnalysis).toBe(true);
    expect(team.resistanceBenchmark).toBe(false);

    const ent = clampConfigToPlan(src, 'enterprise').minecraft;
    expect(ent.beforeAfterAnalysis).toBe(true);
    expect(ent.referenceGraphAnalysis).toBe(true);
    expect(ent.resistanceBenchmark).toBe(false);

    // Developer gets none of the analysis reports.
    const dev = clampConfigToPlan(src, 'developer').minecraft;
    expect(dev.beforeAfterAnalysis).toBe(false);
    expect(dev.referenceGraphAnalysis).toBe(false);
    expect(dev.resistanceBenchmark).toBe(false);
  });

  it('BASTION MAX is the only tier that unlocks the adaptive engine + string classification', () => {
    const src = {
      ...MINECRAFT_PRESETS.minecraft_maximum,
      minecraft: {
        ...MINECRAFT_PRESETS.minecraft_maximum.minecraft,
        controlFlowEngine: 'adaptive' as const,
        stringClassification: true,
      },
    };
    const c = clampConfigToPlan(src, 'bastion_max');
    expect(c.minecraft.controlFlowEngine).toBe('adaptive');
    expect(c.minecraft.stringClassification).toBe(true);
    // ...and it keeps everything enterprise has.
    expect(c.code.aggressiveObfuscation).toBe(true);
    expect(c.code.virtualization).toBe(true);
  });

  it('never turns a capability ON that the source config had OFF', () => {
    // Source with only stringEncryption on; enterprise plan must not enable others.
    const base = clampConfigToPlan(MINECRAFT_PRESETS.minecraft_maximum, 'free');
    const c = clampConfigToPlan(base, 'enterprise');
    expect(c.code.virtualization).toBe(false);
    expect(c.code.identifierRenaming).toBe(false);
    expect(c.code.stringEncryption).toBe(true);
  });
});

describe('canonicalPlanConfig + planAllows', () => {
  it('free minecraft canonical config is string-only', () => {
    const c = canonicalPlanConfig('free', 'minecraft');
    expect(c.target).toBe('minecraft');
    expect(c.code.stringEncryption).toBe(true);
    expect(c.code.identifierRenaming).toBe(false);
    expect(c.code.virtualization).toBe(false);
  });
  it('runtime overrides replace the default capability set for a plan', () => {
    const overrides = {
      free: ['stringEncryption', 'identifierRenaming'],
    } as PlanCapabilityOverrides;
    // free now allows identifier renaming...
    expect(planAllows('free', 'identifierRenaming', overrides)).toBe(true);
    // ...but still not virtualization (not in the override).
    expect(planAllows('free', 'virtualization', overrides)).toBe(false);
    // Other plans are untouched by a free-only override.
    expect(planAllows('developer', 'identifierRenaming', overrides)).toBe(true);
    expect([...effectivePlanCapabilities('free', overrides)].sort()).toEqual([
      'identifierRenaming',
      'stringEncryption',
    ]);

    const c = clampConfigToPlan(MINECRAFT_PRESETS.minecraft_maximum, 'free', overrides);
    expect(c.code.stringEncryption).toBe(true);
    expect(c.code.identifierRenaming).toBe(true);
    expect(c.code.virtualization).toBe(false);

    const canon = canonicalPlanConfig('free', 'minecraft', overrides);
    expect(canon.code.identifierRenaming).toBe(true);
  });

  it('parsePlanCapabilityOverrides rejects invalid input', () => {
    expect(parsePlanCapabilityOverrides({ free: ['stringEncryption'] })).toEqual({
      free: ['stringEncryption'],
    });
    expect(parsePlanCapabilityOverrides({ bogusPlan: ['x'] })).toEqual({});
    expect(parsePlanCapabilityOverrides({ free: ['notACapability'] })).toEqual({});
    expect(parsePlanCapabilityOverrides('garbage')).toEqual({});
    expect(parsePlanCapabilityOverrides(null)).toEqual({});
  });

  it('capability gating matches the plan ladder', () => {
    expect(planAllows('free', 'stringEncryption')).toBe(true);
    expect(planAllows('free', 'identifierRenaming')).toBe(false);
    expect(planAllows('developer', 'identifierRenaming')).toBe(true);
    expect(planAllows('developer', 'virtualization')).toBe(false);
    expect(planAllows('team', 'virtualization')).toBe(true);
    expect(planAllows('team', 'aggressiveObfuscation')).toBe(false);
    expect(planAllows('enterprise', 'aggressiveObfuscation')).toBe(true);
    // Supported analysis/insight deliverables are laddered by tier.
    expect(planAllows('developer', 'beforeAfterAnalysis')).toBe(false);
    expect(planAllows('pro', 'beforeAfterAnalysis')).toBe(true);
    expect(planAllows('pro', 'referenceGraphAnalysis')).toBe(false);
    expect(planAllows('team', 'referenceGraphAnalysis')).toBe(true);
    expect(planAllows('team', 'resistanceBenchmark')).toBe(false);
    expect(planAllows('enterprise', 'resistanceBenchmark')).toBe(false);
    // Supreme-tier exclusives.
    expect(planAllows('enterprise', 'adaptiveControlFlow')).toBe(false);
    expect(planAllows('enterprise', 'stringClassification')).toBe(false);
    expect(planAllows('bastion_max', 'adaptiveControlFlow')).toBe(true);
    expect(planAllows('bastion_max', 'stringClassification')).toBe(true);
    expect(planAllows('bastion_max', 'aggressiveObfuscation')).toBe(true);
    // Control-flow flattening is a top-tier (Enterprise+) capability.
    expect(planAllows('team', 'controlFlowFlattening')).toBe(false);
    expect(planAllows('enterprise', 'controlFlowFlattening')).toBe(true);
    expect(planAllows('bastion_max', 'controlFlowFlattening')).toBe(true);
  });

  it('control-flow flattening clamps to Enterprise+ and stays off by default', () => {
    // Presets never enable flattening — default behavior is unchanged.
    expect(MINECRAFT_PRESETS.minecraft_maximum.code.controlFlowFlattening).toBe(false);
    const src = {
      ...MINECRAFT_PRESETS.minecraft_maximum,
      code: { ...MINECRAFT_PRESETS.minecraft_maximum.code, controlFlowFlattening: true },
    };
    expect(clampConfigToPlan(src, 'pro').code.controlFlowFlattening).toBe(false);
    expect(clampConfigToPlan(src, 'team').code.controlFlowFlattening).toBe(false);
    expect(clampConfigToPlan(src, 'enterprise').code.controlFlowFlattening).toBe(true);
    expect(clampConfigToPlan(src, 'bastion_max').code.controlFlowFlattening).toBe(true);
  });

  it('clamps Tier-3 hardening to its authoritative plan boundary', () => {
    const base = MINECRAFT_PRESETS.minecraft_maximum;
    const src = {
      ...base,
      wholeJarEncryption: { enabled: true, mode: 'self_contained' as const },
      remoteLicenseHardening: { enabled: true, telemetry: true },
      nativeAot: { enabled: true, sensitiveMethods: ['example/Secret#mix(II)I'], nativeOnly: true },
    };
    expect(clampConfigToPlan(src, 'developer').remoteLicenseHardening.enabled).toBe(false);
    expect(clampConfigToPlan(src, 'team').remoteLicenseHardening.enabled).toBe(true);
    expect(clampConfigToPlan(src, 'pro').remoteLicenseHardening.telemetry).toBe(true);
    expect(clampConfigToPlan(src, 'team').wholeJarEncryption.enabled).toBe(false);
    expect(clampConfigToPlan(src, 'enterprise').wholeJarEncryption.enabled).toBe(true);
    expect(clampConfigToPlan(src, 'enterprise').nativeAot.enabled).toBe(false);
    expect(clampConfigToPlan(src, 'bastion_max').nativeAot.enabled).toBe(true);
  });

  it('keeps auto-recovery opt-in and removes it when integrity is not entitled', () => {
    expect(MINECRAFT_PRESETS.minecraft_safe.integrity.autoRecovery.enabled).toBe(false);
    const src = {
      ...MINECRAFT_PRESETS.minecraft_safe,
      integrity: { ...MINECRAFT_PRESETS.minecraft_safe.integrity,
        autoRecovery: { enabled: true, cooldownSeconds: 300, maxPerDay: 3 } },
    };
    expect(clampConfigToPlan(src, 'free').integrity.autoRecovery.enabled).toBe(false);
    expect(clampConfigToPlan(src, 'pro').integrity.autoRecovery.enabled).toBe(true);
  });
});
