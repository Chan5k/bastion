import { describe, expect, it } from 'vitest';
import { MINECRAFT_PRESETS, ProtectionConfig, vmModeForConfig } from './protection.js';
import { clampConfigToPlan } from './plan-protection.js';

describe('Polymorphic VM mode', () => {
  it('preserves the old preset behavior for saved profiles without vmMode', () => {
    expect(vmModeForConfig(ProtectionConfig.parse({ preset: 'maximum' }))).toBe('aggressive');
    expect(vmModeForConfig(ProtectionConfig.parse({ preset: 'strong' }))).toBe('balanced');
  });

  it('accepts a validated explicit mode independently of the preset', () => {
    const config = ProtectionConfig.parse({ preset: 'maximum', code: {
      virtualization: true, vmMode: 'conservative',
    } });
    expect(vmModeForConfig(config)).toBe('conservative');
    expect(() => ProtectionConfig.parse({ code: { vmMode: 'unsafe' } })).toThrow();
  });

  it('sets distinct modes in the Minecraft presets', () => {
    expect(vmModeForConfig(MINECRAFT_PRESETS.minecraft_advanced)).toBe('balanced');
    expect(vmModeForConfig(MINECRAFT_PRESETS.minecraft_maximum)).toBe('aggressive');
  });

  it('preserves a selected mode when the plan permits virtualization', () => {
    const config = ProtectionConfig.parse({
      ...MINECRAFT_PRESETS.minecraft_maximum,
      code: { ...MINECRAFT_PRESETS.minecraft_maximum.code, vmMode: 'conservative' },
    });
    expect(vmModeForConfig(clampConfigToPlan(config, 'team'))).toBe('conservative');
    expect(clampConfigToPlan(config, 'pro').code.virtualization).toBe(false);
  });
});
