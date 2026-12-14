import { describe, expect, it } from 'vitest';
import { MINECRAFT_PRESETS, ProtectionConfig } from '@bastion/shared';
import { composeKeepRules } from './keeprules.js';

describe('debug metadata policy', () => {
  it('preserves the legacy boolean when the new option is absent', () => {
    const config = ProtectionConfig.parse({ code: { removeSourceMetadata: false } });
    expect(composeKeepRules(config).text).toContain('LocalVariableTable,LocalVariableTypeTable,MethodParameters');
  });

  it('keeps line numbers in minimal mode and strips them in maximum', () => {
    const minimal = composeKeepRules(MINECRAFT_PRESETS.minecraft_advanced).text;
    const maximum = composeKeepRules(MINECRAFT_PRESETS.minecraft_maximum).text;
    expect(minimal).toContain('SourceFile,LineNumberTable');
    expect(maximum).not.toContain('SourceFile,LineNumberTable');
  });
});
