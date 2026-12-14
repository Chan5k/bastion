import { describe, expect, it } from 'vitest';
import { normalizeMinecraftVersion } from './server-provisioner.js';

describe('Server Provisioner', () => {
  it('normalizes Minecraft and API version strings correctly', () => {
    expect(normalizeMinecraftVersion('1.21')).toBe('1.21');
    expect(normalizeMinecraftVersion('v1.20.4')).toBe('1.20.4');
    expect(normalizeMinecraftVersion('1.21.4')).toBe('1.21.4');
    expect(normalizeMinecraftVersion(null)).toBe('1.21.4');
    expect(normalizeMinecraftVersion(undefined)).toBe('1.21.4');
    expect(normalizeMinecraftVersion('')).toBe('1.21.4');
  });
});
