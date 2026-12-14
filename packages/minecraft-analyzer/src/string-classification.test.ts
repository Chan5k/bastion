import { describe, it, expect } from 'vitest';
import {
  classifyString,
  classifyPluginStrings,
  sensitivityOf,
  isCompatibilitySensitive,
  type StringContext,
} from './string-classification.js';

const reflectionCtx: StringContext = { calledMethodNames: new Set(['forName']) };
const commandCtx: StringContext = { calledMethodNames: new Set(['getCommand']) };
const resourceCtx: StringContext = { calledMethodNames: new Set(['getResourceAsStream']) };

describe('classifyString', () => {
  it('recognises cryptographic transform specs and digest names', () => {
    expect(classifyString('AES/CBC/PKCS5Padding')).toBe('CRYPTOGRAPHIC');
    expect(classifyString('SHA-256')).toBe('CRYPTOGRAPHIC');
    expect(classifyString('HmacSHA256')).toBe('CRYPTOGRAPHIC');
  });

  it('recognises licensing material', () => {
    expect(classifyString('license.key')).toBe('LICENSE');
    expect(classifyString('LIC-ABCD1234')).toBe('LICENSE');
  });

  it('recognises network endpoints', () => {
    expect(classifyString('https://api.example.com/verify')).toBe('NETWORK');
    expect(classifyString('jdbc:mysql://localhost:3306/db')).toBe('NETWORK');
    expect(classifyString('192.168.0.1:25565')).toBe('NETWORK');
  });

  it('recognises reflection targets by call context', () => {
    expect(classifyString('com.example.Secret', reflectionCtx)).toBe('REFLECTION');
    expect(classifyString('handleLogin', reflectionCtx)).toBe('REFLECTION');
    // Without reflection context, an FQCN is a plain class name reference.
    expect(classifyString('com.example.Secret')).toBe('CLASS_NAME');
  });

  it('recognises command tokens by call context', () => {
    expect(classifyString('teleport', commandCtx)).toBe('COMMAND');
  });

  it('recognises Minecraft metadata / API packages and permission nodes', () => {
    expect(classifyString('org.bukkit.event.player.PlayerJoinEvent')).toBe('MINECRAFT_METADATA');
    expect(classifyString('myplugin.command.use')).toBe('MINECRAFT_METADATA');
  });

  it('recognises resource paths', () => {
    expect(classifyString('config.yml')).toBe('RESOURCE_PATH');
    expect(classifyString('data/levels.json', resourceCtx)).toBe('RESOURCE_PATH');
  });

  it('falls back to NORMAL for readable text and UNKNOWN otherwise', () => {
    expect(classifyString('Welcome to the server!')).toBe('NORMAL');
    expect(classifyString('§7[Plugin]')).toBe('NORMAL');
  });
});

describe('sensitivityOf / isCompatibilitySensitive', () => {
  it('ranks high-value contexts as HIGH', () => {
    expect(sensitivityOf('CRYPTOGRAPHIC')).toBe('HIGH');
    expect(sensitivityOf('REFLECTION')).toBe('HIGH');
    expect(sensitivityOf('NETWORK')).toBe('HIGH');
  });
  it('flags Minecraft metadata as compatibility-sensitive and low benefit', () => {
    expect(sensitivityOf('MINECRAFT_METADATA')).toBe('LOW');
    expect(isCompatibilitySensitive('MINECRAFT_METADATA')).toBe(true);
    expect(isCompatibilitySensitive('CRYPTOGRAPHIC')).toBe(false);
  });
});

describe('classifyPluginStrings (summary)', () => {
  it('returns zeroed summary for no classes', () => {
    const s = classifyPluginStrings([]);
    expect(s.totalStrings).toBe(0);
    expect(s.bySensitivity).toEqual({ HIGH: 0, MEDIUM: 0, LOW: 0 });
    expect(s.samples).toEqual([]);
  });
});
