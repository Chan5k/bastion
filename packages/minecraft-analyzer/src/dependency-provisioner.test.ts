import { describe, expect, it, vi } from 'vitest';
import { existsSync, rmSync, mkdtempSync, createWriteStream } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import archiver from 'archiver';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  buildMockPluginClassBytes,
  generateMockPluginJar,
  provisionPluginDependencies,
  resolvePluginDependency,
  findLocalPluginDependency,
} from './dependency-provisioner.js';
import { detectMissingDependencies } from './load-test.js';

async function localFixture(path: string, name: string) {
  await new Promise<void>((ok, fail) => {
    const output = createWriteStream(path), archive = archiver('zip');
    output.on('close', ok); output.on('error', fail); archive.on('error', fail);
    archive.pipe(output);
    archive.append(`name: ${name}\nversion: 1.0\nmain: fixture.Entry\n`, { name: 'plugin.yml' });
    archive.append(buildMockPluginClassBytes('fixture/Entry'), { name: 'fixture/Entry.class' });
    void archive.finalize();
  });
}

describe('dependency provisioner', () => {
  it('uses a manually supplied versioned JAR by descriptor name without contacting a registry', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'manual-dependency-'));
    const network = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('Network must not be used'));
    try {
      const jar = join(dir, 'downloaded-provider-7.8.9.jar');
      await localFixture(jar, 'PrivateProvider');
      expect(await resolvePluginDependency('privateprovider', { localPluginDir: dir, allowSyntheticMocks: false })).toBe(jar);
      expect(await findLocalPluginDependency('OtherOptionalPlugin', { localPluginDir: dir })).toBeUndefined();
      expect(network).not.toHaveBeenCalled();
      await localFixture(join(dir, 'another-version.jar'), 'PrivateProvider');
      await expect(findLocalPluginDependency('PrivateProvider', { localPluginDir: dir })).rejects.toThrow('Multiple local JARs');
    } finally { network.mockRestore(); rmSync(dir, { recursive: true, force: true }); }
  });

  it('rejects corrupt local archives and cached synthetic plugins during real validation', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'manual-dependency-invalid-'));
    try {
      const local = join(dir, 'local'), cache = join(dir, 'cache');
      await mkdir(local); await mkdir(cache);
      await writeFile(join(local, 'broken.jar'), 'not a ZIP archive');
      await expect(findLocalPluginDependency('PrivateProvider', { localPluginDir: local })).rejects.toThrow();
      await generateMockPluginJar('PrivateProvider', join(cache, 'PrivateProvider.jar'));
      await expect(resolvePluginDependency('PrivateProvider', { cacheDir: cache, localPluginDir: cache,
        allowSyntheticMocks: false })).rejects.toThrow('synthetic mock');
      await expect(resolvePluginDependency('PrivateProvider', { cacheDir: cache, localPluginDir: join(dir, 'empty'),
        allowSyntheticMocks: false })).rejects.toThrow();
      await mkdir(join(dir, 'empty'));
      await expect(resolvePluginDependency('PrivateProvider', { cacheDir: cache, localPluginDir: join(dir, 'empty'),
        allowSyntheticMocks: false })).rejects.toThrow('invalid or synthetic');
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it('synthesizes valid Java bytecode with correct magic header and major version', () => {
    const bytes = buildMockPluginClassBytes('org/bastion/mock/VaultMockPlugin');
    expect(bytes).toBeDefined();
    expect(bytes.length).toBeGreaterThan(50);
    // Magic: 0xCAFEBABE
    expect(bytes.readUInt32BE(0)).toBe(0xcafebabe);
    // Major version 52 (Java 8)
    expect(bytes.readUInt16BE(6)).toBe(52);
  });

  it('generates a synthetic mock plugin jar on the fly', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'mock-test-'));
    const jarPath = join(tempDir, 'Vault.jar');

    try {
      const result = await generateMockPluginJar('Vault', jarPath);
      expect(result).toBe(jarPath);
      expect(existsSync(jarPath)).toBe(true);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('provisions a list of plugin dependencies to cache', async () => {
    const tempCache = mkdtempSync(join(tmpdir(), 'dep-cache-'));

    try {
      const jars = await provisionPluginDependencies(['CustomEconomy', 'CustomCore'], {
        cacheDir: tempCache,
        downloadTimeoutMs: 1000,
      });

      expect(jars.length).toBe(2);
      expect(existsSync(jars[0]!)).toBe(true);
      expect(existsSync(jars[1]!)).toBe(true);
    } finally {
      rmSync(tempCache, { recursive: true, force: true });
    }
  });

  it('fails closed when synthetic dependencies are disabled', async () => {
    const tempCache = mkdtempSync(join(tmpdir(), 'dep-cache-strict-'));
    try {
      await expect(
        resolvePluginDependency('DefinitelyMissingBastionDependency', {
          cacheDir: tempCache,
          downloadTimeoutMs: 1,
          allowSyntheticMocks: false,
        }),
      ).rejects.toThrow('Unable to resolve a real artifact');
      expect(existsSync(join(tempCache, 'DefinitelyMissingBastionDependency.jar'))).toBe(false);
    } finally {
      rmSync(tempCache, { recursive: true, force: true });
    }
  });

  it('detects missing dependencies from various Paper / Spigot server error logs', () => {
    const log1 = `[ERROR]: Could not load 'plugins/MyPlugin.jar' in folder 'plugins'
org.bukkit.plugin.UnknownDependencyException: Unknown dependency Vault. Please download and install Vault to run this plugin.`;
    expect(detectMissingDependencies(log1)).toContain('Vault');

    const log2 = `[ERROR]: [Server] Missing required depend: [ProtocolLib, PlaceholderAPI]`;
    const deps2 = detectMissingDependencies(log2);
    expect(deps2).toContain('ProtocolLib');
    expect(deps2).toContain('PlaceholderAPI');

    const log3 = `[ERROR]: org.bukkit.plugin.UnknownDependencyException: LuckPerms`;
    expect(detectMissingDependencies(log3)).toContain('LuckPerms');
  });
});
