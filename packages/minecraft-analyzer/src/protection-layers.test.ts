import { describe, expect, it } from 'vitest';
import { scanPluginResources } from './resource-scanner.js';
import { planPluginIntegrity } from './integrity-planner.js';
import { generateBuildSeed, planBuildDiversification } from './diversification.js';
import { buildProtectionPlan } from './protection-planner.js';
import type { JarEntry, PluginDescriptor } from './types.js';

describe('Minecraft Protection Layers & Planner', () => {
  const descriptor: PluginDescriptor = {
    source: 'plugin.yml',
    paperPlugin: false,
    name: 'SamplePlugin',
    version: '1.0.0',
    main: 'com.example.SamplePlugin',
    bootstrapper: null,
    loader: null,
    apiVersion: '1.20',
    authors: ['TestAuthor'],
    description: 'Test plugin',
    commands: ['samplecmd'],
    permissions: ['sample.admin'],
    depend: [],
    softDepend: [],
    loadBefore: [],
    libraries: [],
  };

  // Mock classfile data containing references
  const mainClassBytes = Buffer.from(
    '\xca\xfe\xba\xbe\x00\x00\x00\x3d\x00\x10' +
      '\x01\x00\x18com/example/SamplePlugin\x01\x00\x10assets/data.json\x01\x00\x0fmessages_en.yml\x01\x00\x0bconfig.yml\x01\x00\x0bgetResource\x07\x00\x01',
    'latin1',
  );

  const mockEntries: JarEntry[] = [
    { path: 'com/example/SamplePlugin.class', data: mainClassBytes },
    { path: 'plugin.yml', data: Buffer.from('name: SamplePlugin\nmain: com.example.SamplePlugin\n') },
    { path: 'config.yml', data: Buffer.from('enabled: true\n') },
    { path: 'messages_en.yml', data: Buffer.from('hello: "world"\n') },
    { path: 'assets/data.json', data: Buffer.from('{"key": "value"}') },
    { path: 'lang/fr.json', data: Buffer.from('{"key": "valeur"}') },
    { path: 'Thumbs.db', data: Buffer.from('junk') },
    { path: '.gitkeep', data: Buffer.from('') },
  ];

  it('correctly classifies resources into SAFE_TO_REMOVE, REQUIRED, and FRAMEWORK_METADATA', () => {
    const { shrinking, encryption } = scanPluginResources(mockEntries, descriptor, { shrinkResources: true });

    expect(shrinking.resourcesAnalyzed).toBe(7);
    expect(shrinking.safeToRemove).toBe(2); // Thumbs.db, .gitkeep
    expect(shrinking.removed).toBe(2);

    // Framework metadata must be retained and not encrypted
    const pluginYmlShrink = shrinking.dispositions.find((d) => d.path === 'plugin.yml');
    expect(pluginYmlShrink?.classification).toBe('FRAMEWORK_METADATA');
    expect(pluginYmlShrink?.action).toBe('retain');

    const configYmlShrink = shrinking.dispositions.find((d) => d.path === 'config.yml');
    expect(configYmlShrink?.classification).toBe('FRAMEWORK_METADATA');
    expect(configYmlShrink?.action).toBe('retain');

    // Referenced asset should be encryptable
    const dataJsonEnc = encryption.dispositions.find((d) => d.path === 'assets/data.json');
    expect(dataJsonEnc?.action).toBe('encrypt');

    // Config.yml should NOT be encrypted
    const configYmlEnc = encryption.dispositions.find((d) => d.path === 'config.yml');
    expect(configYmlEnc?.action).toBe('skip');
  });

  it('plans integrity protection for critical plugin classes', () => {
    const integrity = planPluginIntegrity(mockEntries, descriptor);
    expect(integrity.algorithm).toBe('SHA-256');
    expect(integrity.signatureType).toBe('Ed25519');
    expect(integrity.protectedComponents).toContain('com/example/SamplePlugin.class');
    expect(integrity.protectedComponents).toContain('bastion/BastionLicensing.class');
    expect(integrity.protectedComponents).toContain('bastion/BastionVM.class');
  });

  it('generates unique build seeds and plans diversification without breaking contracts', () => {
    const seed1 = generateBuildSeed();
    const seed2 = generateBuildSeed();
    expect(seed1).toMatch(/^BAS-[0-9A-F]{12}$/);
    expect(seed2).toMatch(/^BAS-[0-9A-F]{12}$/);
    expect(seed1).not.toBe(seed2);

    const divPlan = planBuildDiversification(mockEntries, descriptor, { seed: seed1 });
    expect(divPlan.seed).toBe(seed1);
    expect(divPlan.vmDiversified).toBe(true);
    expect(divPlan.dictionaryDiversified).toBe(true);
  });

  it('builds a unified master ProtectionPlan with layer statuses and fallback strategies', () => {
    const { shrinking, encryption } = scanPluginResources(mockEntries, descriptor);
    const integrity = planPluginIntegrity(mockEntries, descriptor);
    const divPlan = planBuildDiversification(mockEntries, descriptor);

    const plan = buildProtectionPlan({
      entries: mockEntries,
      descriptor,
      resourceShrinking: shrinking,
      resourceEncryption: encryption,
      integrityPlan: integrity,
      diversificationPlan: divPlan,
      options: {
        shrinkResources: true,
        encryptAssets: true,
        integrityProtection: true,
        buildDiversification: true,
      },
    });

    expect(plan.planId).toMatch(/^PLAN-[0-9A-F]{12}$/);
    expect(plan.layers.resourceShrinking.eligible).toBe(true);
    expect(plan.layers.resourceShrinking.selected).toBe(true);
    expect(plan.layers.resourceShrinking.fallbackStrategy).toBeDefined();

    expect(plan.layers.resourceEncryption.eligible).toBe(true);
    expect(plan.layers.resourceEncryption.fallbackStrategy).toBeDefined();

    expect(plan.layers.integrity.eligible).toBe(true);
    expect(plan.layers.diversification.eligible).toBe(true);
  });
});
