import { describe, it, expect } from 'vitest';
import { buildReferenceGraph, parseServiceProviderFiles } from './reference-graph.js';
import { buildMockPluginClassBytes } from './dependency-provisioner.js';
import type { JarEntry, PluginDescriptor } from './types.js';

function descriptor(main: string, extra?: Partial<PluginDescriptor>): PluginDescriptor {
  return {
    source: 'plugin.yml',
    paperPlugin: false,
    name: 'Test',
    version: '1.0',
    main,
    bootstrapper: null,
    loader: null,
    apiVersion: '1.21',
    authors: [],
    description: null,
    commands: [],
    permissions: [],
    depend: [],
    softDepend: [],
    loadBefore: [],
    libraries: [],
    ...extra,
  };
}

describe('parseServiceProviderFiles', () => {
  it('parses providers and strips comments/blank lines', () => {
    const entries: JarEntry[] = [
      {
        path: 'META-INF/services/com.example.Spi',
        data: Buffer.from('# a comment\ncom.example.ImplA\n\n  com.example.ImplB  \n', 'utf8'),
      },
    ];
    const svc = parseServiceProviderFiles(entries);
    expect(svc).toHaveLength(1);
    expect(svc[0]!.service).toBe('com.example.Spi');
    expect(svc[0]!.providers).toEqual(['com.example.ImplA', 'com.example.ImplB']);
  });

  it('ignores non-service entries', () => {
    const entries: JarEntry[] = [{ path: 'plugin.yml', data: Buffer.from('name: x') }];
    expect(parseServiceProviderFiles(entries)).toHaveLength(0);
  });
});

describe('buildReferenceGraph', () => {
  const mainInternal = 'com/example/MyPlugin';
  const mainDotted = 'com.example.MyPlugin';

  function graphForMock() {
    const entries: JarEntry[] = [
      { path: `${mainInternal}.class`, data: buildMockPluginClassBytes(mainInternal) },
      { path: 'plugin.yml', data: Buffer.from(`name: X\nmain: ${mainDotted}\n`) },
    ];
    return buildReferenceGraph(entries, { descriptor: descriptor(mainDotted) });
  }

  it('creates an internal class node for the plugin class', () => {
    const g = graphForMock();
    const node = g.nodes.get(mainDotted);
    expect(node).toBeDefined();
    expect(node!.kind).toBe('class');
    expect(node!.internal).toBe(true);
    expect(g.internalClasses.has(mainDotted)).toBe(true);
  });

  it('emits a HIGH-confidence DIRECT_REFERENCE to the superclass (invokespecial)', () => {
    const g = graphForMock();
    const direct = g.edges.filter(
      (e) => e.kind === 'DIRECT_REFERENCE' && e.to === 'org.bukkit.plugin.java.JavaPlugin',
    );
    expect(direct.length).toBeGreaterThan(0);
    expect(direct[0]!.confidence).toBe('HIGH');
  });

  it('emits a MINECRAFT_METADATA edge from the descriptor main to the class', () => {
    const g = graphForMock();
    const meta = g.edges.find((e) => e.kind === 'MINECRAFT_METADATA' && e.to === mainDotted);
    expect(meta).toBeDefined();
    expect(meta!.confidence).toBe('HIGH');
    expect(meta!.from).toBe('meta:main');
  });

  it('links ServiceLoader providers with HIGH confidence', () => {
    const entries: JarEntry[] = [
      { path: `${mainInternal}.class`, data: buildMockPluginClassBytes(mainInternal) },
      { path: 'META-INF/services/com.example.Spi', data: Buffer.from(`${mainDotted}\n`) },
    ];
    const g = buildReferenceGraph(entries, { descriptor: descriptor(mainDotted) });
    const svcEdge = g.edges.find((e) => e.kind === 'SERVICE_LOADER' && e.to === mainDotted);
    expect(svcEdge).toBeDefined();
    expect(svcEdge!.confidence).toBe('HIGH');
    expect(g.stats.serviceLoaderProviders).toBe(1);
  });

  it('records dependency edges from the descriptor', () => {
    const entries: JarEntry[] = [
      { path: `${mainInternal}.class`, data: buildMockPluginClassBytes(mainInternal) },
    ];
    const g = buildReferenceGraph(entries, {
      descriptor: descriptor(mainDotted, { depend: ['Vault'], softDepend: ['PlaceholderAPI'] }),
    });
    const deps = g.edges.filter((e) => e.kind === 'DEPENDENCY');
    expect(deps.map((d) => d.to).sort()).toEqual(['dep:PlaceholderAPI', 'dep:Vault']);
  });

  it('does not mutate input entries', () => {
    const original = buildMockPluginClassBytes(mainInternal);
    const copy = Buffer.from(original);
    buildReferenceGraph([{ path: `${mainInternal}.class`, data: original }]);
    expect(original.equals(copy)).toBe(true);
  });

  it('produces consistent stats totals', () => {
    const g = graphForMock();
    const sumKind = Object.values(g.stats.edgesByKind).reduce((a, b) => a + b, 0);
    const sumConf = Object.values(g.stats.edgesByConfidence).reduce((a, b) => a + b, 0);
    expect(sumKind).toBe(g.edges.length);
    expect(sumConf).toBe(g.edges.length);
  });
});
