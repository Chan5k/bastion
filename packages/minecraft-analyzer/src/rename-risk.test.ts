import { describe, it, expect } from 'vitest';
import { assessClass, assessRenameRisk } from './rename-risk.js';
import { buildReferenceGraph } from './reference-graph.js';
import type { GraphEdge } from './reference-graph.js';
import { buildMockPluginClassBytes } from './dependency-provisioner.js';
import type { JarEntry, PluginDescriptor } from './types.js';

function edge(kind: GraphEdge['kind'], confidence: GraphEdge['confidence'], from = 'x'): GraphEdge {
  return { from, to: 'target', kind, confidence, reason: 'test' };
}

describe('assessClass', () => {
  it('marks a directly-referenced-only class SAFE and renamable', () => {
    const c = assessClass('a.B', [edge('DIRECT_REFERENCE', 'HIGH')]);
    expect(c.risk).toBe('SAFE');
    expect(c.transformationPolicy).toBe('RENAME');
  });

  it('marks an unreferenced internal class SAFE', () => {
    const c = assessClass('a.B', []);
    expect(c.risk).toBe('SAFE');
    expect(c.transformationPolicy).toBe('RENAME');
  });

  it('marks a ServiceLoader provider DO_NOT_RENAME', () => {
    const c = assessClass('a.B', [edge('SERVICE_LOADER', 'HIGH')]);
    expect(c.risk).toBe('DO_NOT_RENAME');
    expect(c.transformationPolicy).toBe('KEEP_NAME');
  });

  it('marks a constant-reflection target HIGH and keeps the name', () => {
    const c = assessClass('a.B', [edge('REFLECTION', 'HIGH')]);
    expect(c.risk).toBe('HIGH');
    expect(c.transformationPolicy).toBe('KEEP_NAME');
  });

  it('marks a string-derived reference MEDIUM (conservative keep)', () => {
    const c = assessClass('a.B', [edge('STRING_DERIVED_REFERENCE', 'MEDIUM')]);
    expect(c.risk).toBe('MEDIUM');
    expect(c.transformationPolicy).toBe('KEEP_NAME');
  });

  it('treats unresolved reflection as only LOW risk (still renamable)', () => {
    const c = assessClass('a.B', [edge('REFLECTION', 'UNKNOWN')]);
    expect(c.risk).toBe('LOW');
    expect(c.transformationPolicy).toBe('RENAME');
  });

  it('keeps entry class name by default', () => {
    const c = assessClass('a.Main', [edge('MINECRAFT_METADATA', 'HIGH', 'meta:main')]);
    expect(c.risk).toBe('DO_NOT_RENAME');
    expect(c.transformationPolicy).toBe('KEEP_NAME');
  });

  it('allows members-only rename for entry class when opted in', () => {
    const c = assessClass('a.Main', [edge('MINECRAFT_METADATA', 'HIGH', 'meta:main')], {
      renameEntryClasses: true,
    });
    expect(c.transformationPolicy).toBe('RENAME_MEMBERS_ONLY');
    expect(c.risk).toBe('HIGH');
  });

  it('escalates to the strictest applicable policy when categories combine', () => {
    const c = assessClass('a.B', [
      edge('DIRECT_REFERENCE', 'HIGH'),
      edge('SERVICE_LOADER', 'HIGH'),
    ]);
    expect(c.transformationPolicy).toBe('KEEP_NAME');
  });
});

describe('assessRenameRisk', () => {
  it('produces keep rules only for kept classes and a coherent summary', () => {
    const mainInternal = 'com/example/MyPlugin';
    const mainDotted = 'com.example.MyPlugin';
    const descriptor: PluginDescriptor = {
      source: 'plugin.yml', paperPlugin: false, name: 'X', version: '1', main: mainDotted,
      bootstrapper: null, loader: null, apiVersion: null, authors: [], description: null,
      commands: [], permissions: [], depend: [], softDepend: [], loadBefore: [], libraries: [],
    };
    const entries: JarEntry[] = [
      { path: `${mainInternal}.class`, data: buildMockPluginClassBytes(mainInternal) },
    ];
    const graph = buildReferenceGraph(entries, { descriptor });
    const report = assessRenameRisk(graph);
    // The entry class must be kept by default.
    const main = report.candidates.find((c) => c.originalName === mainDotted)!;
    expect(main.transformationPolicy).toBe('KEEP_NAME');
    expect(report.keepRules).toContain(`-keep class ${mainDotted}`);
    expect(report.summary.total).toBe(report.candidates.length);
    expect(report.summary.renamable + report.summary.kept).toBe(report.summary.total);
  });
});
