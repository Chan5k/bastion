/**
 * Opt-in advanced analysis run over a build's real artifacts.
 *
 * Purely additive: called only when the matching minecraft.* flag is enabled,
 * and it never mutates artifacts. It reuses the analyzer's reference graph,
 * rename-risk and before/after modules; it never fabricates data.
 */

import type {
  AdvancedAnalysis,
  ControlFlowStrategySummary,
  MetricComparisonSummary,
  ReferenceGraphSummary,
  RenameRiskSummary,
  ProtectionConfig,
} from '@bastion/shared';
import {
  assessRenameRisk,
  buildReferenceGraph,
  classifyPluginStrings,
  collectArtifactMetrics,
  compareArtifacts,
  parseClassFile,
  parsePluginYml,
  selectStrategies,
  type ArtifactMetrics as AnalyzerArtifactMetrics,
  type ControlFlowEngine,
  type JarEntry,
  type MethodFact,
  type PluginDescriptor,
} from '@bastion/minecraft-analyzer';

const REFLECTION_METHOD_NAMES = new Set([
  'forName', 'getDeclaredMethod', 'getMethod', 'getDeclaredField',
  'getField', 'getDeclaredConstructor', 'getConstructor', 'loadClass',
]);

export interface AdvancedAnalysisInput {
  originalEntries: JarEntry[];
  protectedEntries: JarEntry[];
  config: ProtectionConfig;
  /** Transformation counts the pipeline actually performed. */
  transforms: {
    renamedClasses: number;
    renamedMembers: number;
    stringsProtected: number;
    protectedResources: number;
    virtualizedMethods: number;
    controlFlowMethods: number;
    /** Methods actually transformed + verified by the advanced-IR emitter. */
    advancedIrMethods: number;
  };
}

function descriptorFromEntries(entries: JarEntry[]): PluginDescriptor | null {
  const paper = entries.find((e) => e.path === 'paper-plugin.yml');
  if (paper) {
    const d = parsePluginYml(paper.data.toString('utf8'), 'paper-plugin.yml');
    if (d) return d;
  }
  const bukkit = entries.find((e) => e.path === 'plugin.yml');
  if (bukkit) return parsePluginYml(bukkit.data.toString('utf8'), 'plugin.yml');
  return null;
}

function toRecord(m: AnalyzerArtifactMetrics): Record<string, number> {
  return { ...m } as unknown as Record<string, number>;
}

/** Derive per-method facts for the adaptive strategy selector from bytecode. */
function methodFacts(entries: JarEntry[], descriptor: PluginDescriptor | null): MethodFact[] {
  const facts: MethodFact[] = [];
  const mainInternal = descriptor?.main ? descriptor.main.replace(/\./g, '/') : null;
  for (const e of entries) {
    if (!e.path.endsWith('.class')) continue;
    const pc = parseClassFile(e.data);
    if (!pc) continue;
    const internalName = e.path.replace(/\.class$/, '');
    const isEntryClass = mainInternal ? internalName === mainInternal : false;
    for (const m of pc.methods) {
      const hasReflection = m.referencedMethods.some((r) => REFLECTION_METHOD_NAMES.has(r.name));
      const isLifecycle =
        m.hasEventHandler ||
        m.name === 'onEnable' ||
        m.name === 'onDisable' ||
        m.name === 'onLoad' ||
        m.name === 'onCommand';
      facts.push({
        owner: pc.className,
        name: m.name,
        descriptor: m.descriptor,
        isStatic: m.isStatic,
        isNative: m.isNative,
        isAbstract: m.isAbstract,
        hasReflection,
        hasInvokedynamic: m.hasInvokeDynamic,
        hasExceptionHandlers: (m.code?.tryCatchBlocks ?? 0) > 0,
        hasLoops: m.code?.hasBackwardBranch ?? false,
        instructionCount: m.code?.instructionCount ?? 0,
        unsupportedOpcodeCount: m.code?.unsupportedOpcodes.length ?? 0,
        isLifecycle,
        isApiBoundary: isEntryClass,
      });
    }
  }
  return facts;
}

/**
 * Build the AdvancedAnalysis object for a build. Returns undefined when no
 * advanced flag is enabled (so the report field stays absent).
 */
export async function runAdvancedAnalysis(
  input: AdvancedAnalysisInput,
): Promise<AdvancedAnalysis | undefined> {
  const mc = input.config.minecraft;
  const wantGraph = mc.referenceGraphAnalysis;
  const wantBeforeAfter = mc.beforeAfterAnalysis;
  const wantStringClass = mc.stringClassification;
  const engine = mc.controlFlowEngine as ControlFlowEngine;
  const wantStrategy = engine !== 'existing';

  if (!wantGraph && !wantBeforeAfter && !wantStrategy && !wantStringClass) {
    return undefined;
  }

  const descriptor = descriptorFromEntries(input.originalEntries);
  const result: AdvancedAnalysis = {};

  // Reference graph + rename risk (Part 1).
  if (wantGraph) {
    const graph = buildReferenceGraph(input.originalEntries, { descriptor });
    const refGraph: ReferenceGraphSummary = {
      nodes: graph.stats.nodes,
      classNodes: graph.stats.classNodes,
      internalClassNodes: graph.stats.internalClassNodes,
      edges: graph.stats.edges,
      edgesByKind: graph.stats.edgesByKind,
      edgesByConfidence: graph.stats.edgesByConfidence,
      reflectionSites: graph.stats.reflectionSites,
      invokedynamicSites: graph.stats.invokedynamicSites,
      methodHandleSites: graph.stats.methodHandleSites,
      serviceLoaderProviders: graph.stats.serviceLoaderProviders,
    };
    result.referenceGraph = refGraph;

    const risk = assessRenameRisk(graph, { renameEntryClasses: mc.renameEntryClasses });
    const riskyFirst = [...risk.candidates].sort((a, b) => b.reasons.length - a.reasons.length);
    const samples = riskyFirst
      .filter((c) => c.transformationPolicy !== 'RENAME')
      .slice(0, 25)
      .map((c) => ({ className: c.originalName, risk: c.risk, policy: c.transformationPolicy, reasons: c.reasons }));
    const renameRisk: RenameRiskSummary = {
      total: risk.summary.total,
      byRisk: risk.summary.byRisk,
      byPolicy: risk.summary.byPolicy,
      renamable: risk.summary.renamable,
      kept: risk.summary.kept,
      samples,
    };
    result.renameRisk = renameRisk;
  }

  // Before / after (Part 3).
  let originalMetrics: AnalyzerArtifactMetrics | null = null;
  if (wantBeforeAfter) {
    const providers = input.originalEntries
      .filter((e) => e.path.startsWith('META-INF/services/'))
      .flatMap((e) => e.data.toString('utf8').split(/\r?\n/).map((l) => l.trim()).filter(Boolean));
    const entryPoints = [descriptor?.main, descriptor?.bootstrapper, descriptor?.loader].filter(
      (x): x is string => Boolean(x),
    );
    originalMetrics = collectArtifactMetrics(input.originalEntries, { entryPoints, serviceProviders: providers });

    if (wantBeforeAfter) {
      const afterMetrics = collectArtifactMetrics(input.protectedEntries);
      const cmp = compareArtifacts(originalMetrics, afterMetrics, {
        renamedClasses: input.transforms.renamedClasses,
        renamedMethods: input.transforms.renamedMembers,
        protectedStrings: input.transforms.stringsProtected,
        encryptedResources: input.transforms.protectedResources,
        virtualizedMethods: input.transforms.virtualizedMethods,
        cfgTransformedMethods: input.transforms.controlFlowMethods,
        advancedIrMethods: input.transforms.advancedIrMethods,
      });
      const beforeAfter: MetricComparisonSummary = {
        before: toRecord(cmp.before),
        after: toRecord(cmp.after),
        observedChanges: cmp.observedChanges,
        coverage: cmp.coverage,
        interpretation: cmp.interpretation,
      };
      result.beforeAfter = beforeAfter;
    }
  }

  // Adaptive control-flow strategy plan (Part 2). The DECISION is computed here;
  // the Java IR emitter is not yet wired, so emission is reported honestly as
  // not-implemented (the existing engine handles protection, unchanged).
  if (wantStrategy) {
    const facts = methodFacts(input.originalEntries, descriptor);
    const summary = selectStrategies(facts, engine);
    const applied = input.transforms.advancedIrMethods;
    const emissionStatus: ControlFlowStrategySummary['emissionStatus'] = applied > 0 ? 'applied' : 'skipped';
    const strategy: ControlFlowStrategySummary = {
      engine,
      total: summary.total,
      byStrategy: summary.byStrategy,
      irEmitted: applied > 0,
      emissionStatus,
      note:
        applied > 0
          ? `Advanced-IR emitter restructured ${applied} method(s); each was verified (BasicVerifier + full frame computation + reparse) before acceptance, and any method that could not be proven safe kept its original bytecode.`
          : 'Strategy selection computed, but no method was both selected by policy and provably safe for the verifier-gated emitter, so none was transformed (existing engine unchanged).',
    };
    result.controlFlowStrategy = strategy;
  }

  // Contextual string classification (Part 11/12). Measurement only — computed
  // from the ORIGINAL entries (before encryption), so plaintext literals are
  // still visible to classify. Never alters the artifact.
  if (wantStringClass) {
    result.stringClassification = classifyPluginStrings(input.originalEntries);
  }

  return result;
}
