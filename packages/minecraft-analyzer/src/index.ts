export * from './types.js';
export { parsePluginYml, parseR8ClassRenameMap, rewriteDescriptorEntryClasses } from './parse.js';
export {
  classNameFromPath,
  classMajorVersion,
  detectShadedPackages,
  extractUtf8Constants,
  isScannableClass,
  scanClass,
} from './classfile.js';
export {
  parseClassFile,
  type ParsedClass,
  type ParsedCode,
  type ParsedConstantPool,
  type ParsedMethod,
} from './classfile-parser.js';
export {
  analyzePluginVmCompatibility,
  generateVmSelectors,
  isIntegerMethodSignature,
  isIntegerType,
  scanMethodForVm,
} from './vm-scanner.js';
export { scanPluginResources } from './resource-scanner.js';
export { planPluginIntegrity } from './integrity-planner.js';
export { generateBuildSeed, planBuildDiversification } from './diversification.js';
export { buildProtectionPlan, type ProtectionPlannerInput } from './protection-planner.js';
export { analyzePluginEntries, parseServiceEntries, type AnalyzeOptions } from './analyze.js';
export { scanSemanticLeakage, type SemanticLeakReport, type SemanticLeak } from './semantic-leak.js';
export {
  bisectRenameRollback,
  classifyLoadTestFailure,
  extractRenameCandidates,
  orderCandidates,
  rollbackKeepRules,
  type BisectOptions,
  type RenameCandidate,
  type RenameCategory,
  type RollbackClassInfo,
} from './rename-rollback.js';
export {
  analyzeServerLog,
  resolveServerJar,
  runServerLoadTest,
  type LoadTestOptions,
  type ServerLogAnalysis,
} from './load-test.js';
export {
  classifyString,
  classifyPluginStrings,
  sensitivityOf,
  isCompatibilitySensitive,
  type StringContext,
  type Sensitivity,
} from './string-classification.js';
export {
  detectHostJavaVersion,
  parseJavaMajorVersion,
  resolveJavaRuntime,
  type JDKProvisionOptions,
} from './jdk-provisioner.js';
export {
  normalizeMinecraftVersion,
  resolveServerRuntime,
  type ServerProvisionOptions,
} from './server-provisioner.js';
export {
  buildMockPluginClassBytes,
  generateMockPluginJar,
  provisionPluginDependencies,
  resolvePluginDependency,
  findLocalPluginDependency,
  type DependencyProvisionOptions,
} from './dependency-provisioner.js';
export {
  buildReferenceGraph,
  edgesTargeting,
  parseServiceProviderFiles,
  type BuildGraphOptions,
  type Confidence,
  type EdgeKind,
  type GraphEdge,
  type GraphNode,
  type NodeKind,
  type ReferenceGraph,
  type ReferenceGraphStats,
} from './reference-graph.js';
export {
  assessClass,
  assessRenameRisk,
  type RenameRiskCandidate,
  type RenameRisk,
  type RenameRiskOptions,
  type RenameRiskReport,
  type TransformationPolicy,
} from './rename-risk.js';
export {
  collectArtifactMetrics,
  compareArtifacts,
  isOpaqueBlob,
  isSemanticIdentifier,
  isSensitiveString,
  type ArtifactMetrics,
  type BeforeAfterReport,
  type CollectOptions,
  type CoverageEntry,
  type MetricDelta,
  type TransformationCounts,
} from './before-after.js';
export {
  ALL_ENGINES,
  detectDecompilers,
  extractSemanticIdentifiers,
  extractStringLiterals,
  measureRecovery,
  runResistanceBenchmark,
  type CompileBackStatus,
  type ControlFlowRecovery,
  type DecompiledSource,
  type DecompileRun,
  type DecompilerEngine,
  type DecompilerLocations,
  type DecompilerRunner,
  type EngineAvailability,
  type EngineStatus,
  type RecoveryMeasurement,
  type ResistanceReport,
  type RunResistanceOptions,
} from './resistance.js';
export {
  isIrRepresentable,
  selectStrategies,
  selectStrategy,
  type ControlFlowEngine,
  type MethodFact,
  type StrategyDecision,
  type StrategySelectionSummary,
  type TransformationStrategy,
} from './control-flow-policy.js';

