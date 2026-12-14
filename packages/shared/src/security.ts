/**
 * Security-analysis contract.
 *
 * Principle (from the product spec): Bastion must MEASURE and ANALYZE, not just
 * protect. Every number here is derived from the actual artifacts (original vs
 * protected), never invented. Dimensions we cannot yet measure are marked
 * `evaluated: false` and contribute nothing to the score — we never fabricate.
 *
 * We never emit a "crackability %" or claim "uncrackable". The headline number
 * is a **Bastion Protection Score** describing resistance to static analysis.
 */

export type Recoverability = 'low' | 'medium' | 'high' | 'not_evaluated';

export interface LayerResult {
  id: string;
  label: string;
  /** Did this protection layer actually run for this build? */
  applied: boolean;
  /** Was this layer measured by the analyzer? (false ⇒ excluded from score). */
  evaluated: boolean;
  /** 0..1 coverage over eligible items, or null when not applicable. */
  coverage: number | null;
  /** Free-form measured metrics for this layer (all real counts). */
  metrics: Record<string, number>;
  notes?: string[];
}

export interface ScoreDimension {
  id: string;
  label: string;
  weight: number;
  /** 0..100 for this dimension, or null if not evaluated. */
  score: number | null;
  evaluated: boolean;
  detail: string;
}

export interface ProtectionScore {
  /** 0..100, weighted over EVALUATED dimensions only. */
  value: number;
  band: 'minimal' | 'moderate' | 'strong' | 'high';
  dimensions: ScoreDimension[];
  /** Dimensions not yet measurable, surfaced for transparency. */
  notEvaluated: string[];
}

export interface SecurityFinding {
  severity: 'high' | 'medium' | 'low' | 'info';
  title: string;
  detail: string;
  recommendation?: string;
}

export interface ArtifactMetrics {
  originalBytes: number;
  protectedBytes: number;
  /** (protected - original) / original * 100, or null if original unknown. */
  sizeOverheadPct: number | null;
}

export interface ReverseEngineering {
  identifierRecovery: Recoverability;
  plaintextStringExposure: Recoverability;
  cfgRecoverability: Recoverability;
  semanticRecoverability: Recoverability;
  virtualizedCodeRecoverability: Recoverability;
}

export interface BeforeAfter {
  /** Sample of human-meaningful names present in the ORIGINAL artifact. */
  originalSemanticNames: string[];
  /** Sample of human-meaningful names STILL present after protection. */
  remainingSemanticNames: string[];
  originalSemanticCount: number;
  remainingSemanticCount: number;
}

/** Minecraft load-test outcome (§19–22). */
export interface LoadTestResult {
  status: 'passed' | 'failed' | 'skipped';
  /** Did the ORIGINAL plugin reach ENABLED (baseline, §21)? undefined if not run. */
  originalEnabled?: boolean;
  /** Did the PROTECTED plugin reach ENABLED? */
  protectedEnabled?: boolean;
  startupErrors: number;
  runtimeErrors: number;
  /** Compatibility-critical crash classes detected (§22). */
  crashes: string[];
  detail: string;
  serverVersion?: string;
  /** Tail of the server log, for debugging a failure (bounded). */
  logExcerpt?: string;
}

/** One rebuild + load-test attempt performed by the rollback bisection (§28). */
export interface RenameRollbackAttempt {
  attempt: number;
  /** How many class renames were rolled back (kept original) in this attempt. */
  rolledBack: number;
  /** How many classes remained renamed in this attempt. */
  renamed: number;
  status: 'pass' | 'fail';
}

/**
 * Automatic per-rename rollback / bisection outcome (§28). Serializable summary
 * attached to the compatibility report. Terminology is deliberately cautious:
 * offenders are "suspected", never "definitely incompatible".
 */
export interface RenameRollbackSummary {
  /** Was the rollback system actually invoked (i.e. the initial load test failed)? */
  triggered: boolean;
  status:
    | 'not-triggered' // initial load test passed — rollback unnecessary
    | 'not-applicable' // failure was not rename-correlated — existing failure preserved
    | 'recovered' // isolated the offending rename(s); final artifact passes
    | 'budget-exhausted' // ran out of attempts without a passing artifact — fail closed
    | 'unrecoverable' // even rolling back every rename still fails — not a rename problem
    | 'unavailable'; // rollback enabled but no load test to validate against
  /** Failure-classification reason when status is not-applicable / unavailable. */
  reason?: string;
  initialRenamedClasses: number;
  initialLoadTest: 'passed' | 'failed' | 'skipped' | 'not-tested';
  attempts: RenameRollbackAttempt[];
  /** Renames whose rollback correlated with recovery (load-test-correlated). */
  suspectedRenames: Array<{ originalName: string; renamedName: string; category: string }>;
  /** Original class names permanently preserved in the shipped artifact. */
  rolledBackClasses: string[];
  finalLoadTest: 'passed' | 'failed' | 'skipped' | 'not-tested';
  budget: number;
}

/** Minecraft plugin compatibility + protection summary attached to the report (§23). */
export interface MinecraftCompatibility {
  verificationStatus?: 'VERIFIED' | 'VERIFIED_WITH_FALLBACKS' | 'STATICALLY_VERIFIED_ONLY' | 'UNVERIFIED' | 'FAILED';
  semanticLeakage?: {
    readableClasses: number;
    readableMethods: number;
    readableFields: number;
    plaintextSensitiveStrings: number;
    lineNumberClasses: number;
    invokedynamicMethods: number;
    unexplained: number;
    samples: Array<{ owner: string; symbol: string; kind: 'class' | 'method' | 'field'; reason: string }>;
  };
  isPlugin: boolean;
  platform: string;
  pluginName: string | null;
  pluginVersion: string | null;
  mainClass: string | null;
  apiVersion: string | null;
  javaVersion: string | null;
  classCount: number;
  commands: number;
  permissions: number;
  eventHandlerClasses: number;
  configSerializableClasses: number;
  reflectionSites: number;
  keptClasses: number;
  protectedClasses: number;
  /** Per-class keep/protect decisions (bounded sample) with reasons (§26). */
  dispositions: Array<{ className: string; action: string; reason: string }>;
  /** Static compatibility checks (§23 report grid). */
  checks: {
    pluginYml: boolean;
    mainClass: boolean;
    commands: boolean;
    permissions: boolean;
    events: boolean;
    resources: boolean;
    dependencies: boolean;
  };
  loadTest: LoadTestResult;
  /** Automatic per-rename rollback / bisection outcome (§28). */
  renameRollback?: RenameRollbackSummary;
  /** Polymorphic VM Compatibility Scanner metrics (§25 report). */
  vmAnalysis?: {
    mode: string;
    methodsAnalyzed: number;
    vmCompatible: number;
    restricted: number;
    unsafe: number;
    selected: number;
    virtualized?: number;
    fallback?: number;
    coveragePct: number;
    reasons: Record<string, number>;
    categories: Record<string, number>;
    summary: string;
  };
  /** Resource Shrinking Analysis. */
  resourceShrinking?: {
    resourcesAnalyzed: number;
    safeToRemove: number;
    removed: number;
    retained: number;
    retainedUncertain: number;
    dispositions: Array<{ path: string; size: number; classification: string; action: string; reason: string }>;
  };
  /** Resource / Asset Encryption Analysis. */
  resourceEncryption?: {
    eligible: number;
    encrypted: number;
    skipped: number;
    dispositions: Array<{ path: string; action: string; reason: string }>;
  };
  /** Runtime Integrity Protection. */
  integrity?: {
    componentsAnalyzed: number;
    protectedComponents: string[];
    algorithm: string;
    signatureType: string;
    enabled: boolean;
  };
  /** Build Diversification. */
  diversification?: {
    seed: string;
    componentsDiversified: number;
    skippedForCompatibility: number;
    vmDiversified: boolean;
    cfgDiversified: boolean;
    stringsDiversified: boolean;
    dictionaryDiversified: boolean;
    reasons: Record<string, number>;
  };
  /** Master unified protection plan for all 4 layers. */
  protectionPlan?: any;
  warnings: Array<{ code: string; severity: string; message: string; suggestion?: string }>;
}

export interface SecurityReport {
  version: 1;
  buildId: string;
  buildNumber: number;
  profile: string;
  /** Build seed — the per-build randomness that makes polymorphic builds differ. */
  buildSeed: string;
  score: ProtectionScore;
  reverseEngineering: ReverseEngineering;
  layers: LayerResult[];
  coverage: {
    eligibleMethods: number;
    protectedMethods: number;
    excludedMethods: number;
    pct: number;
  };
  strings: {
    analyzed: number;
    protected: number;
    excluded: number;
    sensitiveRemaining: number;
    sensitiveSamples: string[];
    /** Crypto-mechanism signatures leaked by the string runtime (empty = clean). */
    mechanismSignatures: string[];
  };
  identifiers: {
    classesTransformed: number;
    methodsTransformed: number;
    fieldsTransformed: number;
    semanticRemaining: number;
  };
  beforeAfter: BeforeAfter;
  artifact: ArtifactMetrics;
  /** Present only for Minecraft plugin builds (target = minecraft). */
  minecraft?: MinecraftCompatibility;
  /**
   * Opt-in advanced analysis (reference graph, rename risk, before/after,
   * resistance benchmark, control-flow strategy). Absent unless the matching
   * minecraft.* flag was enabled for the build.
   */
  advancedAnalysis?: AdvancedAnalysis;
  findings: SecurityFinding[];
  /**
   * Compact, measured fingerprint of the protected representation, used to
   * quantify polymorphism between builds. Sampled to bound size.
   */
  fingerprint?: {
    /** [originalClass, renamedTarget] pairs, sampled + sorted by original. */
    classRenames: Array<[string, string]>;
    /** Sample of protected string values (ciphertexts when encrypted). */
    stringSamples: string[];
  };
  generatedAt: string;
}

// ---------------------------------------------------------------------------
// Advanced analysis subsystems (opt-in; populated only when the corresponding
// minecraft.* flags are enabled). All additive — absent on existing builds.
// ---------------------------------------------------------------------------

/** Reference / reflection graph summary (Part 1). */
export interface ReferenceGraphSummary {
  nodes: number;
  classNodes: number;
  internalClassNodes: number;
  edges: number;
  edgesByKind: Record<string, number>;
  edgesByConfidence: Record<string, number>;
  reflectionSites: number;
  invokedynamicSites: number;
  methodHandleSites: number;
  serviceLoaderProviders: number;
}

/** Reflection-aware rename risk summary (Part 1). */
export interface RenameRiskSummary {
  total: number;
  byRisk: Record<string, number>;
  byPolicy: Record<string, number>;
  renamable: number;
  kept: number;
  /** A bounded sample of the riskiest classes with reasons. */
  samples: Array<{ className: string; risk: string; policy: string; reasons: string[] }>;
}

/** BEFORE vs AFTER metric comparison (Part 3). Measurement, not a security score. */
export interface MetricComparisonSummary {
  before: Record<string, number>;
  after: Record<string, number>;
  observedChanges: Array<{ metric: string; before: number; after: number; change: number; reductionPct: number | null }>;
  coverage: Array<{ label: string; covered: number; total: number; pct: number | null }>;
  /** Qualitative reading, kept strictly separate from the measurements above. */
  interpretation: string[];
}

/** Reverse-engineering resistance benchmark (Part 4). */
export interface ResistanceSummary {
  engines: Array<{ engine: string; availability: 'AVAILABLE' | 'UNAVAILABLE'; detail: string }>;
  /** Per-engine recovery from the PROTECTED artifact. */
  protectedRecovery: Array<{
    engine: string;
    decompiled: boolean;
    classesRecovered: number;
    identifiersRecovered: number;
    identifierRecoveryPct: number | null;
    stringsRecovered: number;
    stringRecoveryPct: number | null;
    sensitivePlaintextRecovered: number;
    controlFlowRecovery: 'LOW' | 'MEDIUM' | 'HIGH';
    note: string;
  }>;
  compileBack: 'COMPILES' | 'DOES_NOT_COMPILE' | 'PARTIAL' | 'UNAVAILABLE';
  sensitivePlaintext: { before: number; after: number };
  notes: string[];
}

/** Adaptive control-flow / IR strategy selection summary (Part 2). */
export interface ControlFlowStrategySummary {
  engine: 'existing' | 'advanced' | 'adaptive';
  total: number;
  byStrategy: Record<string, number>;
  /** True only if the Java IR emitter actually ran and verified methods. */
  irEmitted: boolean;
  /** Honest status of the IR emission path. */
  emissionStatus: 'not-implemented' | 'applied' | 'skipped';
  note: string;
}

/** The contextual buckets a constant string is classified into (§Part 11). */
export type StringCategory =
  | 'NORMAL'
  | 'SENSITIVE'
  | 'REFLECTION'
  | 'CLASS_NAME'
  | 'RESOURCE_PATH'
  | 'MINECRAFT_METADATA'
  | 'NETWORK'
  | 'COMMAND'
  | 'LICENSE'
  | 'CRYPTOGRAPHIC'
  | 'UNKNOWN';

/**
 * Contextual string classification + sensitivity measurement (§Part 11/12).
 *
 * This is MEASUREMENT ONLY: it reports which constant strings would benefit most
 * from protection and how they break down by context. It does NOT change what the
 * string-encryption pass encrypts (that pass still protects every literal), so it
 * carries zero runtime-compatibility risk.
 */
export interface StringClassificationSummary {
  /** Distinct constant strings examined across all scanned classes. */
  totalStrings: number;
  /** Count per contextual category. */
  byCategory: Record<StringCategory, number>;
  /** Count per benefit-from-protection sensitivity tier. */
  bySensitivity: { HIGH: number; MEDIUM: number; LOW: number };
  /** Strings whose protection is compatibility-sensitive (e.g. plugin.yml/API metadata). */
  compatibilitySensitive: number;
  /** A few illustrative, non-secret samples (value truncated) for the report/UI. */
  samples: Array<{ value: string; category: StringCategory; sensitivity: 'HIGH' | 'MEDIUM' | 'LOW' }>;
}

/** Container for all opt-in advanced analysis (absent unless a flag is enabled). */
export interface AdvancedAnalysis {
  referenceGraph?: ReferenceGraphSummary;
  renameRisk?: RenameRiskSummary;
  beforeAfter?: MetricComparisonSummary;
  resistance?: ResistanceSummary;
  controlFlowStrategy?: ControlFlowStrategySummary;
  stringClassification?: StringClassificationSummary;
}

/** Machine-readable summary for the RE test-lab / CLI. */
export interface SecurityMeasurements {
  identifiers: { originalSemanticNames: number; remainingSemanticNames: number };
  strings: { sensitiveStrings: number; triviallyRecoverable: number };
  virtualization: { methodsVirtualized: number };
  controlFlow: { methodsTransformed: number };
}

/** Result of comparing two builds (regression + polymorphism). */
export interface BuildComparison {
  buildA: string;
  buildB: string;
  polymorphism: {
    /** 0..100. High = builds differ a lot in their protected representation. */
    identifierMappingDifferencePct: number;
    stringRepresentationDifferencePct: number;
    structuralSimilarityPct: number;
  };
  regression: {
    detected: boolean;
    items: Array<{ metric: string; from: number; to: number; severity: 'high' | 'medium' | 'low' }>;
  };
}
