import type {
  CompatibilityWarning,
  MinecraftCompatibility,
  ProtectionConfig,
  ProtectionReport,
  ReportMetrics,
} from '@bastion/shared';

/**
 * The abstraction boundary between the SaaS platform and the actual Android
 * protection implementation. The dashboard/API never import this; only the
 * worker does. Any transformation backend that satisfies this contract is a
 * drop-in replacement — this is the "independently replaceable" requirement.
 */

export interface EngineContext {
  /** Absolute path to the isolated, per-build workspace. */
  workspaceDir: string;
  /** Path to the extracted/prepared project or artifact. */
  inputDir: string;
  /** Where the engine writes protected outputs. */
  outputDir: string;
  config: ProtectionConfig;
  /** Structured logging back to the build log stream. */
  log: (
    stage: string,
    level: 'debug' | 'info' | 'warn' | 'error',
    message: string,
  ) => void | Promise<void>;
  /** Optional deterministic build seed (string or number). */
  seed?: string | number;
  /** Cooperative cancellation. */
  signal?: AbortSignal;
}

export interface AnalyzeOutcome {
  /** Recommendations & risks discovered before protecting. */
  warnings: CompatibilityWarning[];
}

export interface ProtectOutcome {
  /** Absolute paths to produced artifacts, keyed by kind. */
  artifacts: Partial<
    Record<'protected_apk' | 'protected_aab' | 'protected_jar' | 'mapping' | 'seeds', string>
  >;
  metrics: ReportMetrics;
  warnings: CompatibilityWarning[];
  /**
   * Transform ids the toolchain ACTUALLY applied to this artifact. When present,
   * the report is built from this (the component that did the work is the source
   * of truth), instead of inferring from config. Optional for back-compat.
   */
  appliedTransformIds?: string[];
  /** Paths the security analyzer uses to compare original vs protected. */
  analyzerInputs?: {
    originalJars: string[];
    protectedJar: string;
    mappingPath: string;
  };
  /** Resource/asset files encrypted (for the security report). */
  protectedResources?: number;
  /** Detailed explanations for why specific obfuscation techniques were not loaded/applied. */
  unloadedTechniques?: Array<{
    transform: string;
    reason: string;
  }>;
  /** Minecraft plugin compatibility + load-test result (target = minecraft). */
  minecraft?: MinecraftCompatibility;
}

export interface ValidateOutcome {
  ok: boolean;
  warnings: CompatibilityWarning[];
}

/** A single, independently toggleable transformation. */
export interface Transform {
  id: string;
  /** Whether this transform runs given the config. */
  enabled: (config: ProtectionConfig) => boolean;
  /** ProGuard/R8 rule fragments contributed by this transform. */
  rules?: (config: ProtectionConfig) => string[];
  /** Post-R8 bytecode/asset pass. Returns partial metrics. */
  apply?: (ctx: EngineContext) => Promise<Partial<ReportMetrics>>;
  /** Human-readable label for the protection report. */
  label: string;
}

export interface ProtectionEngine {
  readonly name: string;
  readonly version: string;
  analyze(ctx: EngineContext): Promise<AnalyzeOutcome>;
  configure(config: ProtectionConfig): { keepRules: string; enabled: string[] };
  protect(ctx: EngineContext): Promise<ProtectOutcome>;
  validate(ctx: EngineContext, outcome: ProtectOutcome): Promise<ValidateOutcome>;
  generateReport(input: {
    buildNumber: number;
    version: string | null;
    config: ProtectionConfig;
    outcome: ProtectOutcome;
    validation: ValidateOutcome;
  }): ProtectionReport;
}

export function emptyMetrics(): ReportMetrics {
  return {
    classesProcessed: 0,
    methodsProcessed: 0,
    fieldsProcessed: 0,
    identifiersRenamed: 0,
    stringsProtected: 0,
    methodsControlFlowObfuscated: 0,
    methodsVirtualized: 0,
    sizeOverheadPct: null,
    warnings: 0,
  };
}
