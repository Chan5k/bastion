import { z } from 'zod';

/** Ordered build pipeline stages. The UI renders progress from these verbatim. */
export const BUILD_STAGES = [
  'preparing',
  'uploading',
  'analyzing',
  'optimizing',
  'protecting',
  'validating',
  'packaging',
  'complete',
] as const;
export type BuildStage = (typeof BUILD_STAGES)[number];

export const BUILD_STATUSES = ['queued', 'running', 'succeeded', 'failed', 'cancelled'] as const;
export type BuildStatus = (typeof BUILD_STATUSES)[number];

export const LOG_LEVELS = ['debug', 'info', 'warn', 'error'] as const;
export type LogLevel = (typeof LOG_LEVELS)[number];

export interface BuildLogLine {
  ts: string; // ISO timestamp
  stage: BuildStage;
  level: LogLevel;
  message: string;
}

export const ArtifactKind = z.enum([
  'protected_apk',
  'protected_aab',
  'protected_jar',
  'mapping',
  'report',
  'security_report',
  'metadata',
  'seeds',
]);
export type ArtifactKind = z.infer<typeof ArtifactKind>;

/** Mapping files reveal original symbols; they are always access-controlled. */
export const SENSITIVE_ARTIFACTS: ReadonlySet<ArtifactKind> = new Set<ArtifactKind>([
  'mapping',
  'seeds',
]);

export const BuildProfileEnv = z.enum(['development', 'staging', 'production']);
export type BuildProfileEnv = z.infer<typeof BuildProfileEnv>;

export const OutputFormat = z.enum(['apk', 'aab', 'both']);
export type OutputFormat = z.infer<typeof OutputFormat>;

export const BuildRequest = z.object({
  uploadId: z.string(),
  profileEnv: BuildProfileEnv.default('production'),
  outputFormat: OutputFormat.default('aab'),
  /** Which stored protection profile to apply. */
  protectionProfileId: z.string(),
  /** Optional license to associate and inject into the protected build. */
  licenseId: z.string().uuid().optional(),
  /** Optional override to skip the Minecraft server load test for this build. */
  skipLoadTest: z.boolean().optional(),
  /** Optional per-build overrides merged over the profile. */
  note: z.string().max(280).optional(),
});
export type BuildRequest = z.infer<typeof BuildRequest>;

/** A factual, defined score component. We never emit an opaque "security score". */
export interface ReportMetrics {
  classesProcessed: number;
  methodsProcessed: number;
  fieldsProcessed: number;
  identifiersRenamed: number;
  stringsProtected: number;
  methodsControlFlowObfuscated: number;
  methodsVirtualized: number;
  /** Methods transformed by the advanced-IR emitter (opt-in). */
  methodsAdvancedIr?: number;
  /** Data-flow substitutions applied by the control-flow pass (semantics-preserving). */
  dataFlowTransforms?: number;
  /** Flow Range exception trampolines emitted. */
  flowRangeTransforms?: number;
  /** Existing equality conditions hidden behind reversible masks. */
  flowConditionTransforms?: number;
  /** Opaque bogus exception edges emitted. */
  flowExceptionTransforms?: number;
  /** Return sites routed through synthetic exception handlers (experimental). */
  flowExceptionReturnTransforms?: number;
  /** Switch sites whose input and keys were masked. */
  flowSwitchTransforms?: number;
  /** Flow-suite method attempts restored after verifier failure. */
  flowTransformsRolledBack?: number;
  /** Methods lifted into a compiled JNI driver for this build. */
  nativeDriverMethods?: number;
  /** OS and architecture of the compiled driver. Other targets use the Java fallback. */
  nativeDriverTarget?: string;
  /** Native library bytes embedded in the protected artifact. */
  nativeDriverBytes?: number;
  /** Methods transformed into dispatcher/state-machines by control-flow flattening (verified). */
  methodsFlattened?: number;
  /** Flattening attempts restored to the original after failing validation. */
  flatteningRolledBack?: number;
  /** Total dispatcher regions produced across all flattened methods. */
  flatteningRegions?: number;
  /** Artifact fingerprint minimization: resources removed (Maven/build metadata etc.). */
  fingerprintResourcesRemoved?: number;
  /** Artifact fingerprint minimization: manifest build/vendor attributes stripped. */
  fingerprintManifestAttrsRemoved?: number;
  /** Artifact fingerprint minimization: ServiceLoader descriptors rewritten via the R8 map. */
  fingerprintServiceDescriptorsRewritten?: number;
  /** True if fingerprint minimization was rolled back (kept the original jar). */
  fingerprintRolledBack?: boolean;
  /** Size delta versus the unprotected reference build, as a percentage. */
  sizeOverheadPct: number | null;
  warnings: number;
}

export interface ProtectionReport {
  buildNumber: number;
  version: string | null;
  /** Transforms that were actually applied to the artifact. */
  enabledTransformations: string[];
  /** Transforms enabled in config but not yet implemented by the engine. */
  configuredNotApplied?: string[];
  /** Detailed explanations for why specific obfuscation techniques were not loaded/applied. */
  unloadedTechniques?: Array<{
    transform: string;
    reason: string;
  }>;
  metrics: ReportMetrics;
  warnings: CompatibilityWarning[];
  toolVersions: Record<string, string>;
  generatedAt: string;
  licensing?: {
    enabled: boolean;
    licenseKey?: string;
    signatureAlgorithm?: string;
    offlineGraceSeconds?: number;
    validationMode?: string;
  };
}

export interface CompatibilityWarning {
  code: string;
  severity: 'info' | 'warning' | 'error';
  location?: string;
  message: string;
  suggestion?: string;
}
