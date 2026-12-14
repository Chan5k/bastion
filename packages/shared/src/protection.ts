import { z } from 'zod';

/**
 * Protection configuration schema.
 *
 * Design principles:
 *  - Every transformation is an independently toggleable module. The worker's
 *    ProtectionEngine reads exactly these fields; the UI renders exactly these
 *    fields. There is one source of truth for what a "profile" is.
 *  - We only expose transformations we can actually perform (or clearly mark as
 *    planned). No fake switches.
 *  - Presets (STANDARD/STRONG/MAXIMUM) are just named configs; CUSTOM lets the
 *    user edit every field. Presets are defined below so the UI and worker agree.
 */

export const ProfilePreset = z.enum(['standard', 'strong', 'maximum', 'custom']);
export type ProfilePreset = z.infer<typeof ProfilePreset>;

/**
 * What kind of artifact a profile protects. `minecraft` selects a separate,
 * compatibility-first pipeline (plugin detection + keep rules + server load
 * test) that guarantees the output stays a loadable plugin.
 */
export const ProtectionTarget = z.enum(['android', 'jvm', 'minecraft']);
export type ProtectionTarget = z.infer<typeof ProtectionTarget>;

export const MinecraftPlatform = z.enum(['bukkit', 'spigot', 'paper', 'purpur']);
export type MinecraftPlatform = z.infer<typeof MinecraftPlatform>;

/** Minecraft-specific build options (only meaningful when target = minecraft). */
export const MinecraftOptions = z.object({
  platform: MinecraftPlatform.default('paper'),
  /** e.g. "1.21" — informational + picks the load-test server. */
  minecraftVersion: z.string().max(32).nullable().default(null),
  /** e.g. "21" — validated against the plugin's actual bytecode. */
  javaVersion: z.string().max(16).nullable().default(null),
  /**
   * Keep the plugin's public (cross-plugin) API stable. Off = maximum internal
   * protection; the analyzer still always keeps Minecraft-required entry points.
   */
  apiSafeMode: z.boolean().default(true),
  /** Run the isolated server load test as a build gate (§19). */
  loadTest: z.boolean().default(true),
  /**
   * Rename the plugin's entry classes (main / bootstrapper / loader) and rewrite
   * plugin.yml / paper-plugin.yml to match (§18/§43). Off by default — the entry
   * class name is normally kept for maximum safety. When on, the class is renamed
   * by R8 like any internal class while its lifecycle/override method names are
   * preserved, and the descriptor's `main`/`bootstrapper`/`loader` fields are
   * rewritten to the mapped names. The isolated load test (§19) is the safety
   * gate; if it cannot run (no server configured) the rename is reported as
   * NOT VERIFIED rather than claimed as validated.
   */
  renameEntryClasses: z.boolean().default(false),
  /**
   * Automatic per-rename rollback / bisection (§28). Off by default so existing
   * builds are unchanged. When on AND the final load test fails with a
   * rename-correlated error, Bastion re-runs R8 with progressively more class
   * renames rolled back (via keep rules, bisected) to isolate the offending
   * rename(s), keep only those original names, and ship a validated artifact —
   * or fail closed if no passing artifact can be established within budget.
   * Requires the load test to run (it is the validation oracle).
   */
  renameRollback: z.boolean().default(false),
  /**
   * Maximum number of R8 rebuild + load-test attempts the rollback bisection may
   * spend before failing closed (§6). 0 disables rollback regardless of the
   * `renameRollback` flag. Conservative default keeps rebuild cost bounded.
   */
  maxRenameRollbackAttempts: z.number().int().min(0).max(32).default(6),
  /**
   * High-level control-flow / advanced-IR transformation policy (Part 2).
   *  - `existing` (default): use only the existing control-flow engine. Builds
   *    behave exactly as today; the advanced IR subsystem is a no-op.
   *  - `advanced`: route IR-representable methods through the SSA-style IR
   *    pipeline; anything unsupported falls back to the existing engine.
   *  - `adaptive`: choose per method (NONE / EXISTING_CFG / ADVANCED_IR /
   *    IR_PLUS_CFG) from compatibility, reflection risk and complexity.
   * IR emission is always verifier-gated and fail-closed: an unrepresentable or
   * unverifiable method keeps its original bytecode.
   */
  controlFlowEngine: z.enum(['existing', 'advanced', 'adaptive']).default('existing'),
  /**
   * Build the unified reference/reflection graph and reflection-aware rename risk
   * report (Part 1). Analysis-only; does not alter the artifact. Off by default.
   */
  referenceGraphAnalysis: z.boolean().default(false),
  /**
   * Produce a BEFORE vs AFTER metrics comparison of the input and protected jars
   * (Part 3). Analysis-only; does not alter the artifact. Off by default.
   */
  beforeAfterAnalysis: z.boolean().default(false),
  /**
   * Run the local reverse-engineering resistance benchmark (Part 4). Requires
   * external decompilers on the worker; expensive. Off by default. Engines that
   * are not installed are reported UNAVAILABLE — never fabricated.
   */
  resistanceBenchmark: z.boolean().default(false),
  /**
   * Contextually classify constant strings and measure which benefit most from
   * protection (Part 11/12). Analysis-only: reporting metric, does NOT change what
   * the string-encryption pass encrypts. Off by default.
   */
  stringClassification: z.boolean().default(false),
});
export type MinecraftOptions = z.infer<typeof MinecraftOptions>;

export const ProtectionLevel = z.enum(['normal', 'protected', 'maximum']);
export type ProtectionLevel = z.infer<typeof ProtectionLevel>;

/**
 * A targeting rule scopes a transformation intensity to part of the app.
 * `pattern` uses ProGuard/R8 class-spec globbing, e.g. `com.acme.payment.**`.
 */
export const TargetRule = z.object({
  id: z.string(),
  kind: z.enum(['package', 'class', 'method', 'field', 'module', 'file', 'annotation']),
  pattern: z.string().min(1).max(512),
  level: ProtectionLevel,
  note: z.string().max(280).optional(),
});
export type TargetRule = z.infer<typeof TargetRule>;

/** Implemented today via R8 shrinking/optimization + our post-processor. */
export const CodeProtection = z.object({
  /** Rename packages/classes/methods/fields (R8 obfuscation dictionary). */
  identifierRenaming: z.boolean().default(true),
  /** Flatten package hierarchy into a single repackaged namespace. */
  repackageClasses: z.boolean().default(true),
  /**
   * Application mode: obfuscate EVERYTHING (class names + public members),
   * keeping only detected entry points (a `public static void main`) plus the
   * members reflection/serialization/enum/JNI need so the app doesn't break.
   * For a library meant to be imported, leave this off (its public API is kept).
   * Auto-falls back to keeping the public API if no entry point is detected.
   */
  aggressiveObfuscation: z.boolean().default(false),
  /** Remove unreachable code/resources (R8 shrinking). */
  shrinkCode: z.boolean().default(true),
  /** R8 whole-program optimization passes. */
  optimize: z.boolean().default(true),
  /**
   * Control-flow transformation on targeted methods. Implemented as an
   * opt-in bytecode pass in the protection worker; heavier and can grow the
   * DEX, so default off outside MAXIMUM and targeted regions.
   */
  controlFlowObfuscation: z.boolean().default(false),
  /**
   * Route normal returns through narrow synthetic exception handlers. This is
   * the experimental/high-overhead member of the flow suite, so it remains
   * independently opt-in even when controlFlowObfuscation is enabled.
   */
  exceptionReturnObfuscation: z.boolean().default(false),
  /**
   * True control-flow flattening using a seed-deterministic dispatcher/
   * state-machine transformation. The original CFG of an eligible method is
   * dissolved into a central dispatcher switch driven by a synthetic method-local
   * state variable; every original edge becomes an explicit state transition.
   * Applied ONLY to methods that pass strict eligibility (internal, non-lifecycle,
   * no try/catch, synchronized, invokedynamic, monitors, empty-stack block
   * boundaries) AND post-transform BasicVerifier + frame-computation + reparse
   * validation. Fails closed per method (original bytecode restored on any doubt).
   * Heavier and hurts JIT; default OFF and opt-in.
   */
  controlFlowFlattening: z.boolean().default(false),
  /**
   * Selective code virtualization: translate eligible integer methods into a
   * per-build polymorphic VM. Strongest transform; scoped to eligible methods
   * (fail-safe skips anything unsupported). Default off outside MAXIMUM.
   */
  virtualization: z.boolean().default(false),
  /** Candidate selection and VM translation strength. Existing profiles without
   * this field retain the mode implied by their preset. */
  vmMode: z.enum(['conservative', 'balanced', 'aggressive']).optional(),
  /**
   * String/constant protection: move selected string constants behind a
   * decrypt-at-use accessor. Applied to targeted regions to limit overhead.
   */
  stringEncryption: z.boolean().default(false),
  /** Strip source file names + line numbers from stack traces. */
  removeSourceMetadata: z.boolean().default(true),
  /** Overrides the legacy removeSourceMetadata flag when present. */
  debugMetadata: z.enum(['preserve', 'minimal', 'strip']).optional(),
  /** Emit a different obfuscation dictionary per build (build diversification). */
  buildDiversification: z.boolean().default(false),
});
export type CodeProtection = z.infer<typeof CodeProtection>;

export function debugMetadataMode(code: CodeProtection): 'preserve' | 'minimal' | 'strip' {
  return code.debugMetadata ?? (code.removeSourceMetadata ? 'minimal' : 'preserve');
}

export const ResourceProtection = z.object({
  /** Shrink unused resources (R8/AAPT resource shrinking). */
  shrinkResources: z.boolean().default(true),
  /** Obfuscate resource names where the toolchain supports it safely. */
  obfuscateResourceNames: z.boolean().default(false),
  /**
   * Encrypt selected embedded assets/resources (assets/, res/raw/, common data
   * files); the app reads them via BastionResources.load(). Framework files
   * (manifest, arsc, DEX, signatures) are always excluded.
   */
  encryptAssets: z.boolean().default(true),
});
export type ResourceProtection = z.infer<typeof ResourceProtection>;

export const IntegrityProtection = z.object({
  /** Inject an APK signature / package-identity check at runtime. */
  signatureVerification: z.boolean().default(true),
  /** Verify installer / package name matches issued license product. */
  packageIdentityCheck: z.boolean().default(false),
  /** Detect modification of the app's own DEX/resources. */
  tamperDetection: z.boolean().default(true),
  /** Opt-in Minecraft JAR repair after a signed integrity failure. Requires licensing. */
  autoRecovery: z.object({
    enabled: z.boolean().default(false),
    cooldownSeconds: z.number().int().min(300).max(86400).default(3600),
    maxPerDay: z.number().int().min(1).max(10).default(3),
  }).default({}),
  /**
   * What the app does when a check fails. Never destructive — no wipe/brick.
   */
  onTamper: z
    .enum(['warn', 'restrict_feature', 'require_revalidation', 'disable_licensing'])
    .default('require_revalidation'),
});
export type IntegrityProtection = z.infer<typeof IntegrityProtection>;

/**
 * Artifact Fingerprint Minimization: reduces the information a reverse engineer
 * can read out of the FINAL protected jar (build metadata, Maven/Gradle
 * coordinates, vendor manifest fingerprints, build-tool markers, stray Bastion
 * markers) WITHOUT touching bytecode or removing anything the runtime needs.
 * Compatibility-first and conservative: unknown resources are preserved, and the
 * whole pass is transactional (rolls back if the candidate jar fails validation).
 * DEFAULT ON, on EVERY plan: not revealing that a protector (Bastion) was used is a
 * baseline anti-attribution guarantee, not a premium upsell. Toggleable (e.g. for
 * debugging), but on by default for all customers.
 */
export const ArtifactFingerprintMinimization = z.object({
  enabled: z.boolean().default(true),
  /** Remove Maven/Gradle build metadata and manifest build/toolchain attributes. */
  removeBuildMetadata: z.boolean().default(true),
  /** Remove optional dependency metadata (poms, editor junk, optional docs). */
  removeOptionalDependencyMetadata: z.boolean().default(true),
  /** Strip class-level debug/source metadata (delegated to R8 keep-rules). */
  removeDebugMetadata: z.boolean().default(true),
  /** Remove vendor-identifying manifest attributes + build-tool markers. */
  reduceVendorFingerprints: z.boolean().default(true),
  /** Remove stray default Bastion markers (runtime-namespace randomization covers the rest). */
  reduceBastionFingerprints: z.boolean().default(true),
  /** Never remove Bastion licensing runtime resources. */
  preserveLicensingMetadata: z.boolean().default(true),
  /** Never remove Bastion integrity runtime resources. */
  preserveIntegrityMetadata: z.boolean().default(true),
  /** Never drop ServiceLoader descriptors; only rewrite stale provider names. */
  preserveServiceLoader: z.boolean().default(true),
  /** Preserve any resource the classifier cannot positively identify as removable. */
  conservativeUnknownResources: z.boolean().default(true),
});
export type ArtifactFingerprintMinimization = z.infer<typeof ArtifactFingerprintMinimization>;

/** Tier-3 whole-jar payload protection. Transactional and Minecraft-only. */
export const WholeJarEncryption = z.object({
  /** Off by default: unsupported loader layouts are reported and left unchanged. */
  enabled: z.boolean().default(false),
  /** Self-contained mode bundles and activates its loader from the plugin JAR. */
  mode: z.enum(['self_contained', 'startup_agent']).default('self_contained'),
});
export type WholeJarEncryption = z.infer<typeof WholeJarEncryption>;

/** Extension points for the existing Ed25519 licensing runtime. */
export const RemoteLicenseHardening = z.object({
  /** Register the stable, non-PII server fingerprint and check revocation online. */
  enabled: z.boolean().default(false),
  /** Report activation/tamper/integrity events. Never includes full IP or arbitrary PII. */
  telemetry: z.boolean().default(false),
});
export type RemoteLicenseHardening = z.infer<typeof RemoteLicenseHardening>;

/** Per-build JNI driver for small pure integer methods. */
export const NativeAotProtection = z.object({
  enabled: z.boolean().default(false),
  /** Exact JVM selectors (owner#name(IIII)I); empty selects eligible private static methods. */
  sensitiveMethods: z.array(z.string().min(1).max(512)).max(256).default([]),
  /** Remove the Java body and require the build worker's native target at runtime. */
  nativeOnly: z.boolean().default(false),
});
export type NativeAotProtection = z.infer<typeof NativeAotProtection>;

export const ProtectionConfig = z.object({
  preset: ProfilePreset.default('standard'),
  /** Artifact family this profile protects. Defaults to Android for back-compat. */
  target: ProtectionTarget.default('android'),
  code: CodeProtection.default({}),
  resources: ResourceProtection.default({}),
  integrity: IntegrityProtection.default({}),
  /** Final-artifact fingerprint minimization (default ON, every plan; see schema). */
  artifactFingerprintMinimization: ArtifactFingerprintMinimization.default({}),
  wholeJarEncryption: WholeJarEncryption.default({}),
  remoteLicenseHardening: RemoteLicenseHardening.default({}),
  nativeAot: NativeAotProtection.default({}),
  /** Minecraft pipeline options; ignored unless target = minecraft. */
  minecraft: MinecraftOptions.default({}),
  /** Targeted rules override the baseline for specific regions. */
  targets: z.array(TargetRule).default([]),
  /** Extra ProGuard/R8 keep rules authored/accepted by the user. */
  keepRules: z.string().default(''),
});
export type ProtectionConfig = z.infer<typeof ProtectionConfig>;

export function vmModeForConfig(config: ProtectionConfig): 'conservative' | 'balanced' | 'aggressive' {
  return config.code.vmMode ?? (config.preset === 'maximum' ? 'aggressive' : 'balanced');
}

/** Named presets. `custom` starts from `strong` and is then user-edited. */
export const PRESETS: Record<Exclude<ProfilePreset, 'custom'>, ProtectionConfig> = {
  standard: ProtectionConfig.parse({
    preset: 'standard',
    code: { controlFlowObfuscation: false, stringEncryption: false, buildDiversification: false },
    resources: { shrinkResources: true, encryptAssets: true, obfuscateResourceNames: false },
    integrity: { signatureVerification: true, packageIdentityCheck: false, tamperDetection: true },
  }),
  strong: ProtectionConfig.parse({
    preset: 'strong',
    code: { controlFlowObfuscation: false, stringEncryption: true, buildDiversification: true },
    resources: { shrinkResources: true, obfuscateResourceNames: true, encryptAssets: true },
    integrity: { signatureVerification: true, packageIdentityCheck: true, tamperDetection: true },
  }),
  maximum: ProtectionConfig.parse({
    preset: 'maximum',
    code: {
      // Maximum security: full identifier renaming + package flattening +
      // application-mode "obfuscate everything" are all on by default.
      identifierRenaming: true,
      repackageClasses: true,
      aggressiveObfuscation: true,
      controlFlowObfuscation: true,
      virtualization: true,
      vmMode: 'aggressive',
      stringEncryption: true,
      buildDiversification: true,
      debugMetadata: 'strip',
    },
    resources: { shrinkResources: true, obfuscateResourceNames: true, encryptAssets: true },
    integrity: {
      signatureVerification: true,
      packageIdentityCheck: true,
      tamperDetection: true,
      onTamper: 'require_revalidation',
    },
  }),
};

export const presetConfig = (preset: ProfilePreset): ProtectionConfig =>
  preset === 'custom' ? PRESETS.strong : PRESETS[preset];

/**
 * Minecraft plugin presets (§25). Compatibility-first: the pipeline always keeps
 * Minecraft-required entry points; these tune how hard we protect the internals.
 * `aggressiveObfuscation` is intentionally OFF — the Minecraft path derives its
 * own compatibility-aware keeps from the plugin descriptor, not a main() scan.
 */
export type MinecraftPresetName = 'minecraft_safe' | 'minecraft_advanced' | 'minecraft_maximum';

export const MINECRAFT_PRESETS: Record<MinecraftPresetName, ProtectionConfig> = {
  minecraft_safe: ProtectionConfig.parse({
    preset: 'standard',
    target: 'minecraft',
    code: {
      identifierRenaming: true,
      repackageClasses: true,
      controlFlowObfuscation: false,
      virtualization: false,
      stringEncryption: true,
      buildDiversification: false,
    },
    resources: { shrinkResources: true, encryptAssets: true, obfuscateResourceNames: false },
    integrity: { signatureVerification: true, tamperDetection: true, packageIdentityCheck: false },
    minecraft: { apiSafeMode: true, loadTest: true },
  }),
  minecraft_advanced: ProtectionConfig.parse({
    preset: 'strong',
    target: 'minecraft',
    code: {
      identifierRenaming: true,
      repackageClasses: true,
      controlFlowObfuscation: true,
      virtualization: true,
      vmMode: 'balanced',
      stringEncryption: true,
      buildDiversification: true,
      debugMetadata: 'minimal',
    },
    resources: { shrinkResources: true, encryptAssets: true, obfuscateResourceNames: false },
    integrity: { signatureVerification: true, tamperDetection: true, packageIdentityCheck: true },
    minecraft: { apiSafeMode: true, loadTest: true },
  }),
  minecraft_maximum: ProtectionConfig.parse({
    preset: 'maximum',
    target: 'minecraft',
    code: {
      identifierRenaming: true,
      repackageClasses: true,
      // Application mode ("obfuscate everything") on by default at maximum. The
      // Minecraft path still keeps descriptor-required entry points automatically.
      aggressiveObfuscation: true,
      controlFlowObfuscation: true,
      virtualization: true,
      vmMode: 'aggressive',
      stringEncryption: true,
      buildDiversification: true,
      debugMetadata: 'strip',
    },
    resources: { shrinkResources: true, encryptAssets: true, obfuscateResourceNames: false },
    integrity: { signatureVerification: true, tamperDetection: true, packageIdentityCheck: true },
    minecraft: { apiSafeMode: false, loadTest: true },
  }),
};
