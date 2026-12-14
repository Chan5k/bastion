import { createHash } from 'node:crypto';
import { copyFile, cp, mkdir, readFile, readdir, stat, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { createWriteStream } from 'node:fs';
import { delimiter, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { Open } from 'unzipper';
import archiverImport from 'archiver';
import type {
  EngineContext,
  ProtectOutcome,
  ToolchainRunner,
  ValidateOutcome,
} from '@bastion/protection-engine';
import { emptyMetrics } from '@bastion/protection-engine';
import { debugMetadataMode, vmModeForConfig, type CompatibilityWarning, type MinecraftCompatibility } from '@bastion/shared';
import {
  collectProgramInputs,
  runR8,
  writeObfuscationDictionary,
  type R8Env,
} from './r8-runner.js';
import { protectJarStrings, sanitizeJar, stringProtectorAvailable } from './string-protector.js';
import { virtualizeJar, virtualizerAvailable } from './virtualizer.js';
import { controlFlowJar, controlFlowAvailable } from './controlflow.js';
import { advancedIrJar, advancedIrAvailable } from './advanced-ir.js';
import { flattenJar, flatteningAvailable, type FlatteningResult } from './flattening.js';
import {
  protectPluginResources,
  shrinkPluginResources,
  resourceProtectorAvailable,
} from './resources.js';
import {
  generateIntegrityManifest,
  injectIntegrityHook,
  integrityToolAvailable,
  verifyJarIntegrity,
} from './integrity.js';
import { jarVerifierAvailable, verifyProtectedJar } from './jar-verify.js';
import { buildAuxClasspath, registerCriticalRuntimes, withAuxClasspath } from './aux-classpath.js';
import { injectLicense, licenseInjectorAvailable, runLicenseSelfTest } from './licensing.js';
import {
  analyzePluginJar,
  buildMinecraftCompatibility,
  readJarEntries,
  runServerLoadTest,
} from './minecraft/index.js';
import {
  parseR8ClassRenameMap,
  rewriteDescriptorEntryClasses,
  bisectRenameRollback,
  classifyLoadTestFailure,
  extractRenameCandidates,
  rollbackKeepRules,
  scanSemanticLeakage,
  resolvePluginDependency,
  findLocalPluginDependency,
} from '@bastion/minecraft-analyzer';
import type { LoadTestResult, RenameRollbackSummary } from '@bastion/shared';
import {
  generateRuntimeDescriptor,
  type GeneratedRuntimeDescriptor,
} from './fingerprint-reduction.js';
import { scanJarFingerprints, type VendorFingerprintReport } from './fingerprint-scanner.js';
import {
  minimizeArtifactFingerprints,
  type FingerprintMinimizationReport,
} from './artifact-fingerprint.js';
import { nativeAotAvailability, wholeJarLoaderAvailability } from './tier3-hardening.js';
import { packWholeJar } from './wholejar-loader.js';
import { nativeDriverJar } from './native-driver.js';

/** Result of one isolated rollback rebuild (§28). */
interface RollbackRebuild {
  jarPath: string;
  mappingPath: string;
  renamedClasses: number;
  renamedMembers: number;
  loadTest: LoadTestResult;
}

export interface LicensingPayload {
  enabled: boolean;
  licenseId: string;
  licenseKey: string;
  keyId?: string;
  publicKeyRaw: string;
  signIntegrityPayload?: (payload: string) => Promise<string>;
  issueWholeJarKey?: () => Promise<string>;
  token: string;
  validationUrl: string;
}

/**
 * Android/R8 toolchain runner. Three modes, chosen by what's installed and what
 * was uploaded:
 *
 *   'gradle-r8'  — source project + Android SDK: run the real Gradle release
 *                  build with our keep rules injected. Gradle drives R8 and
 *                  produces a real APK/AAB + mapping.
 *   'r8-direct'  — R8_JAR present and the workspace has JVM inputs (jars / class
 *                  trees): run R8 directly to obfuscated DEX + real mapping.
 *   'simulation' — test/development-only placeholder output. Production always
 *                  fails closed when no compatible real toolchain is available.
 *
 * The chosen mode is decided per build in runProtection(), not at construction,
 * because it depends on the uploaded input as well as the environment.
 */
export interface ToolchainEnv {
  r8Jar?: string;
  androidJar?: string;
  androidSdkRoot?: string;
  javaHome?: string;
  gradleUserHome?: string;
  requireRealToolchain?: boolean;
  minApi?: number;
  /** Home dir of the string-protection tool (string-protector.jar + lib/). */
  stringProtectorHome?: string;
  licensing?: LicensingPayload | null;
}

const archiver = archiverImport as unknown as (
  format: string,
  opts?: object,
) => import('archiver').Archiver;

export class AndroidToolchain implements ToolchainRunner {
  private lastMode: 'gradle-r8' | 'r8-direct' | 'simulation' = 'simulation';
  /** Per-build seed used for the obfuscation dictionary (polymorphism). */
  buildSeed = '';
  /** Methods virtualized in the last protect() run (for the security report). */
  virtualizedMethods = 0;
  /** Methods control-flow-obfuscated in the last protect() run. */
  controlFlowMethods = 0;
  /** Data-flow substitutions applied by the control-flow pass in the last run. */
  dataFlowTransforms = 0;
  /** Applied/rolled-back counts for the five flow-obfuscation families. */
  flowRangeTransforms = 0;
  flowConditionTransforms = 0;
  flowExceptionTransforms = 0;
  flowExceptionReturnTransforms = 0;
  flowSwitchTransforms = 0;
  flowTransformsRolledBack = 0;
  /** Pure integer methods lifted into the per-build JNI driver. */
  nativeDriverMethods = 0;
  nativeDriverTarget = '';
  nativeDriverBytes = 0;
  /** Methods transformed by the advanced-IR emitter in the last protect() run. */
  advancedIrMethods = 0;
  /** Methods the advanced-IR emitter skipped (unsafe/unverifiable) in the last run. */
  advancedIrSkipped = 0;
  /** Aggregate control-flow flattening result for the last protect() run (null = pass not run). */
  flattening: FlatteningResult | null = null;
  /** True when the standalone (license-free) integrity onEnable guard will be injected. */
  private willInjectIntegrityHook = false;
  /** Resource/asset files encrypted in the last protect() run. */
  protectedResources = 0;
  /** Resource/asset files stripped in the last protect() run. */
  shrunkResources = 0;
  /** Integrity protection components injected in the last protect() run. */
  integrityComponents = 0;
  /** Artifact fingerprint minimization report from the last run (null = not run). */
  fingerprintMinimization: FingerprintMinimizationReport | null = null;
  /** String constants encrypted in the last protect() run. */
  stringsProtected = 0;
  /** Minecraft compatibility + load-test result from the last run (if any). */
  minecraft: MinecraftCompatibility | null = null;
  /** Cached plugin analysis for the current minecraft build. */
  private mcAnalysis: Awaited<ReturnType<typeof analyzePluginJar>> | null = null;
  /** Whether entry classes were made renamable for the current minecraft build. */
  private renameEntryClasses = false;
  /** Licensing configuration for this build (if any). */
  licensing: LicensingPayload | null = null;

  constructor(private readonly env: ToolchainEnv) {
    this.licensing = env.licensing ?? null;
  }

  toolVersions(): Record<string, string> {
    return {
      mode: this.lastMode,
      r8: this.env.r8Jar && existsSync(this.env.r8Jar) ? 'installed' : 'absent',
      androidSdk: this.env.androidSdkRoot ? 'configured' : 'absent',
    };
  }

  async runProtection(ctx: EngineContext, keepRules: string): Promise<ProtectOutcome> {
    if (
      process.env.NODE_ENV === 'production' &&
      this.licensing?.enabled &&
      !this.licensing.signIntegrityPayload
    ) {
      throw Object.assign(new Error('Production integrity signing service is unavailable.'), {
        code: 'integrity_signing_unavailable',
      });
    }
    await mkdir(ctx.outputDir, { recursive: true });
    const rulesPath = join(ctx.workspaceDir, 'bastion-keep.pro');
    await writeFile(rulesPath, keepRules, 'utf8');
    if (ctx.seed) {
      this.buildSeed = String(ctx.seed);
      await writeObfuscationDictionary(
        ctx.workspaceDir,
        ctx.config.code.buildDiversification,
        String(ctx.seed),
      );
    } else {
      this.buildSeed = await writeObfuscationDictionary(
        ctx.workspaceDir,
        ctx.config.code.buildDiversification,
      );
    }
    await ctx.log('protecting', 'info', `Wrote ${keepRules.split('\n').length} keep-rule lines.`);

    const r8Available = !!this.env.r8Jar && existsSync(this.env.r8Jar);
    const hasGradle =
      !!this.env.androidSdkRoot &&
      (existsSync(join(ctx.inputDir, 'gradlew')) || existsSync(join(ctx.inputDir, 'gradlew.bat')));

    if (hasGradle) {
      if (ctx.config.wholeJarEncryption.enabled) {
        throw Object.assign(new Error('Whole-jar loader protection requires a compiled Minecraft plugin JAR input.'), {
          code: 'wholejar_loader_unsupported_input',
        });
      }
      this.lastMode = 'gradle-r8';
      return this.runGradle(ctx, rulesPath);
    }
    if (r8Available) {
      const inputs = await collectProgramInputs(ctx.inputDir);
      if (inputs.length > 0) {
        this.lastMode = 'r8-direct';
        const pluginJar = inputs.find((path) => path.endsWith('.jar'));
        const dependencyJars: string[] = [];
        if (pluginJar) {
          const plugin = await analyzePluginJar(pluginJar);
          if (plugin.isPlugin) {
            for (const dependency of [...new Set(plugin.descriptor?.depend ?? [])]) {
              let jar: string;
              try {
                jar = await resolvePluginDependency(dependency, {
                  allowSyntheticMocks: false,
                  log: (message) => ctx.log('protecting', 'info', message),
                });
              } catch (error) {
                throw Object.assign(new Error(
                  `Required Minecraft dependency '${dependency}' is unavailable for bytecode verification: ${error instanceof Error ? error.message : String(error)}`,
                ), { code: 'toolchain_unavailable' });
              }
              dependencyJars.push(jar);
              await ctx.log('protecting', 'info', `Loaded required plugin dependency '${dependency}' for bytecode verification.`);
            }
            for (const dependency of [...new Set(plugin.descriptor?.softDepend ?? [])]) {
              const jar = await findLocalPluginDependency(dependency, {
                log: (message) => ctx.log('protecting', 'info', message),
              });
              if (jar && !dependencyJars.includes(jar)) dependencyJars.push(jar);
            }
          }
        }
        return withAuxClasspath(dependencyJars, () => this.runR8Direct(ctx, rulesPath, inputs));
      }
      await ctx.log(
        'protecting',
        'warn',
        'R8 is installed but the upload contains no JVM inputs (.jar / compiled classes) to obfuscate directly. Upload a Gradle source project (with the Android SDK configured) or a JVM/AAR artifact for real R8 protection.',
      );
    }
    this.lastMode = 'simulation';
    if (this.env.requireRealToolchain || process.env.NODE_ENV === 'production') {
      throw Object.assign(
        new Error(
          'No compatible production toolchain is available for this input. Upload a JVM JAR/AAR, or configure the Android SDK for a Gradle source project.',
        ),
        { code: 'toolchain_unavailable' },
      );
    }
    return this.runSimulated(ctx, keepRules);
  }

  /**
   * Detect an application entry point: any class whose constant pool contains
   * both the name `main` and the descriptor `([Ljava/lang/String;)V`. A cheap,
   * reliable heuristic for the jar-direct path (no full class parse needed).
   */
  private async hasMainMethod(inputs: string[]): Promise<boolean> {
    for (const jar of inputs) {
      if (!jar.endsWith('.jar') && !jar.endsWith('.aar')) continue;
      try {
        const dir = await Open.file(jar);
        for (const f of dir.files) {
          if (f.type !== 'File' || !f.path.endsWith('.class')) continue;
          const bytes = await f.buffer();
          const s = bytes.toString('latin1');
          if (s.includes('([Ljava/lang/String;)V') && s.includes('main')) return true;
        }
      } catch {
        /* ignore unreadable jars */
      }
    }
    return false;
  }

  // --- real R8 on JVM inputs ------------------------------------------------
  private async runR8Direct(
    ctx: EngineContext,
    rulesPath: string,
    inputs: string[],
  ): Promise<ProtectOutcome> {
    const warnings: CompatibilityWarning[] = [];
    // Safety keeps prevent obfuscation from breaking reflection / serialization
    // / enums / JNI — added whenever we auto-generate rules (aggressive or not).
    const SAFETY_KEEPS = [
      '# ---- generated: correctness-preserving keeps ----',
      '-keepattributes *Annotation*, Signature, InnerClasses, EnclosingMethod, Exceptions',
      // R8 can discard an annotation even when its target class survives and
      // -keepattributes is set. Runtime frameworks (including plugin capability
      // registries) discover these targets through reflection, so make them
      // explicit roots while still allowing their names to be obfuscated.
      '-keep,allowobfuscation @interface * { *; }',
      '-keep,allowobfuscation @* class *',
      '-keepclassmembers,allowobfuscation class * { @* <methods>; @* <fields>; }',
      '-keepclassmembers enum * { public static **[] values(); public static ** valueOf(java.lang.String); }',
      '-keepclasseswithmembernames class * { native <methods>; }',
      '-keepclassmembers class * implements java.io.Serializable {',
      '    static final long serialVersionUID;',
      '    private static final java.io.ObjectStreamField[] serialPersistentFields;',
      '    private void writeObject(java.io.ObjectOutputStream);',
      '    private void readObject(java.io.ObjectInputStream);',
      '    java.lang.Object writeReplace();',
      '    java.lang.Object readResolve();',
      '}',
      '',
    ].join('\n');

    let minecraft = ctx.config.target === 'minecraft';
    let minecraftLibraries: string[] = [];
    this.mcAnalysis = null;
    this.minecraft = null;

    // Auto-detect Minecraft plugin from jar descriptors even if profile target was 'android'/'jvm'
    const pluginJarCandidate = inputs.find((p) => p.endsWith('.jar'));
    if (!minecraft && pluginJarCandidate) {
      try {
        const probe = await analyzePluginJar(pluginJarCandidate);
        if (probe.isPlugin) minecraft = true;
      } catch {}
    }
    if (ctx.config.wholeJarEncryption.enabled && !minecraft) {
      throw Object.assign(new Error('Whole-jar loader protection requires a Bukkit/Paper plugin JAR.'), {
        code: 'wholejar_loader_unsupported_input',
      });
    }

    // Standalone integrity guard (no licensing): inject the onEnable self-check
    // when integrity is enabled, licensing is NOT, and this is a Minecraft plugin.
    const licenseEnabled = Boolean(this.licensing && this.licensing.enabled);
    if (ctx.config.wholeJarEncryption.enabled &&
        (!licenseEnabled || !this.licensing?.issueWholeJarKey)) {
      throw Object.assign(new Error(
        'Whole-jar protection requires an active license and the online loader key service.'), {
        code: 'wholejar_online_key_unavailable',
      });
    }
    this.willInjectIntegrityHook =
      !licenseEnabled &&
      minecraft &&
      (ctx.config.integrity.signatureVerification || ctx.config.integrity.tamperDetection);

    // If licensing is enabled OR the standalone integrity guard will be injected,
    // preserve the BastionLicensing runtime (both host checkOrHalt/checkIntegrityOnly).
    let licensingKeeps = '';
    if (licenseEnabled || this.willInjectIntegrityHook) {
      licensingKeeps =
        '\n# ---- licensing/integrity runtime linkage ----\n-dontwarn bastion.**\n';
    }
    licensingKeeps +=
      '\n# ---- bastion runtime keeps ----\n-keep class bastion.BastionResources { public static *; }\n-dontwarn bastion.BastionResources\n';

    if (minecraft) {
      // Minecraft path: derive compatibility-aware keeps from the plugin
      // descriptor instead of scanning for main(). Never ship a plugin that
      // cannot load — fail the build before doing any work if it isn't valid.
      const pluginJar = inputs.find((p) => p.endsWith('.jar')) ?? inputs[0]!;
      // Entry-class renaming (§18/§43) is opt-in and only sound when the isolated
      // load test can validate it — a renamed main that fails to load would
      // otherwise ship unverified. If requested without a validating load test we
      // still honor it but flag it as NOT VERIFIED (§32).
      const renameEntryClasses = ctx.config.minecraft.renameEntryClasses === true;
      if (renameEntryClasses && !ctx.config.minecraft.loadTest) {
        throw Object.assign(
          new Error('Entry-class renaming requires the Minecraft server load test. Enable it or disable entry-class renaming.'),
          { code: 'build_failed' },
        );
      }
      const vmMode = vmModeForConfig(ctx.config);
      const initialAnalysis = await analyzePluginJar(pluginJar, { renameEntryClasses, vmMode });
      if (ctx.config.integrity.autoRecovery.enabled) {
        if (initialAnalysis.descriptor?.bootstrapper || initialAnalysis.descriptor?.loader) {
          throw Object.assign(new Error(
            'Auto-recovery does not support Paper bootstrapper or loader classes before the main-class guard.'),
          { code: 'build_failed' });
        }
        const mainEntry = `${initialAnalysis.descriptor?.main?.replaceAll('.', '/')}.class`;
        const entries = await readJarEntries(pluginJar);
        if (entries.some((entry) => entry.path.startsWith('META-INF/versions/') &&
            entry.path.endsWith(`/${mainEntry}`))) {
          throw Object.assign(new Error(
            'Auto-recovery does not support versioned main classes before the main-class guard.'),
          { code: 'build_failed' });
        }
      }
      // An exact API bytecode catalog lets the analyzer keep only actual
      // override names. A missing/mismatched catalog leaves its conservative
      // public-member boundary rules in place.
      const apiVersion = ctx.config.minecraft.minecraftVersion || initialAnalysis.descriptor?.apiVersion || undefined;
      const bundled = bundledMinecraftLibraries(apiVersion);
      const apiJar = resolve(process.env.BASTION_MINECRAFT_API_JAR || bundled.apiJar);
      if (!existsSync(apiJar)) {
        throw Object.assign(new Error(`Minecraft API library is missing: ${apiJar}`), {
          code: 'toolchain_unavailable',
        });
      }
      minecraftLibraries = [apiJar];
      if (existsSync(bundled.adventureKeyJar)) minecraftLibraries.push(bundled.adventureKeyJar);
      await ctx.log('protecting', 'info',
        `R8 type hierarchy: ${apiJar.split(/[\\/]/).pop()} (target ${apiVersion ?? 'unspecified'}).`);
      // Operators can supply the plugin's other external dependencies here.
      for (const entry of buildAuxClasspath(pluginJar).split(delimiter)) {
        if (entry && resolve(entry) !== resolve(pluginJar) && !minecraftLibraries.includes(entry)) {
          minecraftLibraries.push(entry);
        }
      }
      const externalEntries = await readJarEntries(apiJar);
      if (existsSync(bundled.adventureKeyJar)) {
        externalEntries.push(...await readJarEntries(bundled.adventureKeyJar).catch(() => []));
      }
      const analysis = externalEntries.length > 0
        ? await analyzePluginJar(pluginJar, { renameEntryClasses, vmMode, externalEntries })
        : initialAnalysis;
      this.mcAnalysis = analysis;
      this.renameEntryClasses = renameEntryClasses;
      if (!analysis.isPlugin) {
        throw Object.assign(
          new Error(
            'Not a Minecraft plugin: no plugin.yml or paper-plugin.yml with a main class was found.',
          ),
          { code: 'build_failed' },
        );
      }
      const fatal = analysis.warnings.find((w) => w.severity === 'error');
      if (fatal) throw Object.assign(new Error(fatal.message), { code: 'build_failed' });

      const shadedCount = analysis.shadedLibraryPackages?.length ?? 0;
      await ctx.log(
        'protecting',
        'info',
        `Minecraft plugin detected: ${analysis.descriptor?.name ?? 'unnamed'} (${analysis.platform}, Java ${analysis.javaVersion ?? '?'}); ${analysis.classCount} classes, ${analysis.dispositions.filter((d) => d.action !== 'protect').length} kept for compatibility${shadedCount > 0 ? `, ${shadedCount} shaded library package(s) detected` : ''}.`,
      );
      const generated =
        '\n# ---- generated: minecraft plugin keeps ----\n' +
        analysis.keepRules.join('\n') +
        '\n' +
        SAFETY_KEEPS +
        licensingKeeps;
      // Include any user keeps/targets on top of the generated MC keeps.
      await writeFile(rulesPath, (await readFile(rulesPath, 'utf8')) + generated, 'utf8');
    } else if (ctx.config.keepRules.trim() === '' && ctx.config.targets.length === 0) {
      const aggressive = ctx.config.code.aggressiveObfuscation;
      const hasEntryPoint = aggressive ? await this.hasMainMethod(inputs) : false;
      let generated: string;
      if (aggressive && hasEntryPoint) {
        // Application mode: obfuscate everything, keep only entry points + safety.
        generated =
          '\n# ---- generated: application mode (obfuscate all, keep entry points) ----\n' +
          '-keepclasseswithmembers public class * { public static void main(java.lang.String[]); }\n' +
          SAFETY_KEEPS;
        await ctx.log(
          'protecting',
          'info',
          'Application mode: obfuscating class names + members, keeping only entry points.',
        );
      } else {
        // Library mode (or aggressive with no entry point): keep the public API
        // so external callers still work and R8 doesn't strip everything.
        generated =
          '\n# ---- generated: library public-API keep ----\n' +
          '-keep public class * { public protected *; }\n' +
          SAFETY_KEEPS;
        if (aggressive) {
          warnings.push({
            code: 'aggressive.no_entry_point',
            severity: 'warning',
            message:
              'Application mode was requested but no public static main() was found — kept the public API to avoid an unusable artifact.',
            suggestion:
              'Provide keep rules for your real entry points to obfuscate the public API safely.',
          });
        }
        await ctx.log(
          'protecting',
          'info',
          aggressive
            ? 'No entry point detected — kept the public API (library default) with correctness keeps.'
            : 'No keep rules or targets set — keeping the public API and obfuscating internals (library default).',
        );
      }
      await writeFile(rulesPath, (await readFile(rulesPath, 'utf8')) + generated, 'utf8');
    } else {
      // User provided rules/targets — respect them, but still add safety keeps.
      await writeFile(rulesPath, (await readFile(rulesPath, 'utf8')) + '\n' + SAFETY_KEEPS, 'utf8');
    }

    // R8 obfuscates/shrinks/optimizes by DEFAULT. Gate each on the (plan-clamped)
    // config so lower plans don't silently receive renaming/shrinking they aren't
    // entitled to — a free plan (string protection only) must NOT rename classes.
    const r8Flags: string[] = [];
    const appliedTransformIds: string[] = [];
    const unloadedTechniques: Array<{ transform: string; reason: string }> = [];
    const wholeJarEnabled = ctx.config.wholeJarEncryption.enabled;
    let wholeJarAgent: string | undefined;
    let wholeJarTool: string | undefined;
    let preEncryptionJar: string | undefined;
    if (wholeJarEnabled) {
      const availability = wholeJarLoaderAvailability();
      if (!availability.available || !availability.tool) {
        throw Object.assign(new Error(availability.reason), {
          code: 'wholejar_loader_unavailable',
        });
      }
      wholeJarTool = resolve(availability.tool);
      if (ctx.config.wholeJarEncryption.mode === 'startup_agent') wholeJarAgent = wholeJarTool;
    }
    if (ctx.config.code.identifierRenaming) {
      appliedTransformIds.push('identifier-renaming');
    } else {
      // Turn off ALL R8 renaming (classes, members, packages). String protection
      // (a separate ASM pass) still runs when the plan allows it.
      r8Flags.push('-dontobfuscate');
      unloadedTechniques.push({
        transform: 'Identifier Renaming',
        reason: 'Disabled in build profile / plan',
      });
    }
    if (ctx.config.code.shrinkCode) appliedTransformIds.push('code-shrinking');
    else r8Flags.push('-dontshrink');
    if (ctx.config.code.optimize) appliedTransformIds.push('optimization');
    else r8Flags.push('-dontoptimize');
    if (debugMetadataMode(ctx.config.code) !== 'preserve') appliedTransformIds.push('remove-source-metadata');
    if (r8Flags.length > 0) {
      await writeFile(
        rulesPath,
        (await readFile(rulesPath, 'utf8')) +
          '\n# ---- config/plan gating of R8 core ----\n' +
          r8Flags.join('\n') +
          '\n',
        'utf8',
      );
    }
    let r8Inputs = inputs;

    // Use build diversification seed if available, or generate a fresh seed
    if (ctx.seed) {
      this.buildSeed = String(ctx.seed);
    } else if (this.mcAnalysis?.diversificationPlan?.seed) {
      this.buildSeed = this.mcAnalysis.diversificationPlan.seed;
    }
    if (!this.buildSeed) {
      this.buildSeed =
        'BAS-' +
        createHash('sha256')
          .update(String(Date.now()))
          .digest('hex')
          .substring(0, 12)
          .toUpperCase();
    }
    if (ctx.config.code.buildDiversification) {
      appliedTransformIds.push('build-diversification');
    } else {
      unloadedTechniques.push({
        transform: 'Build Diversification',
        reason: 'Disabled in build profile / configuration',
      });
    }

    // Generate deterministic internal runtime descriptor based on build seed and base package
    const basePkg =
      minecraft && this.mcAnalysis?.descriptor?.main
        ? this.mcAnalysis.descriptor.main.split('.').slice(0, -1).join('.')
        : undefined;
    const runtimeDesc = generateRuntimeDescriptor({
      seed: this.buildSeed,
      basePackage: basePkg,
    });
    registerCriticalRuntimes(ctx.config.integrity.autoRecovery.enabled ? [runtimeDesc.licensingClass] : []);
    if (ctx.config.integrity.autoRecovery.enabled) {
      await ctx.log('protecting', 'info', 'Recovery runtime policy: crypto/protocol/filesystem/control use the minimal safe tier; identifier renaming and string protection remain enabled. Structural CFG, IR, VM and JNI lifting exclude this runtime.');
    }
    // The VM/string/resource runtimes use encrypted reflective class and member
    // lookups. Keep those exact members, but let R8 rename the licensing runtime's
    // implementation methods. Its three self-test members are retained below
    // with allowobfuscation, so the mapping remains authoritative.
    const reflectiveRuntimeKeeps = [
      runtimeDesc.vmClass,
      runtimeDesc.stringsClass,
      runtimeDesc.resourcesClass,
    ].map((name) => `-keep class ${name.replace(/\//g, '.')} { *; }`).join('\n');
    await writeFile(
      rulesPath,
      (await readFile(rulesPath, 'utf8')) +
        `\n# ---- generated runtime reflective linkage ----\n${reflectiveRuntimeKeeps}\n`,
      'utf8',
    );
    if (licenseEnabled || this.willInjectIntegrityHook) {
      const runtimeClass = runtimeDesc.licensingClass.replace(/\//g, '.');
      await writeFile(
        rulesPath,
        (await readFile(rulesPath, 'utf8')) +
          `\n# ---- relocated licensing/integrity runtime: retain self-test API, allow renaming ----\n` +
          `-keep class ${runtimeClass}\n` +
          `-keepclassmembers,allowobfuscation class ${runtimeClass} {\n` +
          '    public static java.lang.String verifyLocal(java.lang.String,java.lang.String,java.lang.String,java.lang.String);\n' +
          '    public static java.lang.String LICENSE_TOKEN_DATA;\n' +
          '    public static java.lang.String PUBLIC_KEY_DATA;\n' +
          '}\n',
        'utf8',
      );
    }
    appliedTransformIds.push('vendor-fingerprint-reduction');

    // 1. Resource Shrinking Pass (removes safe-to-remove bloat/unreferenced resources)
    if (ctx.config.resources.shrinkResources) {
      let safePaths = this.mcAnalysis?.resourceShrinking?.safeToRemovePaths ?? [];
      const rEnv = { home: this.env.stringProtectorHome, javaHome: this.env.javaHome };
      if (resourceProtectorAvailable(rEnv)) {
        const jars = r8Inputs.filter((p) => p.endsWith('.jar') || p.endsWith('.aar'));
        if (jars.length > 0) {
          if (safePaths.length === 0) {
            safePaths = await discoverGenericShrinkableResources(jars);
          }
          if (safePaths.length > 0) {
            const next: string[] = [];
            let total = 0;
            for (const jar of jars) {
              const out = join(ctx.workspaceDir, `shrunk-${jar.split(/[\\/]/).pop()}`);
              total += await shrinkPluginResources(ctx, rEnv, jar, out, safePaths);
              next.push(out);
            }
            r8Inputs = [...next, ...r8Inputs.filter((p) => !jars.includes(p))];
            if (total > 0) appliedTransformIds.push('resource-shrinking');
            this.shrunkResources = total;
          }
        }
        if (this.shrunkResources === 0) {
          await ctx.log(
            'protecting',
            'info',
            'Resource shrinking: removed 0 resources; retained the original resources.',
          );
        }
      } else {
        unloadedTechniques.push({
          transform: 'Resource Shrinking',
          reason: 'Resource protector tool binary unavailable on worker',
        });
      }
    } else {
      unloadedTechniques.push({
        transform: 'Resource Shrinking',
        reason: 'Disabled in build profile / configuration',
      });
    }

    // 2. Resource/asset encryption pass (AES-256-GCM, before R8).
    if (ctx.config.resources.encryptAssets) {
      const rEnv = { home: this.env.stringProtectorHome, javaHome: this.env.javaHome };
      if (resourceProtectorAvailable(rEnv)) {
        const jars = r8Inputs.filter((p) => p.endsWith('.jar') || p.endsWith('.aar'));
        if (jars.length > 0) {
          const next: string[] = [];
          let total = 0;
          const approved = this.mcAnalysis?.resourceEncryption?.encryptablePaths;
          for (const jar of jars) {
            const out = join(ctx.workspaceDir, `res-${jar.split(/[\\/]/).pop()}`);
            total += await protectPluginResources(ctx, rEnv, jar, out, {
              seed: this.buildSeed,
              approvedPaths: approved,
              resourcesClass: runtimeDesc.resourcesClass,
            });
            next.push(out);
          }
          r8Inputs = [...next, ...r8Inputs.filter((p) => !jars.includes(p))];
          if (total > 0) appliedTransformIds.push('resource-protection');
          this.protectedResources = total;
        }
      } else {
        unloadedTechniques.push({
          transform: 'Resource / Asset Encryption',
          reason: 'Resource protector tool binary unavailable on worker',
        });
      }
      if (this.protectedResources === 0) {
        unloadedTechniques.push({
          transform: 'Resource / Asset Encryption',
          reason: 'No unencrypted eligible assets found in archive',
        });
      }
    } else {
      unloadedTechniques.push({
        transform: 'Resource / Asset Encryption',
        reason: 'Disabled in build profile / configuration',
      });
    }

    // 3. License injection pass (ASM), before virtualization, CFG, string, and R8.
    if (this.licensing && this.licensing.enabled) {
      const lEnv = { home: this.env.stringProtectorHome, javaHome: this.env.javaHome };
      if (licenseInjectorAvailable(lEnv)) {
        const jars = r8Inputs.filter((p) => p.endsWith('.jar') || p.endsWith('.aar'));
        if (jars.length > 0) {
          const next: string[] = [];
          for (const jar of jars) {
            const out = join(ctx.workspaceDir, `lic-${jar.split(/[\\/]/).pop()}`);
            const injected = await injectLicense(ctx, lEnv, jar, out, {
              publicKeyB64: this.licensing.publicKeyRaw,
              token: this.licensing.token,
              validationUrl: this.licensing.validationUrl,
              mainClass:
                minecraft && this.mcAnalysis?.descriptor?.main
                  ? this.mcAnalysis.descriptor.main
                  : undefined,
              licensingClass: runtimeDesc.licensingClass,
              tokenPath: runtimeDesc.licenseResourcePath,
              integrityPath: runtimeDesc.integrityResourcePath,
              onTamper: ctx.config.integrity.onTamper,
              remoteHardening: ctx.config.remoteLicenseHardening.enabled,
              telemetry: ctx.config.remoteLicenseHardening.telemetry,
              requireSignedIntegrity: ctx.config.integrity.autoRecovery.enabled,
              autoRecovery: ctx.config.integrity.autoRecovery.enabled,
              embedOnly: wholeJarEnabled,
            });
            if (!injected) {
              throw Object.assign(
                new Error('Licensing runtime could not be injected into the artifact.'),
                {
                  code: 'license_injection_failed',
                },
              );
            }
            next.push(out);
          }
          r8Inputs = [...next, ...r8Inputs.filter((p) => !jars.includes(p))];
          appliedTransformIds.push('license-injection');
        }
      } else {
        throw Object.assign(
          new Error('Licensing was requested but the license injector is unavailable.'),
          {
            code: 'license_tool_unavailable',
          },
        );
      }
    } else {
      unloadedTechniques.push({
        transform: 'Licensing & Entitlements',
        reason: 'No license token configured for this build',
      });
    }

    // 3b. Standalone integrity guard (no licensing). Injects the runtime + an
    // onEnable self-check so the on-tamper policy is enforced without a license.
    // Runs before R8; the integrity manifest (final step) covers the injected
    // runtime. Fail-safe: the injector leaves classes unchanged on any error.
    if (this.willInjectIntegrityHook) {
      const iEnv = { home: this.env.stringProtectorHome, javaHome: this.env.javaHome };
      if (integrityToolAvailable(iEnv)) {
        const jars = r8Inputs.filter((p) => p.endsWith('.jar') || p.endsWith('.aar'));
        if (jars.length > 0) {
          const next: string[] = [];
          let hooks = 0;
          for (const jar of jars) {
            const out = join(ctx.workspaceDir, `ig-${jar.split(/[\\/]/).pop()}`);
            hooks += await injectIntegrityHook(ctx, iEnv, jar, out, {
              onTamper: ctx.config.integrity.onTamper,
              integrityPath: runtimeDesc.integrityResourcePath,
              mainClass: this.mcAnalysis?.descriptor?.main ?? undefined,
              runtimeClass: runtimeDesc.licensingClass,
            });
            next.push(out);
          }
          r8Inputs = [...next, ...r8Inputs.filter((p) => !jars.includes(p))];
          if (hooks === 0) {
            throw Object.assign(
              new Error(
                'Integrity enforcement could not be attached to a plugin lifecycle method.',
              ),
              {
                code: 'integrity_hook_missing',
              },
            );
          }
          appliedTransformIds.push('integrity-runtime-guard');
        }
      } else {
        throw Object.assign(
          new Error('Integrity enforcement was requested but the integrity tool is unavailable.'),
          {
            code: 'integrity_tool_unavailable',
          },
        );
      }
    }

    // 3c. Lift eligible methods before the VM can consume their bytecode.
    // The helper retains its name through R8 so the JNI symbol keeps linking.
    if (ctx.config.nativeAot.enabled) {
      const availability = nativeAotAvailability();
      const jars = r8Inputs.filter((path) => path.endsWith('.jar'));
      if (ctx.config.target === 'android') {
        unloadedTechniques.push({
          transform: 'Native Driver Hardening',
          reason: 'JNI desktop/server driver is not an Android NDK library',
        });
      } else if (!availability.available) {
        unloadedTechniques.push({
          transform: 'Native Driver Hardening',
          reason: availability.reason,
        });
      } else if (jars.length === 0) {
        unloadedTechniques.push({
          transform: 'Native Driver Hardening',
          reason: 'No JVM JAR input found',
        });
      } else {
        const next: string[] = [];
        const driverKeeps: string[] = [];
        for (const [index, jar] of jars.entries()) {
          const out = join(ctx.workspaceDir, `native-${jar.split(/[\\/]/).pop()}`);
          const jarSeed = `${this.buildSeed}:${index}`;
          const result = await nativeDriverJar(
            ctx,
            { home: this.env.stringProtectorHome, javaHome: this.env.javaHome },
            jar,
            out,
            jarSeed,
            ctx.config.nativeAot.sensitiveMethods,
            ctx.config.nativeAot.nativeOnly,
          );
          if (result.lifted > 0) {
            const token = createHash('sha256').update(jarSeed).digest('hex').substring(0, 16);
            const driverClass = `p${token.substring(0, 8)}.D${token.substring(8)}`;
            driverKeeps.push(`-keep class ${driverClass} { *; }`);
            for (const selector of result.liftedSelectors) {
              const match = /^([^#]+)#([^()]+)\((I{1,4})\)I$/.exec(selector);
              if (!match) throw new Error(`Unexpected native driver selector: ${selector}`);
              const owner = match[1]!.replace(/\//g, '.');
              const method = match[2]!;
              const parameters = Array.from(match[3]!, () => 'int').join(',');
              driverKeeps.push(
                `-keepclassmembers,allowobfuscation class ${owner} { int ${method}(${parameters}); }`,
              );
            }
          }
          this.nativeDriverMethods += result.lifted;
          this.nativeDriverBytes += result.binaryBytes;
          if (result.lifted > 0) this.nativeDriverTarget = result.target;
          next.push(out);
        }
        r8Inputs = [...next, ...r8Inputs.filter((path) => !jars.includes(path))];
        if (this.nativeDriverMethods > 0) {
          await writeFile(
            rulesPath,
            (await readFile(rulesPath, 'utf8')) +
              `\n# Per-build JNI driver and lifted method entry points\n${driverKeeps.join('\n')}\n`,
            'utf8',
          );
          appliedTransformIds.push('native-driver');
        } else {
          unloadedTechniques.push({
            transform: 'Native Driver Hardening',
            reason: 'No method met the pure integer bytecode and verifier criteria',
          });
        }
      }
    }

    // 4. Virtualization pass (Polymorphic VM, ASM).
    if (ctx.config.code.virtualization) {
      const vEnv = { home: this.env.stringProtectorHome, javaHome: this.env.javaHome };
      if (virtualizerAvailable(vEnv)) {
        const jars = r8Inputs.filter((p) => p.endsWith('.jar') || p.endsWith('.aar'));
        if (jars.length > 0) {
          const next: string[] = [];
          let total = 0;

          let selectorsPath: string | undefined;
          const vmMode = vmModeForConfig(ctx.config);

          if (minecraft && this.mcAnalysis?.vmAnalysis) {
             const selectors = this.mcAnalysis.vmAnalysis.methods
               .filter((method) => method.decision === 'VIRTUALIZE')
               .map((method) => `${method.owner}#${method.name}${method.descriptor}`);
            if (selectors.length > 0) {
              selectorsPath = join(ctx.workspaceDir, 'bastion-vm-selectors.txt');
              await writeFile(selectorsPath, selectors.join('\n'), 'utf8');
            }
          }

          for (const jar of jars) {
            const out = join(ctx.workspaceDir, `virt-${jar.split(/[\\/]/).pop()}`);
            const reportPath = join(ctx.workspaceDir, 'bastion-vm-report.json');
            total += await virtualizeJar(ctx, vEnv, jar, out, {
              mode: vmMode,
              seed: this.buildSeed,
              selectorsPath,
              reportPath,
              vmClass: runtimeDesc.vmClass,
            });
            next.push(out);
          }
          r8Inputs = [...next, ...r8Inputs.filter((p) => !jars.includes(p))];
          if (total > 0) appliedTransformIds.push('virtualization');
          this.virtualizedMethods = total;
          if (this.mcAnalysis?.vmAnalysis) {
            this.mcAnalysis.vmAnalysis.virtualized = total;
          }
        }
        if (this.virtualizedMethods === 0) {
          unloadedTechniques.push({
            transform: 'Polymorphic Virtualization',
            reason:
              'No methods met polymorphic VM safety criteria (e.g., native calls, reflection targets, or complex loops)',
          });
        }
      } else {
        unloadedTechniques.push({
          transform: 'Polymorphic Virtualization',
          reason: 'Virtualizer tool binary unavailable on worker',
        });
        warnings.push({
          code: 'virtualization.unavailable',
          severity: 'warning',
          message:
            'Virtualization is enabled but the virtualization tool is not installed on this worker.',
        });
      }
    } else {
      unloadedTechniques.push({
        transform: 'Polymorphic Virtualization',
        reason: 'Disabled in build profile / configuration',
      });
    }

    // 5. Control-flow obfuscation pass (ASM).
    if (ctx.config.code.controlFlowObfuscation) {
      const cfEnv = { home: this.env.stringProtectorHome, javaHome: this.env.javaHome };
      if (controlFlowAvailable(cfEnv)) {
        const jars = r8Inputs.filter((p) => p.endsWith('.jar') || p.endsWith('.aar'));
        if (jars.length > 0) {
          const next: string[] = [];
          let total = 0;
          let dataflow = 0;
          let flowRange = 0;
          let flowCondition = 0;
          let flowException = 0;
          let flowExceptionReturn = 0;
          let flowSwitch = 0;
          let flowRolledBack = 0;
          for (const jar of jars) {
            const out = join(ctx.workspaceDir, `cf-${jar.split(/[\\/]/).pop()}`);
            // Thread the build seed so the pass is deterministic (§32) and
            // polymorphic across builds (§10). Empty seed → tool picks a fresh one.
            const res = await controlFlowJar(
              ctx,
              cfEnv,
              jar,
              out,
              this.buildSeed,
              ctx.config.code.exceptionReturnObfuscation,
            );
            total += res.methods;
            dataflow += res.dataflow;
            flowRange += res.flowRange;
            flowCondition += res.flowCondition;
            flowException += res.flowException;
            flowExceptionReturn += res.flowExceptionReturn;
            flowSwitch += res.flowSwitch;
            flowRolledBack += res.rolledBack;
            next.push(out);
          }
          r8Inputs = [...next, ...r8Inputs.filter((p) => !jars.includes(p))];
          if (total > 0) appliedTransformIds.push('control-flow');
          this.controlFlowMethods = total;
          this.dataFlowTransforms = dataflow;
          this.flowRangeTransforms = flowRange;
          this.flowConditionTransforms = flowCondition;
          this.flowExceptionTransforms = flowException;
          this.flowExceptionReturnTransforms = flowExceptionReturn;
          this.flowSwitchTransforms = flowSwitch;
          this.flowTransformsRolledBack = flowRolledBack;
        }
        if (this.controlFlowMethods === 0) {
          unloadedTechniques.push({
            transform: 'Control-Flow Obfuscation',
            reason: 'No eligible non-abstract methods found for control-flow flattening',
          });
        }
      } else {
        unloadedTechniques.push({
          transform: 'Control-Flow Obfuscation',
          reason: 'Control-flow tool binary unavailable on worker',
        });
      }
    } else {
      unloadedTechniques.push({
        transform: 'Control-Flow Obfuscation',
        reason: 'Disabled in build profile / configuration',
      });
    }

    // 5b. Advanced-IR control-flow restructuring (opt-in; Part 2). Runs only for
    // Minecraft plugin builds when controlFlowEngine is advanced/adaptive. The
    // Java emitter is verifier-gated and fail-closed per method, so it can only
    // ever transform methods it can prove safe; anything else keeps its original
    // bytecode. Existing default builds (engine=existing) never reach this path.
    const cfeEngine = ctx.config.minecraft.controlFlowEngine;
    if (ctx.config.target === 'minecraft' && cfeEngine !== 'existing') {
      const irEnv = { home: this.env.stringProtectorHome, javaHome: this.env.javaHome };
      if (advancedIrAvailable(irEnv)) {
        const jars = r8Inputs.filter((p) => p.endsWith('.jar') || p.endsWith('.aar'));
        if (jars.length > 0) {
          const next: string[] = [];
          let applied = 0;
          let skipped = 0;
          for (const jar of jars) {
            const out = join(ctx.workspaceDir, `ir-${jar.split(/[\\/]/).pop()}`);
            const res = await advancedIrJar(ctx, irEnv, jar, out, cfeEngine);
            applied += res.applied;
            skipped += res.skipped;
            next.push(out);
          }
          r8Inputs = [...next, ...r8Inputs.filter((p) => !jars.includes(p))];
          this.advancedIrMethods = applied;
          this.advancedIrSkipped = skipped;
          if (applied > 0) appliedTransformIds.push('advanced-ir');
          if (applied === 0) {
            unloadedTechniques.push({
              transform: 'Advanced IR',
              reason: 'No method was both selected by policy and provably safe to restructure',
            });
          }
        }
      } else {
        unloadedTechniques.push({
          transform: 'Advanced IR',
          reason: 'Advanced-IR tool binary unavailable on worker',
        });
      }
    }

    // 5c. True control-flow flattening (opt-in; §controlFlow.flattening). Runs
    // AFTER control-flow substitution + advanced-IR (both need the structured CFG)
    // and BEFORE string protection / R8. The Java emitter is verifier-gated and
    // fail-closed per method, so it only ever transforms methods it can prove safe
    // and restores the original bytecode on any doubt. OFF by default.
    if (ctx.config.code.controlFlowFlattening) {
      const flEnv = { home: this.env.stringProtectorHome, javaHome: this.env.javaHome };
      if (flatteningAvailable(flEnv)) {
        const jars = r8Inputs.filter((p) => p.endsWith('.jar') || p.endsWith('.aar'));
        if (jars.length > 0) {
          const next: string[] = [];
          const agg: FlatteningResult = {
            considered: 0,
            eligible: 0,
            flattened: 0,
            skipped: 0,
            rolledBack: 0,
            regions: 0,
            edges: 0,
            skipReasons: {},
          };
          for (const jar of jars) {
            const out = join(ctx.workspaceDir, `fl-${jar.split(/[\\/]/).pop()}`);
            const res = await flattenJar(ctx, flEnv, jar, out, this.buildSeed);
            agg.considered += res.considered;
            agg.eligible += res.eligible;
            agg.flattened += res.flattened;
            agg.skipped += res.skipped;
            agg.rolledBack += res.rolledBack;
            agg.regions += res.regions;
            agg.edges += res.edges;
            for (const [k, v] of Object.entries(res.skipReasons))
              agg.skipReasons[k] = (agg.skipReasons[k] ?? 0) + v;
            next.push(out);
          }
          r8Inputs = [...next, ...r8Inputs.filter((p) => !jars.includes(p))];
          this.flattening = agg;
          if (agg.flattened > 0) appliedTransformIds.push('control-flow-flattening');
          if (agg.flattened === 0) {
            unloadedTechniques.push({
              transform: 'Control-Flow Flattening',
              reason: 'No method was both selected and provably safe to flatten',
            });
          }
        }
      } else {
        unloadedTechniques.push({
          transform: 'Control-Flow Flattening',
          reason: 'Flattening tool binary unavailable on worker',
        });
      }
    }

    // 6. String-encryption pass (ASM).
    if (ctx.config.code.stringEncryption) {
      const spEnv = { home: this.env.stringProtectorHome, javaHome: this.env.javaHome };
      if (stringProtectorAvailable(spEnv)) {
        const jars = r8Inputs.filter((p) => p.endsWith('.jar') || p.endsWith('.aar'));
        if (jars.length > 0) {
          const protectedInputs: string[] = [];
          let total = 0;
          for (const jar of jars) {
            const out = join(ctx.workspaceDir, `protected-${jar.split(/[\\/]/).pop()}`);
            total += await protectJarStrings(ctx, spEnv, jar, out, {
              stringsClass: runtimeDesc.stringsClass,
              seed: this.buildSeed,
            });
            protectedInputs.push(out);
          }
          r8Inputs = [...protectedInputs, ...r8Inputs.filter((p) => !jars.includes(p))];
          if (total > 0) appliedTransformIds.push('string-encryption');
          this.stringsProtected = total;
        }
        if (this.stringsProtected === 0) {
          unloadedTechniques.push({
            transform: 'String Protection',
            reason: 'No constant string literals found in eligible classes',
          });
        }
      } else {
        unloadedTechniques.push({
          transform: 'String Protection',
          reason: 'String protector tool binary unavailable on worker',
        });
      }
    } else {
      unloadedTechniques.push({
        transform: 'String Protection',
        reason: 'Disabled in build profile / configuration',
      });
    }

    // Adapt class headers for R8 if any classes use Java 22-25+ bytecode
    const { nextInputs: r8PreparedInputs, originalVersions } = await adaptClassesForR8(
      ctx,
      r8Inputs,
    );
    // R8 8.5 reads at most Java 21 class headers. Adapt library copies just as
    // we adapt program inputs; only program versions are restored in the output.
    const libraryCopies: string[] = [];
    for (const library of minecraftLibraries) {
      if ((await stat(library)).isDirectory()) {
        const copyPath = join(ctx.workspaceDir,
          `r8lib-${createHash('sha256').update(library).digest('hex').slice(0, 12)}`);
        await cp(library, copyPath, { recursive: true });
        libraryCopies.push(copyPath);
      } else {
        libraryCopies.push(library);
      }
    }
    const { nextInputs: r8Libraries } = await adaptClassesForR8(ctx, libraryCopies);

    const r8Env: R8Env = {
      r8Jar: this.env.r8Jar!,
      androidJar: this.env.androidJar,
      libraryJars: r8Libraries,
      javaHome: this.env.javaHome,
      minApi: this.env.minApi ?? 24,
    };
    // Always emit an obfuscated JVM .jar. For Minecraft plugins the jar IS the
    // deliverable, so we skip the Android DEX step entirely.
    const jarResult = await runR8(ctx, r8Env, rulesPath, r8PreparedInputs, 'classfile');

    // Strip toolchain fingerprints (R8 marker) from the obfuscated jar.
    const sanitized = join(ctx.outputDir, 'protected-clean.jar');
    if (
      await sanitizeJar(
        ctx,
        { home: this.env.stringProtectorHome, javaHome: this.env.javaHome },
        jarResult.outputPath,
        sanitized,
        debugMetadataMode(ctx.config.code),
      )
    ) {
      jarResult.outputPath = sanitized;
    }

    // Restore original classfile versions (e.g. Java 25 / 69)
    await restoreClassVersions(jarResult.outputPath, originalVersions);

    // Restore non-class resources (plugin.yml, assets, license tokens, benc assets) from pre-R8 inputs
    await copyNonClassResources(r8Inputs, jarResult.outputPath);

    // Entry-class renaming (§18/§43): rewrite plugin.yml / paper-plugin.yml
    // main/bootstrapper/loader to the names R8 assigned, using the authoritative
    // mapping. Runs after resources are restored (so the descriptor is present)
    // and BEFORE integrity manifest generation (so hashes match the final bytes).
    if (minecraft && this.renameEntryClasses) {
      const rewrites = await rewriteJarDescriptors(jarResult.outputPath, jarResult.mappingPath);
      if (rewrites.length > 0) {
        appliedTransformIds.push('entry-class-renaming');
        await ctx.log(
          'protecting',
          'info',
          `Entry-class renaming: rewrote descriptor ${rewrites.map((r) => `${r.field} ${r.from} → ${r.to}`).join(', ')}.`,
        );
      } else {
        await ctx.log(
          'protecting',
          'info',
          'Entry-class renaming requested, but R8 kept the entry class name(s) — descriptor unchanged.',
        );
      }
    }

    // 6c. Artifact Fingerprint Minimization (opt-in; default off). Runs AFTER R8 +
    // entry-class renaming (descriptors already carry the final names) and BEFORE
    // the integrity manifest, so the manifest hashes the minimized bytes. It only
    // touches resources/META-INF/manifest — never bytecode — and is transactional:
    // on any validation failure the ORIGINAL jar is kept.
    if (ctx.config.artifactFingerprintMinimization.enabled) {
      const fp = ctx.config.artifactFingerprintMinimization;
      const out = join(ctx.outputDir, 'protected-fp.jar');
      try {
        const rep = await minimizeArtifactFingerprints(jarResult.outputPath, out, {
          removeBuildMetadata: fp.removeBuildMetadata,
          removeOptionalDependencyMetadata: fp.removeOptionalDependencyMetadata,
          reduceVendorFingerprints: fp.reduceVendorFingerprints,
          reduceBastionFingerprints: fp.reduceBastionFingerprints,
          preserveLicensingMetadata: fp.preserveLicensingMetadata,
          preserveIntegrityMetadata: fp.preserveIntegrityMetadata,
          preserveServiceLoader: fp.preserveServiceLoader,
          conservativeUnknownResources: fp.conservativeUnknownResources,
          runtimeResourcePaths: [
            runtimeDesc.licenseResourcePath,
            runtimeDesc.integrityResourcePath,
            'META-INF/bastion.lic',
            'META-INF/bastion.integrity',
          ],
          runtimeNamespace: runtimeDesc.namespace,
          mappingPath: jarResult.mappingPath,
        });
        this.fingerprintMinimization = rep;
        if (rep.committed) {
          jarResult.outputPath = out;
          appliedTransformIds.push('artifact-fingerprint-minimization');
          await ctx.log(
            'protecting',
            'info',
            `Artifact fingerprint minimization: removed ${rep.removed.length} resource(s), ` +
              `rewrote ${rep.rewritten.length} (incl. ${rep.serviceDescriptorsRewritten} ServiceLoader descriptor(s)), ` +
              `stripped ${rep.manifestAttrsRemoved.length} manifest attribute(s); ` +
              `${rep.preservedRuntimeCount} runtime resource(s) preserved, ${rep.skipped.length} skipped conservatively.`,
          );
        } else {
          await ctx.log(
            'protecting',
            'warn',
            `Artifact fingerprint minimization rolled back (kept original jar): ${rep.rollbackReason}`,
          );
        }
      } catch (e) {
        await ctx.log(
          'protecting',
          'warn',
          `Artifact fingerprint minimization skipped: ${(e as Error).message}`,
        );
      }
    }

    if (wholeJarEnabled) {
      // Verify the real bytecode before its class entries become loader stubs.
      const jvEnv = { home: this.env.stringProtectorHome, javaHome: this.env.javaHome };
      if (!jarVerifierAvailable(jvEnv)) {
        throw Object.assign(new Error('Whole-jar encryption requires the bytecode verifier.'), {
          code: 'wholejar_loader_unavailable',
        });
      }
      const before = await verifyProtectedJar(jvEnv, jarResult.outputPath);
      if (!before.ok) {
        throw Object.assign(new Error(`Pre-encryption bytecode verification failed: ${before.hardFailures.slice(0, 5).join('; ')}`), {
          code: 'jar_verification_failed',
        });
      }
      preEncryptionJar = jarResult.outputPath;
      const out = join(ctx.outputDir, 'protected-wholejar.jar');
      const runtimeAgent = join(ctx.workspaceDir, 'wholejar-runtime-agent.jar');
      // The early whole-jar guard above established both licensing and key service.
      const onlineLicensing = this.licensing!;
      const packed = await packWholeJar(ctx, {
        javaHome: this.env.javaHome,
        stringProtectorHome: this.env.stringProtectorHome,
      }, jarResult.outputPath, out, ctx.config.wholeJarEncryption.mode, runtimeAgent,
      licenseEnabled || this.willInjectIntegrityHook ? runtimeDesc.licensingClass : undefined,
      {
        keyBase64: await onlineLicensing.issueWholeJarKey!(),
        url: onlineLicensing.validationUrl,
        token: onlineLicensing.token,
      });
      wholeJarTool = runtimeAgent;
      if (ctx.config.wholeJarEncryption.mode === 'startup_agent') wholeJarAgent = runtimeAgent;
      jarResult.outputPath = out;
      appliedTransformIds.push('whole-jar-encryption');
      await ctx.log('protecting', 'info', ctx.config.wholeJarEncryption.mode === 'self_contained'
        ? `Whole-jar loader: encrypted ${packed} class payload(s) with a bundled self-activating loader.`
        : `Whole-jar loader: encrypted ${packed} class payload(s); server startup requires the bundled -javaagent JAR.`);
    }

    // 7. Runtime Integrity Protection Manifest generation (post-R8 / post-sanitize / final step)
    if (ctx.config.integrity.signatureVerification || ctx.config.integrity.tamperDetection) {
      const iEnv = { home: this.env.stringProtectorHome, javaHome: this.env.javaHome };
      if (integrityToolAvailable(iEnv)) {
        const out = join(ctx.outputDir, 'protected-integrity.jar');
        // Whole-artifact integrity (name-agnostic). The analysis plan lists
        // "critical" components by their ORIGINAL names, but this step runs after
        // R8 renaming + runtime-namespace randomization, so those names no longer
        // exist in the jar and a name-scoped manifest would protect 0 components
        // (silently disabling integrity for many plugins). An empty component list
        // makes the tool hash EVERY non-excluded entry in the final jar — every
        // class (including renamed internals and the license/VM runtime) plus the
        // descriptor — which works for any plugin regardless of the rename scheme.
        const total = await generateIntegrityManifest(ctx, iEnv, jarResult.outputPath, out, {
          components: [],
          publicKeyB64: this.licensing?.publicKeyRaw ?? null,
          signPayload: this.licensing?.signIntegrityPayload,
          manifestPath: runtimeDesc.integrityResourcePath,
          tokenPath: runtimeDesc.licenseResourcePath,
          strict: ctx.config.integrity.autoRecovery?.enabled === true,
        });
        if (total > 0) {
          jarResult.outputPath = out;
          // NB: must match the Transform id in protection-engine (`integrity`),
          // otherwise the report shows integrity as configured-but-not-applied
          // even though it ran.
          appliedTransformIds.push('integrity');
          this.integrityComponents = total;

          // Internal post-build self-test (§9, §10): Reopen output JAR and verify all hashes
          const vCheck = await verifyJarIntegrity(jarResult.outputPath, {
            manifestPath: runtimeDesc.integrityResourcePath,
            tokenPath: runtimeDesc.licenseResourcePath,
            strict: ctx.config.integrity.autoRecovery?.enabled === true,
            pubKeyB64: this.licensing?.signIntegrityPayload
              ? this.licensing.publicKeyRaw
              : undefined,
          });
          if (!vCheck.ok) {
            throw Object.assign(new Error(`Internal integrity self-test failed: ${vCheck.error}`), {
              code: 'integrity_self_test_failed',
            });
          }
          await ctx.log(
            'protecting',
            'info',
            `Integrity self-test passed: verified ${vCheck.verifiedCount} components.`,
          );
        }
      } else {
        throw Object.assign(
          new Error('Integrity protection was requested but the integrity tool is unavailable.'),
          {
            code: 'integrity_tool_unavailable',
          },
        );
      }
    } else {
      unloadedTechniques.push({
        transform: 'Integrity Protection',
        reason: 'Disabled in build profile / configuration',
      });
    }

    // Log reasons for any unloaded obfuscation techniques
    for (const u of unloadedTechniques) {
      await ctx.log(
        'protecting',
        'info',
        `Obfuscation technique not loaded: [${u.transform}] — ${u.reason}`,
      );
    }

    // 8. Vendor Fingerprint Scan on final deliverable JAR
    const fingerprintReport = await scanJarFingerprints(jarResult.outputPath, runtimeDesc);
    await ctx.log(
      'protecting',
      fingerprintReport.passed ? 'info' : 'warn',
      `Vendor fingerprint reduction: ${fingerprintReport.summary}`,
    );
    if (wholeJarEnabled && !fingerprintReport.passed) {
      throw Object.assign(new Error(
        `Whole-jar artifact contains readable Bastion markers: ${[
          ...fingerprintReport.unnecessaryClasses,
          ...fingerprintReport.unnecessaryResources,
          ...fingerprintReport.vendorStringsFound,
        ].slice(0, 5).join('; ')}`,
      ), { code: 'vendor_fingerprint_leak' });
    }

    // 8b. Final whole-JAR bytecode verification (§12). Structurally validates every
    // class in the assembled artifact and fails the build loudly (naming the exact
    // class/method) on any invalid bytecode, before the artifact can reach a JVM.
    let staticallyVerified = false;
    if (minecraft) {
      const jvEnv = { home: this.env.stringProtectorHome, javaHome: this.env.javaHome };
      if (jarVerifierAvailable(jvEnv)) {
        const jv = await verifyProtectedJar(jvEnv, jarResult.outputPath);
        if (jv.advisory.length > 0) {
          await ctx.log(
            'validating',
            'info',
            `Bytecode verification: ${jv.advisory.length} advisory type finding(s) (unresolved third-party types; not build-failing).`,
          );
        }
        if (!jv.ok) {
          const detail = jv.hardFailures.slice(0, 10).join('; ');
          await ctx.log('validating', 'error', `Bytecode verification FAILED: ${detail}`);
          throw Object.assign(
            new Error(`Protected artifact failed bytecode verification: ${detail}`),
            { code: 'jar_verification_failed' },
          );
        }
        await ctx.log(
          'validating',
          'info',
          'Bytecode verification passed: every class is structurally valid.',
        );
        staticallyVerified = true;
      }
    }

    const artifacts: ProtectOutcome['artifacts'] = {
      protected_jar: jarResult.outputPath,
      mapping: jarResult.mappingPath,
    };

    if (!minecraft) {
      // Android/JVM: also produce the obfuscated DEX artifact.
      const result = await runR8(ctx, r8Env, rulesPath, r8PreparedInputs, 'dex');
      const dexZip = join(ctx.outputDir, 'protected-dex.zip');
      const dexFiles = (await readdir(result.outputPath)).filter((f) => f.endsWith('.dex'));
      await zipFiles(
        dexFiles.map((f) => ({ path: join(result.outputPath, f), name: f })),
        dexZip,
      );
      artifacts.protected_aab = dexZip;
    }

    // Only warn when NOTHING (neither classes nor members) was renamed. Keeping
    // public class names while obfuscating members is the normal library case,
    // so renamedClasses === 0 alone is not a problem.
    if (jarResult.renamedClasses + jarResult.renamedMembers === 0) {
      warnings.push({
        code: 'r8.nothing_renamed',
        severity: 'warning',
        message:
          'R8 renamed no identifiers. Your keep rules may be keeping everything, or the input had no obfuscatable code.',
        suggestion:
          'Review keep rules and targeting; keep only what reflection/serialization requires.',
      });
    }

    // License verification self-test gate (§18)
    if (this.licensing && this.licensing.enabled) {
      const lEnv = { home: this.env.stringProtectorHome, javaHome: this.env.javaHome };
      const renameMap = parseR8ClassRenameMap(
        await readFile(jarResult.mappingPath, 'utf8').catch(() => ''),
      );
      const originalRuntimeClass = runtimeDesc.licensingClass.replace(/\//g, '.');
      const selfTest = await runLicenseSelfTest(
        lEnv,
        jarResult.outputPath,
        this.mcAnalysis?.descriptor?.name ?? 'Plugin',
        '1.0.0',
        {
          licensingClass: renameMap.get(originalRuntimeClass) ?? originalRuntimeClass,
          originalClass: originalRuntimeClass,
          mappingText: await readFile(jarResult.mappingPath, 'utf8').catch(() => ''),
          javaAgentJar: wholeJarTool,
        },
      );
      await ctx.log(
        'validating',
        selfTest.ok ? 'info' : 'warn',
        `License self-test: ${selfTest.message}`,
      );
      if (!selfTest.ok) {
        throw Object.assign(new Error(selfTest.message), { code: 'license_self_test_failed' });
      }
    }

    // Minecraft: run the isolated server load test as a build gate (§19, §24).
    if (minecraft && this.mcAnalysis) {
      if (
        (ctx.config.minecraft.loadTest || wholeJarEnabled) &&
        (this.env.requireRealToolchain || process.env.NODE_ENV === 'production') &&
        process.env.BASTION_ALLOW_UNSANDBOXED_PLUGIN_EXECUTION !== '1'
      ) {
        throw Object.assign(
          new Error(
            'Minecraft load tests execute uploaded plugin code and require an external sandbox in production.',
          ),
          { code: 'sandbox_required' },
        );
      }
      // Reusable load-test invocation (also used by each rollback rebuild).
      const ltFor = (pluginJar: string, workDir: string): Promise<LoadTestResult> =>
        runServerLoadTest({
          workDir,
          pluginJar,
          pluginName: this.mcAnalysis!.descriptor?.name ?? null,
          targetMinecraftVersion:
            ctx.config.minecraft.minecraftVersion ??
            this.mcAnalysis!.detectedMinecraftVersion ??
            this.mcAnalysis!.descriptor?.apiVersion ??
            '1.20',
          requiredJavaVersion: this.mcAnalysis!.javaVersion ?? '17',
          dependencies: this.mcAnalysis!.descriptor?.depend ?? [],
          optionalDependencies: this.mcAnalysis!.descriptor?.softDepend ?? [],
          // R8 needs a JDK it can parse as a library (currently JDK 17), while
          // modern Paper may require a newer runtime. Keep the validation JVM
          // independently selectable so a valid build is not rejected for using
          // the worker's R8 JDK to launch Paper.
          javaBin: process.env.BASTION_MC_LOAD_TEST_JAVA_HOME
            ? join(process.env.BASTION_MC_LOAD_TEST_JAVA_HOME, 'bin', process.platform === 'win32' ? 'java.exe' : 'java')
            : this.env.javaHome
              ? join(this.env.javaHome, 'bin', process.platform === 'win32' ? 'java.exe' : 'java')
              : undefined,
          javaAgentJar: wholeJarAgent,
          serverJar: process.env.BASTION_MC_SERVER_JAR,
          log: (m) => ctx.log('minecraft-server', 'info', m),
        });

      let loadTest: LoadTestResult = (ctx.config.minecraft.loadTest || wholeJarEnabled)
        ? await ltFor(jarResult.outputPath, join(ctx.workspaceDir, 'mc-loadtest'))
        : {
            status: 'skipped',
            startupErrors: 0,
            runtimeErrors: 0,
            crashes: [],
            detail: 'Load test disabled in profile.',
          };

      await ctx.log(
        'validating',
        loadTest.status === 'failed' ? 'error' : 'info',
        `Minecraft load test: ${loadTest.status.toUpperCase()} — ${loadTest.detail}`,
      );

      // §28 — automatic per-rename rollback / bisection. Only engages on a
      // rename-correlated load-test FAILURE when explicitly enabled; the default
      // path (disabled, or a passing test) is unchanged.
      let rollbackSummary: RenameRollbackSummary | undefined;
      const budget = ctx.config.minecraft.maxRenameRollbackAttempts;
      if (ctx.config.minecraft.renameRollback && !wholeJarEnabled) {
        if (loadTest.status !== 'failed') {
          rollbackSummary = this.rollbackSummaryBase(
            jarResult.renamedClasses,
            loadTest.status,
            budget,
            'not-triggered',
          );
        } else if (!ctx.config.minecraft.loadTest || budget <= 0) {
          rollbackSummary = {
            ...this.rollbackSummaryBase(jarResult.renamedClasses, 'failed', budget, 'unavailable'),
            reason:
              budget <= 0 ? 'rollback budget is zero' : 'no load test to validate rollback against',
          };
        } else {
          const rb = await this.runRenameRollback(ctx, {
            r8Env,
            baseRulesPath: rulesPath,
            r8PreparedInputs,
            r8Inputs,
            originalVersions,
            runtimeDesc,
            initialLoadTest: loadTest,
            initialMappingPath: jarResult.mappingPath,
            initialRenamedClasses: jarResult.renamedClasses,
            budget,
            ltFor,
          });
          rollbackSummary = rb.summary;
          if (rb.summary.status === 'recovered' && rb.result) {
            // Swap in the recovered artifact wholesale so the shipped jar, its
            // mapping, the downloadable artifacts, and the reported rename counts
            // all describe the artifact that actually PASSED (§15) — not the
            // failing initial build.
            jarResult.outputPath = rb.result.jarPath;
            jarResult.mappingPath = rb.result.mappingPath;
            jarResult.renamedClasses = rb.result.renamedClasses;
            jarResult.renamedMembers = rb.result.renamedMembers;
            artifacts.protected_jar = rb.result.jarPath;
            artifacts.mapping = rb.result.mappingPath;
            loadTest = rb.result.loadTest;
            appliedTransformIds.push('rename-rollback');
            await ctx.log(
              'validating',
              'info',
              `Rename rollback recovered a passing artifact after ${rb.summary.attempts.length} attempt(s); ${rb.summary.rolledBackClasses.length} original class name(s) preserved.`,
            );
          } else {
            await ctx.log(
              'validating',
              'warn',
              `Rename rollback did not recover a passing artifact (${rb.summary.status}${rb.summary.reason ? `: ${rb.summary.reason}` : ''}).`,
            );
          }
        }
      }

      this.minecraft = buildMinecraftCompatibility(this.mcAnalysis, loadTest, rollbackSummary, staticallyVerified);
      if (this.mcAnalysis.platform === 'paper' && this.integrityComponents > 0) {
        this.minecraft.warnings.push({
          code: 'integrity.paper_remap_scope',
          severity: 'info',
          message: 'Runtime integrity verifies the distributed plugin JAR. Paper executes a remapped cache copy, whose bytes cannot be compared directly to the build manifest.',
        });
      }

      // NEVER ship a protected plugin that does not load (§18, §29). Rollback may
      // have replaced loadTest with a passing rebuild above; otherwise this fails
      // closed exactly as before.
      if (loadTest.status === 'failed' || ((ctx.config.minecraft.loadTest || wholeJarEnabled) && loadTest.status !== 'passed')) {
        throw Object.assign(
          new Error(`Protected plugin failed the server load test: ${loadTest.detail}`),
          { code: 'build_failed' },
        );
      }
      const leak = scanSemanticLeakage(
        await readJarEntries(preEncryptionJar ?? jarResult.outputPath),
        await readFile(jarResult.mappingPath, 'utf8').catch(() => ''),
        this.mcAnalysis.dispositions,
        ctx.config.keepRules,
        this.mcAnalysis.keepRules.join('\n'),
      );
      this.minecraft.semanticLeakage = leak;
      await ctx.log('validating', leak.unexplained ? 'warn' : 'info',
        `Semantic leakage: ${leak.readableClasses} class, ${leak.readableMethods} method, ` +
        `${leak.readableFields} field name(s) remain; ${leak.unexplained} without a known keep reason.`);
    }

    return {
      artifacts,
      metrics: {
        ...emptyMetrics(),
        classesProcessed: jarResult.renamedClasses,
        methodsProcessed: jarResult.renamedMembers,
        identifiersRenamed: jarResult.renamedClasses + jarResult.renamedMembers,
        methodsVirtualized: this.virtualizedMethods,
        methodsControlFlowObfuscated: this.controlFlowMethods,
        methodsAdvancedIr: this.advancedIrMethods,
        dataFlowTransforms: this.dataFlowTransforms,
        flowRangeTransforms: this.flowRangeTransforms,
        flowConditionTransforms: this.flowConditionTransforms,
        flowExceptionTransforms: this.flowExceptionTransforms,
        flowExceptionReturnTransforms: this.flowExceptionReturnTransforms,
        flowSwitchTransforms: this.flowSwitchTransforms,
        flowTransformsRolledBack: this.flowTransformsRolledBack,
        nativeDriverMethods: this.nativeDriverMethods,
        nativeDriverTarget: this.nativeDriverTarget || undefined,
        nativeDriverBytes: this.nativeDriverBytes,
        methodsFlattened: this.flattening?.flattened ?? 0,
        flatteningRolledBack: this.flattening?.rolledBack ?? 0,
        flatteningRegions: this.flattening?.regions ?? 0,
        fingerprintResourcesRemoved: this.fingerprintMinimization?.removed.length ?? 0,
        fingerprintManifestAttrsRemoved:
          this.fingerprintMinimization?.manifestAttrsRemoved.length ?? 0,
        fingerprintServiceDescriptorsRewritten:
          this.fingerprintMinimization?.serviceDescriptorsRewritten ?? 0,
        fingerprintRolledBack: this.fingerprintMinimization
          ? !this.fingerprintMinimization.committed
          : false,
        stringsProtected: this.stringsProtected,
      },
      warnings,
      appliedTransformIds,
      unloadedTechniques,
      protectedResources: this.protectedResources,
      minecraft: this.minecraft ?? undefined,
      // Compare against the TRUE original inputs (before any transform), not the
      // already-transformed r8Inputs — otherwise the analyzer sees ciphertexts as
      // "secrets" and under-reports protection.
      analyzerInputs: {
        originalJars: inputs,
        protectedJar: jarResult.outputPath,
        mappingPath: jarResult.mappingPath,
      },
    };
  }

  // --- §28 automatic per-rename rollback / bisection ------------------------

  /** A neutral rollback summary skeleton (no attempts performed). */
  private rollbackSummaryBase(
    initialRenamedClasses: number,
    initialLoadTest: 'passed' | 'failed' | 'skipped',
    budget: number,
    status: RenameRollbackSummary['status'],
  ): RenameRollbackSummary {
    return {
      triggered: status !== 'not-triggered',
      status,
      initialRenamedClasses,
      initialLoadTest,
      attempts: [],
      suspectedRenames: [],
      rolledBackClasses: [],
      finalLoadTest: status === 'not-triggered' ? initialLoadTest : 'not-tested',
      budget,
    };
  }

  /**
   * Drive the rollback bisection: classify the failure, extract rename
   * candidates from the authoritative mapping, and bisect using isolated R8
   * rebuilds as the oracle. Returns the passing artifact when recovered. Every
   * rebuild starts from the same immutable transformed inputs (§12); rebuilds are
   * cached by their rolled-back set so the final artifact reuses a prior attempt
   * (§13) rather than re-running R8.
   */
  private async runRenameRollback(
    ctx: EngineContext,
    deps: {
      r8Env: R8Env;
      baseRulesPath: string;
      r8PreparedInputs: string[];
      r8Inputs: string[];
      originalVersions: Map<string, number>;
      runtimeDesc: GeneratedRuntimeDescriptor;
      initialLoadTest: LoadTestResult;
      initialMappingPath: string;
      initialRenamedClasses: number;
      budget: number;
      ltFor: (pluginJar: string, workDir: string) => Promise<LoadTestResult>;
    },
  ): Promise<{ summary: RenameRollbackSummary; result?: RollbackRebuild }> {
    const { initialLoadTest, initialRenamedClasses, budget } = deps;
    const analysis = this.mcAnalysis!;

    // 1. Only proceed if the failure looks rename-correlated (§4).
    const classification = classifyLoadTestFailure(initialLoadTest);
    if (!classification.renameRelated) {
      await ctx.log(
        'validating',
        'info',
        `Rename rollback not applicable: ${classification.reason}.`,
      );
      return {
        summary: {
          ...this.rollbackSummaryBase(initialRenamedClasses, 'failed', budget, 'not-applicable'),
          reason: classification.reason,
          finalLoadTest: 'failed',
        },
      };
    }

    // 2. Build candidates from the authoritative mapping + static signals.
    const initialMapping = await readFile(deps.initialMappingPath, 'utf8').catch(() => '');
    const renameMap = parseR8ClassRenameMap(initialMapping);
    const entryClasses = [
      analysis.descriptor?.main,
      analysis.descriptor?.bootstrapper,
      analysis.descriptor?.loader,
    ].filter((c): c is string => !!c);
    const reflectionClasses = analysis.dispositions
      .filter((d) => /reflection/i.test(d.reason))
      .map((d) => d.className);
    const serviceClasses = analysis.dispositions
      .filter((d) => /ServiceLoader/i.test(d.reason))
      .map((d) => d.className);
    const descriptorSource = analysis.descriptor?.source ?? 'plugin.yml';
    const candidates = extractRenameCandidates(renameMap, {
      entryClasses,
      reflectionClasses,
      serviceClasses,
      descriptorsFor: (orig) => (entryClasses.includes(orig) ? [descriptorSource] : []),
    });

    if (candidates.length === 0) {
      return {
        summary: {
          ...this.rollbackSummaryBase(initialRenamedClasses, 'failed', budget, 'unrecoverable'),
          reason: 'no class renames available to roll back',
          finalLoadTest: 'failed',
        },
      };
    }

    // 3. Bisect, using cached isolated rebuilds as the load-test oracle.
    const cache = new Map<string, RollbackRebuild>();
    let attemptNo = 0;
    const rebuild = async (rolledBack: string[]): Promise<RollbackRebuild> => {
      const key = [...rolledBack].sort().join('\n');
      const hit = cache.get(key);
      if (hit) return hit;
      attemptNo++;
      const dir = join(ctx.workspaceDir, `rollback-${attemptNo}`);
      const res = await this.rebuildForRollback(ctx, {
        ...deps,
        extraKeeps: rollbackKeepRules(rolledBack),
        dir,
      });
      cache.set(key, res);
      return res;
    };

    const summary = await bisectRenameRollback({
      candidates,
      budget,
      initialRenamedClasses,
      test: async (rolledBack) =>
        (await rebuild(rolledBack)).loadTest.status === 'passed' ? 'pass' : 'fail',
    });

    if (summary.status === 'recovered') {
      const key = [...summary.rolledBackClasses].sort().join('\n');
      const final = cache.get(key);
      if (final) return { summary, result: final };
    }
    return { summary };
  }

  /**
   * One isolated rollback rebuild: fresh R8 with the base rules plus the
   * rollback keep rules, then the same post-R8 assembly (sanitize, restore
   * versions, resource restore, descriptor rewrite, integrity) and load test the
   * initial build performed — into a per-attempt directory so nothing is applied
   * cumulatively (§12).
   */
  private async rebuildForRollback(
    ctx: EngineContext,
    opts: {
      r8Env: R8Env;
      baseRulesPath: string;
      r8PreparedInputs: string[];
      r8Inputs: string[];
      originalVersions: Map<string, number>;
      runtimeDesc: GeneratedRuntimeDescriptor;
      extraKeeps: string[];
      dir: string;
      ltFor: (pluginJar: string, workDir: string) => Promise<LoadTestResult>;
    },
  ): Promise<RollbackRebuild> {
    const {
      r8Env,
      baseRulesPath,
      r8PreparedInputs,
      r8Inputs,
      originalVersions,
      runtimeDesc,
      extraKeeps,
      dir,
      ltFor,
    } = opts;
    await mkdir(dir, { recursive: true });
    const actx: EngineContext = { ...ctx, outputDir: dir };

    const rbRules = join(dir, 'bastion-keep.pro');
    await writeFile(
      rbRules,
      (await readFile(baseRulesPath, 'utf8')) + '\n' + extraKeeps.join('\n'),
      'utf8',
    );
    // ProGuard dictionary paths are resolved relative to the rule file.
    // Rollback rules live in a child directory, so give each attempt the same
    // dictionary as the original build.
    const dictionary = join(ctx.workspaceDir, 'bastion-dict.txt');
    if (existsSync(dictionary)) await copyFile(dictionary, join(dir, 'bastion-dict.txt'));

    const jr = await runR8(actx, r8Env, rbRules, r8PreparedInputs, 'classfile');

    const sanitized = join(dir, 'protected-clean.jar');
    if (
      await sanitizeJar(
        actx,
        { home: this.env.stringProtectorHome, javaHome: this.env.javaHome },
        jr.outputPath,
        sanitized,
      )
    ) {
      jr.outputPath = sanitized;
    }
    await restoreClassVersions(jr.outputPath, originalVersions);
    await copyNonClassResources(r8Inputs, jr.outputPath);
    if (this.renameEntryClasses) {
      await rewriteJarDescriptors(jr.outputPath, jr.mappingPath);
    }

    if (ctx.config.integrity.signatureVerification || ctx.config.integrity.tamperDetection) {
      const iEnv = { home: this.env.stringProtectorHome, javaHome: this.env.javaHome };
      if (integrityToolAvailable(iEnv)) {
        const out = join(dir, 'protected-integrity.jar');
        // Whole-artifact integrity (name-agnostic) — see the primary integrity
        // step for why an empty component list is used instead of the plan's
        // original (pre-rename) component names.
        const total = await generateIntegrityManifest(actx, iEnv, jr.outputPath, out, {
          components: [],
          publicKeyB64: this.licensing?.publicKeyRaw ?? null,
          signPayload: this.licensing?.signIntegrityPayload,
          manifestPath: runtimeDesc.integrityResourcePath,
          tokenPath: runtimeDesc.licenseResourcePath,
          strict: ctx.config.integrity.autoRecovery?.enabled === true,
        });
        if (total > 0) jr.outputPath = out;
      }
    }

    const loadTest = await ltFor(jr.outputPath, dir);
    return {
      jarPath: jr.outputPath,
      mappingPath: jr.mappingPath,
      renamedClasses: jr.renamedClasses,
      renamedMembers: jr.renamedMembers,
      loadTest,
    };
  }

  // --- real Gradle build (drives R8 internally) -----------------------------
  private async runGradle(ctx: EngineContext, rulesPath: string): Promise<ProtectOutcome> {
    if (
      (this.env.requireRealToolchain || process.env.NODE_ENV === 'production') &&
      process.env.BASTION_ALLOW_UNSANDBOXED_GRADLE !== '1'
    ) {
      throw Object.assign(
        new Error('Uploaded Gradle builds require an external build sandbox in production.'),
        { code: 'sandbox_required' },
      );
    }
    await ctx.log(
      'protecting',
      'info',
      'Running Gradle release build with injected protection rules.',
    );
    // Append our rules to the app module so Gradle's R8 step applies them.
    const appPro = join(ctx.inputDir, 'app', 'bastion-injected.pro');
    await mkdir(join(ctx.inputDir, 'app'), { recursive: true }).catch(() => {});
    await writeFile(appPro, await readFile(rulesPath, 'utf8'), 'utf8').catch(() => {});

    const gradlew = existsSync(join(ctx.inputDir, 'gradlew')) ? './gradlew' : 'gradlew.bat';
    const task = ctx.config ? ':app:bundleRelease' : ':app:assembleRelease';
    const gEnv = {
      ...safeUntrustedProcessEnv(),
      ANDROID_SDK_ROOT: this.env.androidSdkRoot,
      ANDROID_HOME: this.env.androidSdkRoot,
      ...(this.env.gradleUserHome ? { GRADLE_USER_HOME: this.env.gradleUserHome } : {}),
    };
    await runProcess(
      gradlew,
      [task, '--no-daemon', '-Pbastion.rules=' + appPro],
      ctx.inputDir,
      ctx,
      gEnv,
    );

    // Locate produced outputs.
    const aab = await findFirst(join(ctx.inputDir, 'app', 'build', 'outputs'), /\.aab$/);
    const apk = await findFirst(join(ctx.inputDir, 'app', 'build', 'outputs'), /-release\.apk$/);
    const mapping = await findFirst(
      join(ctx.inputDir, 'app', 'build', 'outputs', 'mapping'),
      /mapping\.txt$/,
    );

    const artifacts: ProtectOutcome['artifacts'] = {};
    if (aab) artifacts.protected_aab = aab;
    if (apk) artifacts.protected_apk = apk;
    if (mapping) artifacts.mapping = mapping;
    if (!aab && !apk) {
      throw Object.assign(new Error('Gradle build produced no APK/AAB output.'), {
        code: 'build_failed',
      });
    }

    const metrics = mapping ? await mappingMetrics(mapping) : {};
    return { artifacts, metrics: { ...emptyMetrics(), ...metrics }, warnings: [] };
  }

  // --- simulation (labelled) ------------------------------------------------
  private async runSimulated(ctx: EngineContext, keepRules: string): Promise<ProtectOutcome> {
    await ctx.log(
      'protecting',
      'warn',
      'No Android/R8 toolchain available for this input — running in SIMULATION mode. Outputs are placeholders, not a real protected build.',
    );
    const warnings: CompatibilityWarning[] = [
      {
        code: 'toolchain.simulation',
        severity: 'warning',
        message: 'This build ran without a usable toolchain; artifacts are simulated.',
        suggestion:
          'Set R8_JAR (and upload JVM inputs) or install the Android SDK for real protection.',
      },
    ];
    const sources = await collectFiles(ctx.inputDir, /\.(kt|java)$/);
    let classes = 0;
    let methods = 0;
    for (const f of sources.slice(0, 2000)) {
      const text = await readFile(f, 'utf8').catch(() => '');
      classes += (text.match(/\b(class|object|interface)\s+\w+/g) ?? []).length;
      methods += (text.match(/\bfun\s+\w+/g) ?? []).length;
    }
    const output = join(ctx.outputDir, 'app-protected.aab');
    const mapping = join(ctx.outputDir, 'mapping.txt');
    await writeFile(
      output,
      `BASTION-SIMULATED-ARTIFACT\n${JSON.stringify({ mode: 'simulation', keepRuleLineCount: keepRules.split('\n').length }, null, 2)}\n`,
    );
    await writeFile(
      mapping,
      `# Bastion simulated mapping (no real symbols)\n# classes=${classes} methods=${methods}\n`,
    );
    return {
      artifacts: { protected_aab: output, mapping },
      metrics: {
        ...emptyMetrics(),
        classesProcessed: classes,
        methodsProcessed: methods,
        identifiersRenamed: classes + methods,
      },
      warnings,
    };
  }

  async inspectArtifact(ctx: EngineContext, outcome: ProtectOutcome): Promise<ValidateOutcome> {
    const warnings: CompatibilityWarning[] = [];
    // The deliverable is the DEX/APK for Android, or the obfuscated jar for
    // JVM/Minecraft plugin builds (which never produce a DEX).
    const primary =
      outcome.artifacts.protected_aab ??
      outcome.artifacts.protected_apk ??
      outcome.artifacts.protected_jar;
    if (!primary || !existsSync(primary)) {
      warnings.push({
        code: 'validate.missing_output',
        severity: 'error',
        message: 'No protected artifact was produced.',
      });
      return { ok: false, warnings };
    }
    const size = (await stat(primary)).size;
    if (size === 0) {
      warnings.push({
        code: 'validate.empty_output',
        severity: 'error',
        message: 'Protected artifact is empty.',
      });
      return { ok: false, warnings };
    }
    const prefix = await readFile(primary).then((bytes) => bytes.subarray(0, 64).toString('utf8'));
    if (prefix.startsWith('BASTION-SIMULATED-ARTIFACT')) {
      warnings.push({
        code: 'validate.simulated_output',
        severity: 'error',
        message: 'A simulated placeholder is not a deployable protected artifact.',
      });
      return { ok: false, warnings };
    }
    await ctx.log(
      'validating',
      'info',
      `Artifact present (${size} bytes). Structural checks passed.`,
    );
    return { ok: true, warnings };
  }
}

function safeUntrustedProcessEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of [
    'PATH',
    'Path',
    'SystemRoot',
    'WINDIR',
    'TEMP',
    'TMP',
    'TMPDIR',
    'HOME',
    'USERPROFILE',
    'LANG',
    'LC_ALL',
  ]) {
    if (process.env[key]) env[key] = process.env[key];
  }
  return env;
}

async function collectFiles(dir: string, pattern: RegExp): Promise<string[]> {
  const out: string[] = [];
  async function walk(d: string) {
    let entries: import('node:fs').Dirent[];
    try {
      entries = await readdir(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const p = join(d, e.name);
      if (e.isDirectory()) await walk(p);
      else if (pattern.test(e.name)) out.push(p);
    }
  }
  await walk(dir);
  return out;
}

async function findFirst(dir: string, pattern: RegExp): Promise<string | undefined> {
  return (await collectFiles(dir, pattern))[0];
}

async function mappingMetrics(mappingPath: string) {
  const text = await readFile(mappingPath, 'utf8').catch(() => '');
  const classes = (text.match(/^\S.*? -> \S+:$/gm) ?? []).length;
  return { classesProcessed: classes, identifiersRenamed: classes };
}

function zipFiles(files: Array<{ path: string; name: string }>, dest: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const output = createWriteStream(dest);
    const archive = archiver('zip', { zlib: { level: 9 } });
    output.on('close', () => resolve());
    archive.on('error', reject);
    archive.pipe(output);
    for (const f of files) archive.file(f.path, { name: f.name });
    void archive.finalize();
  });
}

function runProcess(
  cmd: string,
  args: string[],
  cwd: string,
  ctx: EngineContext,
  env?: NodeJS.ProcessEnv,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { cwd, env, shell: process.platform === 'win32' });
    child.stdout.on('data', (d) => void ctx.log('protecting', 'debug', d.toString().trim()));
    child.stderr.on('data', (d) => void ctx.log('protecting', 'warn', d.toString().trim()));
    ctx.signal?.addEventListener('abort', () => child.kill('SIGKILL'));
    child.on('error', reject);
    child.on('close', (code) =>
      code === 0
        ? resolve()
        : reject(Object.assign(new Error(`${cmd} exited ${code}`), { code: 'build_failed' })),
    );
  });
}

export function sha256File(path: string): Promise<string> {
  return readFile(path).then((buf) => createHash('sha256').update(buf).digest('hex'));
}

/** Pick the API used for type resolution from the requested runtime first. */
export function bundledMinecraftLibraries(version?: string): { apiJar: string; adventureKeyJar: string } {
  // npm workspace scripts run from the worker package, while Docker copies the
  // bundled libraries to the repository root. Resolve them from this source
  // file so both launch locations use the same files.
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
  const paper = (...parts: string[]) => join(root, 'libraries', 'io', 'papermc', 'paper', 'paper-api', ...parts);
  const adventure = (...parts: string[]) => join(root, 'libraries', 'net', 'kyori', 'adventure-key', ...parts);
  if (version?.startsWith('26.')) {
    return {
      apiJar: paper('26.2.build.121-stable', 'paper-api-26.2.build.121-stable.jar'),
      adventureKeyJar: adventure('5.2.0', 'adventure-key-5.2.0.jar'),
    };
  }
  if (!version || version.startsWith('1.21')) {
    return {
      apiJar: paper('1.21.11-R0.1-SNAPSHOT', 'paper-api-1.21.11-R0.1-SNAPSHOT.jar'),
      adventureKeyJar: adventure('4.26.1', 'adventure-key-4.26.1.jar'),
    };
  }
  return {
    apiJar: paper('1.20-R0.1-SNAPSHOT', 'paper-api-1.20-R0.1-SNAPSHOT.jar'),
    adventureKeyJar: adventure('4.14.0', 'adventure-key-4.14.0.jar'),
  };
}

/**
 * Adapts class headers in input jars so R8 can process modern bytecode (Java 22-25+),
 * tracking original class versions to restore them on the final artifact.
 */
async function adaptClassesForR8(
  ctx: EngineContext,
  inputJars: string[],
): Promise<{ nextInputs: string[]; originalVersions: Map<string, number> }> {
  const originalVersions = new Map<string, number>();
  const nextInputs: string[] = [];

  for (const inputPath of inputJars) {
    if (!existsSync(inputPath)) continue;
    const st = await stat(inputPath);
    if (st.isDirectory()) {
      // Find all class files in directory
      const { readdir } = await import('node:fs/promises');
      const walk = async (d: string): Promise<string[]> => {
        const entries = await readdir(d, { withFileTypes: true });
        const files: string[] = [];
        for (const e of entries) {
          const res = join(d, e.name);
          if (e.isDirectory()) files.push(...(await walk(res)));
          else if (e.isFile() && e.name.endsWith('.class')) files.push(res);
        }
        return files;
      };
      const classFiles = await walk(inputPath);
      for (const cf of classFiles) {
        const data = await readFile(cf);
        if (data.length >= 8 && data.readUInt32BE(0) === 0xcafebabe) {
          const major = data.readUInt16BE(6);
          const rel = cf
            .slice(inputPath.length)
            .replace(/^[/\\]+/, '')
            .replace(/\\/g, '/');
          originalVersions.set(rel, major);
          if (major > 65) {
            const patched = Buffer.from(data);
            patched.writeUInt16BE(65, 6);
            await writeFile(cf, patched);
          }
        }
      }
      nextInputs.push(inputPath);
      continue;
    }

    if (!inputPath.endsWith('.jar') && !inputPath.endsWith('.aar')) {
      nextInputs.push(inputPath);
      continue;
    }
    const buf = await readFile(inputPath);
    const zip = await Open.buffer(buf);
    let hasModern = false;

    for (const f of zip.files) {
      if (f.path.endsWith('.class')) {
        const data = await f.buffer();
        if (data.length >= 8 && data.readUInt32BE(0) === 0xcafebabe) {
          const major = data.readUInt16BE(6);
          originalVersions.set(f.path, major);
          if (major > 65) hasModern = true;
        }
      }
    }

    if (!hasModern) {
      nextInputs.push(inputPath);
      continue;
    }

    const pathHash = createHash('sha256').update(inputPath).digest('hex').slice(0, 12);
    const adaptedJar = join(ctx.workspaceDir, `r8compat-${pathHash}-${inputPath.split(/[\\/]/).pop()}`);
    await new Promise<void>((resolve, reject) => {
      const output = createWriteStream(adaptedJar);
      const archive = archiver('zip', { zlib: { level: 9 } });
      output.on('close', resolve);
      archive.on('error', reject);
      archive.pipe(output);

      (async () => {
        for (const f of zip.files) {
          let data = await f.buffer();
          if (
            f.path.endsWith('.class') &&
            data.length >= 8 &&
            data.readUInt32BE(0) === 0xcafebabe
          ) {
            const major = data.readUInt16BE(6);
            if (major > 65) {
              const patched = Buffer.from(data);
              patched.writeUInt16BE(65, 6); // Adapt to V21 for R8
              data = patched;
            }
          }
          archive.append(data, { name: f.path });
        }
        archive.finalize();
      })().catch(reject);
    });

    nextInputs.push(adaptedJar);
  }

  return { nextInputs, originalVersions };
}

/**
 * Restores original target class versions on the output jar.
 */
async function restoreClassVersions(
  outputPath: string,
  originalVersions: Map<string, number>,
): Promise<void> {
  if (originalVersions.size === 0) return;

  const buf = await readFile(outputPath);
  const zip = await Open.buffer(buf);
  const tempPath = outputPath + '.tmp.jar';

  await new Promise<void>((resolve, reject) => {
    const output = createWriteStream(tempPath);
    const archive = archiver('zip', { zlib: { level: 9 } });
    output.on('close', resolve);
    archive.on('error', reject);
    archive.pipe(output);

    (async () => {
      for (const f of zip.files) {
        let data = await f.buffer();
        if (f.path.endsWith('.class') && data.length >= 8 && data.readUInt32BE(0) === 0xcafebabe) {
          const origMajor = originalVersions.get(f.path);
          if (origMajor != null && origMajor > 65) {
            const patched = Buffer.from(data);
            patched.writeUInt16BE(origMajor, 6);
            data = patched;
          }
        }
        archive.append(data, { name: f.path });
      }
      archive.finalize();
    })().catch(reject);
  });

  const { rename } = await import('node:fs/promises');
  await rename(tempPath, outputPath);
}

/**
 * Merges non-class resources (plugin.yml, assets, license tokens, encrypted resources)
 * from input jars into the output jar emitted by R8.
 */
/**
 * Rewrite the entry-class fields of plugin.yml / paper-plugin.yml inside a jar
 * to the names R8 assigned (from mapping.txt). Only the specific scalar values
 * change; everything else in the descriptor is preserved byte-for-byte. Returns
 * the rewrites performed (empty if the entry class was kept / not renamed).
 */
async function rewriteJarDescriptors(
  targetJar: string,
  mappingPath: string,
): Promise<Array<{ field: string; from: string; to: string }>> {
  if (!existsSync(mappingPath)) return [];
  const renameMap = parseR8ClassRenameMap(await readFile(mappingPath, 'utf8').catch(() => ''));
  if (renameMap.size === 0) return [];

  const targetBuf = await readFile(targetJar);
  const targetZip = await Open.buffer(targetBuf);
  const descriptorNames = new Set(['plugin.yml', 'paper-plugin.yml']);

  const rewritten = new Map<string, Buffer>();
  const allRewrites: Array<{ field: string; from: string; to: string }> = [];
  for (const file of targetZip.files) {
    if (file.type !== 'File' || !descriptorNames.has(file.path)) continue;
    const text = (await file.buffer()).toString('utf8');
    const { text: newText, rewrites } = rewriteDescriptorEntryClasses(text, renameMap);
    if (rewrites.length > 0) {
      rewritten.set(file.path, Buffer.from(newText, 'utf8'));
      allRewrites.push(...rewrites);
    }
  }
  if (rewritten.size === 0) return [];

  // Repackage, substituting the rewritten descriptor entries.
  const tempJar = targetJar + '.desc.jar';
  await new Promise<void>((resolve, reject) => {
    const output = createWriteStream(tempJar);
    const archive = archiver('zip', { zlib: { level: 9 } });
    output.on('close', resolve);
    archive.on('error', reject);
    archive.pipe(output);
    (async () => {
      for (const file of targetZip.files) {
        if (file.path.endsWith('/')) continue;
        const data = rewritten.get(file.path) ?? (await file.buffer());
        archive.append(data, { name: file.path });
      }
      archive.finalize();
    })().catch(reject);
  });
  const { rename } = await import('node:fs/promises');
  await rename(tempJar, targetJar);
  return allRewrites;
}

async function copyNonClassResources(sourceJars: string[], targetJar: string): Promise<void> {
  const targetBuf = await readFile(targetJar);
  const targetZip = await Open.buffer(targetBuf);
  const existing = new Set(targetZip.files.map((f) => f.path));

  const toAdd: Array<{ path: string; data: Buffer }> = [];
  for (const src of sourceJars) {
    if (!existsSync(src) || (!src.endsWith('.jar') && !src.endsWith('.aar'))) continue;
    const srcBuf = await readFile(src);
    const srcZip = await Open.buffer(srcBuf);
    for (const entry of srcZip.files) {
      if (entry.path.endsWith('/') || entry.path.endsWith('.class')) continue;
      if (existing.has(entry.path)) continue;
      existing.add(entry.path);
      const data = await entry.buffer();
      toAdd.push({ path: entry.path, data });
    }
  }

  if (toAdd.length === 0) return;

  const tempJar = targetJar + '.merged.jar';
  await new Promise<void>((resolve, reject) => {
    const output = createWriteStream(tempJar);
    const archive = archiver('zip', { zlib: { level: 9 } });
    output.on('close', resolve);
    archive.on('error', reject);
    archive.pipe(output);

    (async () => {
      for (const file of targetZip.files) {
        if (!file.path.endsWith('/')) {
          const data = await file.buffer();
          archive.append(data, { name: file.path });
        }
      }
      for (const item of toAdd) {
        archive.append(item.data, { name: item.path });
      }
      archive.finalize();
    })().catch(reject);
  });

  const { rename } = await import('node:fs/promises');
  await rename(tempJar, targetJar);
}

/**
 * Scans jars for non-code bloat / temporary editor artifacts safe to shrink in generic jars.
 */
async function discoverGenericShrinkableResources(jars: string[]): Promise<string[]> {
  const shrinkable: string[] = [];
  const patterns = [
    /^\.DS_Store$/i,
    /Thumbs\.db$/i,
    /^\.git/i,
    /^LICENSE(\.txt|\.md)?$/i,
    /^README(\.txt|\.md)?$/i,
    /^NOTICE(\.txt|\.md)?$/i,
    /^DEPENDENCIES$/i,
    /^about\.html$/i,
    /\.bak$/i,
    /\.tmp$/i,
  ];
  for (const jar of jars) {
    try {
      const buf = await readFile(jar);
      const zip = await Open.buffer(buf);
      for (const f of zip.files) {
        if (f.path.endsWith('/') || f.path.endsWith('.class')) continue;
        const name = f.path.split(/[\\/]/).pop() ?? '';
        if (patterns.some((p) => p.test(name) || p.test(f.path))) {
          shrinkable.push(f.path);
        }
      }
    } catch {
      // ignore
    }
  }
  return Array.from(new Set(shrinkable));
}
