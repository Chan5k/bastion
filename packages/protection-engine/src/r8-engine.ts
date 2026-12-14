import type {
  CompatibilityWarning,
  ProtectionConfig,
  ProtectionReport,
} from '@bastion/shared';
import {
  emptyMetrics,
  type EngineContext,
  type ProtectOutcome,
  type ProtectionEngine,
  type ValidateOutcome,
} from './engine.js';
import { composeKeepRules } from './keeprules.js';
import { enabledTransforms } from './transforms/index.js';

/**
 * R8-backed protection engine.
 *
 * Responsibilities that are fully specified here (deterministic, testable):
 *  - configure(): translate a ProtectionConfig into the concrete keep-rule set
 *    and the list of enabled transformations.
 *  - generateReport(): produce the factual protection report.
 *
 * Responsibilities delegated to the worker's toolchain integration (they need
 * the Android SDK/R8 jar and are stubbed with clear boundaries here):
 *  - analyze(): pre-flight risks.
 *  - protect(): invoke R8 + targeted bytecode passes.
 *  - validate(): inspect the produced artifact.
 *
 * A concrete toolchain runner is injected so this class stays pure and unit
 * testable, and so the toolchain is independently replaceable.
 */
export interface ToolchainRunner {
  /** Runs R8 (and any bytecode passes) and returns produced artifact paths + raw metrics. */
  runProtection(ctx: EngineContext, keepRules: string): Promise<ProtectOutcome>;
  /** Inspects the produced artifact for structural validity. */
  inspectArtifact(ctx: EngineContext, outcome: ProtectOutcome): Promise<ValidateOutcome>;
  /** Reports the tool versions used, for the report. */
  toolVersions(): Record<string, string>;
}

export class R8ProtectionEngine implements ProtectionEngine {
  readonly name = 'r8-engine';
  readonly version = '0.1.0';

  constructor(private readonly toolchain: ToolchainRunner) {}

  /**
   * Transforms that are fully implemented today (R8-backed). Anything enabled
   * in the config but NOT in this set is reported honestly as "configured but
   * not yet applied" — we never present a placeholder as if it ran.
   */
  private static readonly IMPLEMENTED = new Set([
    'identifier-renaming',
    'code-shrinking',
    'optimization',
    'remove-source-metadata',
    'resource-shrinking',
  ]);

  async analyze(ctx: EngineContext): Promise<{ warnings: CompatibilityWarning[] }> {
    const warnings: CompatibilityWarning[] = [];
    // string-encryption is implemented as a real bytecode pass in the worker; it
    // reports its own status at protect time, so it is intentionally not listed
    // here. Only genuinely-unimplemented transforms warn up front.
    const NOT_YET: Record<string, string> = {
      integrity:
        'Integrity/tamper checks run via the Bastion integrity SDK (dev.bastion.integrity.BastionIntegrity), not as an auto-injected bytecode pass.',
    };
    for (const t of enabledTransforms(ctx.config)) {
      if (R8ProtectionEngine.IMPLEMENTED.has(t.id)) continue;
      const msg = NOT_YET[t.id];
      if (msg) {
        warnings.push({
          code: `transform.not_applied.${t.id}`,
          severity: 'warning',
          message: msg,
          suggestion: 'Rely on identifier obfuscation and shrinking for now; do not ship secrets as plaintext constants.',
        });
      }
    }
    await ctx.log('analyzing', 'info', 'Static pre-flight completed.');
    return { warnings };
  }

  configure(config: ProtectionConfig): { keepRules: string; enabled: string[] } {
    const { text } = composeKeepRules(config);
    return { keepRules: text, enabled: enabledTransforms(config).map((t) => t.id) };
  }

  async protect(ctx: EngineContext): Promise<ProtectOutcome> {
    const { keepRules } = this.configure(ctx.config);
    await ctx.log('protecting', 'info', `Applying ${enabledTransforms(ctx.config).length} transformation module(s).`);
    return this.toolchain.runProtection(ctx, keepRules);
  }

  async validate(ctx: EngineContext, outcome: ProtectOutcome): Promise<ValidateOutcome> {
    await ctx.log('validating', 'info', 'Validating protected artifact.');
    return this.toolchain.inspectArtifact(ctx, outcome);
  }

  generateReport(input: {
    buildNumber: number;
    version: string | null;
    config: ProtectionConfig;
    outcome: ProtectOutcome;
    validation: ValidateOutcome;
  }): ProtectionReport {
    const { buildNumber, version, config, outcome, validation } = input;
    // Only report transforms that were actually applied. Prefer the toolchain's
    // declared list (it did the work); otherwise fall back to the implemented
    // set. Configured-but-not-applied transforms are listed separately so the
    // report never implies work that did not happen.
    const active = enabledTransforms(config);
    const appliedIds = new Set(outcome.appliedTransformIds ?? active.filter((t) => R8ProtectionEngine.IMPLEMENTED.has(t.id)).map((t) => t.id));
    const applied = active.filter((t) => appliedIds.has(t.id)).map((t) => t.label);
    const configuredNotApplied = active.filter((t) => !appliedIds.has(t.id)).map((t) => t.label);
    const warnings = [...outcome.warnings, ...validation.warnings];
    const metrics = { ...emptyMetrics(), ...outcome.metrics, warnings: warnings.length };
    return {
      buildNumber,
      version,
      enabledTransformations: applied,
      configuredNotApplied,
      unloadedTechniques: outcome.unloadedTechniques,
      metrics,
      warnings,
      toolVersions: { engine: `${this.name}@${this.version}`, ...this.toolchain.toolVersions() },
      generatedAt: new Date().toISOString(),
    };
  }
}
