/**
 * Reflection-aware rename risk assessment (§ Part 1 — reflection-aware renaming).
 *
 * Consumes the reference graph and, for every internal class, decides how risky
 * it is to rename that class's *name* (members are governed separately). This is
 * evidence-driven, not superstition-driven:
 *
 *   AGGRESSIVE WHEN PROVABLY SAFE  — a class that is only ever reached through
 *     ordinary bytecode references is SAFE: R8 rewrites every reference site
 *     atomically, so the rename is transparent.
 *
 *   CONSERVATIVE WHEN EVIDENCE IS WEAK — a class named by a reflection constant,
 *     a ServiceLoader provider entry, an entry point in plugin.yml, or a bare
 *     dotted string literal is progressively riskier, because those reference
 *     sites are NOT guaranteed to be rewritten with the class.
 *
 * The result is ADVISORY. It produces keep-rule fragments the existing planner
 * can merge, but it does not change any default: callers must opt in. It never
 * claims a rename is safe unless the evidence supports it.
 */

import type { ReferenceGraph, GraphEdge, Confidence } from './reference-graph.js';
import { edgesTargeting } from './reference-graph.js';

export type RenameRisk = 'SAFE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'DO_NOT_RENAME';

export type TransformationPolicy =
  /** Rename the class name and its non-boundary members. */
  | 'RENAME'
  /** Keep the class NAME but allow member obfuscation (used for entry points). */
  | 'RENAME_MEMBERS_ONLY'
  /** Keep the class name (and, for safety, its externally-visible members). */
  | 'KEEP_NAME';

export interface RenameRiskCandidate {
  originalName: string;
  /** R8 assigns the concrete replacement; we only decide policy, so this is null. */
  proposedName: string | null;
  risk: RenameRisk;
  /** Confidence in the risk verdict itself (how strong the evidence is). */
  confidence: Confidence;
  reasons: string[];
  /** The graph edges that drove the verdict (the "why"). */
  references: Array<{ from: string; kind: GraphEdge['kind']; confidence: Confidence; reason: string }>;
  transformationPolicy: TransformationPolicy;
}

export interface RenameRiskOptions {
  /**
   * When true, entry classes (main/bootstrapper/loader) are eligible for
   * RENAME_MEMBERS_ONLY (the class can be renamed by R8 with descriptor rewrite,
   * lifecycle methods preserved). Mirrors MinecraftOptions.renameEntryClasses.
   * Default false → entry classes are DO_NOT_RENAME.
   */
  renameEntryClasses?: boolean;
}

const RISK_ORDER: RenameRisk[] = ['SAFE', 'LOW', 'MEDIUM', 'HIGH', 'DO_NOT_RENAME'];

function maxRisk(a: RenameRisk, b: RenameRisk): RenameRisk {
  return RISK_ORDER.indexOf(a) >= RISK_ORDER.indexOf(b) ? a : b;
}

/**
 * Assess rename risk for a single class given the edges that target it.
 */
export function assessClass(
  className: string,
  incoming: GraphEdge[],
  options?: RenameRiskOptions,
): RenameRiskCandidate {
  const reasons: string[] = [];
  const references = incoming.map((e) => ({
    from: e.from,
    kind: e.kind,
    confidence: e.confidence,
    reason: e.reason,
  }));

  let risk: RenameRisk = 'SAFE';
  let confidence: Confidence = 'HIGH';
  let isEntry = false;
  let policy: TransformationPolicy = 'RENAME';

  const has = (k: GraphEdge['kind'], conf?: Confidence) =>
    incoming.some((e) => e.kind === k && (conf ? e.confidence === conf : true));

  // Minecraft entry point (main/bootstrapper/loader): instantiated by name.
  if (has('MINECRAFT_METADATA')) {
    isEntry = true;
    reasons.push('Named as a Minecraft entry point in the plugin descriptor');
    if (options?.renameEntryClasses) {
      risk = maxRisk(risk, 'HIGH');
      policy = 'RENAME_MEMBERS_ONLY';
      reasons.push('Entry-class rename enabled: renamable only with descriptor rewrite + load-test gate');
    } else {
      risk = 'DO_NOT_RENAME';
      policy = 'KEEP_NAME';
    }
  }

  // ServiceLoader provider: SPI instantiates the exact class name from a text file.
  if (has('SERVICE_LOADER')) {
    risk = maxRisk(risk, 'DO_NOT_RENAME');
    policy = 'KEEP_NAME';
    confidence = 'HIGH';
    reasons.push('Declared as a ServiceLoader provider (instantiated by exact name)');
  }

  // Reflection with a resolved constant target: HIGH risk. R8 *can* keep string
  // and class consistent with -adaptclassstrings, but we cannot prove that here,
  // so we stay conservative.
  if (has('REFLECTION', 'HIGH')) {
    risk = maxRisk(risk, 'HIGH');
    confidence = 'HIGH';
    reasons.push('Referenced by a reflection call using a constant class-name string');
  }

  // A bare dotted literal equal to this class name: could be a dynamic reference.
  if (has('STRING_DERIVED_REFERENCE')) {
    risk = maxRisk(risk, 'MEDIUM');
    confidence = confidence === 'HIGH' ? 'MEDIUM' : confidence;
    reasons.push('A string constant elsewhere equals this class name (possible dynamic use)');
  }

  // Reflection present but unresolved does not, by itself, make THIS class unsafe
  // to rename — it makes the reflecting class's targets uncertain. We surface it
  // as low-grade uncertainty only.
  if (has('REFLECTION', 'UNKNOWN')) {
    risk = maxRisk(risk, 'LOW');
    if (confidence === 'HIGH') confidence = 'MEDIUM';
    reasons.push('Involved in reflection with unresolved targets (weak evidence)');
  }

  // Annotation-only visibility is generally safe under consistent renaming.
  if (has('ANNOTATION') && risk === 'SAFE') {
    risk = maxRisk(risk, 'LOW');
    reasons.push('Referenced as an annotation type');
  }

  // Direct references only → provably safe.
  const onlyDirect =
    incoming.length > 0 &&
    incoming.every((e) => e.kind === 'DIRECT_REFERENCE') &&
    !isEntry;
  if (onlyDirect && risk === 'SAFE') {
    reasons.push('Reached only through ordinary bytecode references (rewritten atomically by R8)');
  }
  if (incoming.length === 0 && !isEntry) {
    reasons.push('No inbound references detected — internal/private class');
  }

  // Resolve final policy from risk (unless entry already set it).
  if (policy === 'RENAME') {
    switch (risk) {
      case 'SAFE':
      case 'LOW':
        policy = 'RENAME';
        break;
      case 'MEDIUM':
      case 'HIGH':
      case 'DO_NOT_RENAME':
        policy = 'KEEP_NAME';
        break;
    }
  }

  return {
    originalName: className,
    proposedName: null,
    risk,
    confidence,
    reasons,
    references,
    transformationPolicy: policy,
  };
}

export interface RenameRiskReport {
  candidates: RenameRiskCandidate[];
  summary: {
    total: number;
    byRisk: Record<RenameRisk, number>;
    byPolicy: Record<TransformationPolicy, number>;
    renamable: number;
    kept: number;
  };
  /** Keep-rule fragments for classes that must not be renamed (advisory). */
  keepRules: string[];
}

/**
 * Assess every internal class in the graph and produce an advisory report.
 */
export function assessRenameRisk(graph: ReferenceGraph, options?: RenameRiskOptions): RenameRiskReport {
  const candidates: RenameRiskCandidate[] = [];
  for (const className of [...graph.internalClasses].sort()) {
    candidates.push(assessClass(className, edgesTargeting(graph, className), options));
  }

  const byRisk = { SAFE: 0, LOW: 0, MEDIUM: 0, HIGH: 0, DO_NOT_RENAME: 0 } as Record<RenameRisk, number>;
  const byPolicy = { RENAME: 0, RENAME_MEMBERS_ONLY: 0, KEEP_NAME: 0 } as Record<TransformationPolicy, number>;
  const keepRules: string[] = [];

  for (const c of candidates) {
    byRisk[c.risk]++;
    byPolicy[c.transformationPolicy]++;
    if (c.transformationPolicy === 'KEEP_NAME') {
      keepRules.push(`-keep class ${c.originalName}`);
    } else if (c.transformationPolicy === 'RENAME_MEMBERS_ONLY') {
      keepRules.push(`-keep,allowobfuscation class ${c.originalName}`);
    }
  }

  const renamable = byPolicy.RENAME + byPolicy.RENAME_MEMBERS_ONLY;
  const kept = byPolicy.KEEP_NAME;

  return {
    candidates,
    summary: { total: candidates.length, byRisk, byPolicy, renamable, kept },
    keepRules,
  };
}
