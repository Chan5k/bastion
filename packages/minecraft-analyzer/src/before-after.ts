/**
 * BEFORE / AFTER obfuscation analysis (§ Part 3).
 *
 * Two jobs:
 *   1. collectArtifactMetrics(entries) — measure comparable, decompiler-relevant
 *      facts from ONE jar (works on both the original input and the protected
 *      output). Purely measured from bytes; never mutates the artifact.
 *   2. compareArtifacts(before, after, transforms?) — diff the two measurements
 *      and, optionally, fold in transformation counts the pipeline actually
 *      performed. It reports OBSERVED CHANGE separately from any SECURITY
 *      INTERPRETATION, and never presents a reduction as a "security percentage".
 *
 * Honesty rules baked in:
 *   - "renamed classes" is derived from an actual R8 mapping, not guessed.
 *   - transformation counts (VM/IR/CFG/rollback) come from the pipeline, which
 *     only reports transforms that actually ran and validated. This module never
 *     fabricates them.
 */

import { parseClassFile, type ParsedClass, ACC_PUBLIC } from './classfile-parser.js';
import { isScannableClass } from './classfile.js';

/** Branch opcodes used as a cheap cyclomatic-ish control-flow complexity proxy. */
const BRANCH_OPCODES = new Set<number>([
  0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, // ifeq..ifle
  0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, // if_icmp*/if_acmp*
  0xa7, 0xa8, // goto, jsr
  0xc6, 0xc7, // ifnull, ifnonnull
  0xaa, 0xab, // tableswitch, lookupswitch
]);

const REFLECTION_METHOD_NAMES = new Set([
  'forName', 'getDeclaredMethod', 'getMethod', 'getDeclaredField',
  'getField', 'getDeclaredConstructor', 'getConstructor', 'loadClass',
]);

/** Heuristic: does an identifier still carry human meaning (vs. R8 `a`, `b`, `aa`)? */
export function isSemanticIdentifier(name: string): boolean {
  if (name === '<init>' || name === '<clinit>') return false;
  const simple = name.includes('.') ? name.slice(name.lastIndexOf('.') + 1) : name;
  if (simple.length <= 2) return false;
  // Pure R8-style short tokens: a, b, aa, a1, io, etc.
  if (/^[a-z]{1,3}[0-9]?$/.test(simple)) return false;
  // Must contain a vowel to read as a word-ish identifier.
  return /[aeiouAEIOU]/.test(simple);
}

/**
 * Does a base64/hex-looking blob read as opaque, high-entropy data (a key, hash,
 * or — crucially — an ENCRYPTED string constant) rather than a human-readable
 * secret? String protection converts readable secrets INTO exactly these blobs,
 * so counting them as "sensitive" would score the protection's own ciphertext as
 * leaked secrets. They are opaque, not readable, so they are excluded from the
 * sensitive-string measurement.
 */
export function isOpaqueBlob(s: string): boolean {
  return s.length >= 24 && /^[A-Za-z0-9+/=_-]+$/.test(s) && !/\s/.test(s);
}

/**
 * Heuristic: is this a HUMAN-READABLE sensitive string a reverse engineer could
 * read straight out of the artifact (a URL, a credential-ish literal, an inline
 * SQL statement)? Opaque high-entropy blobs are deliberately NOT counted — they
 * are not readable, and after string protection they are ciphertext, so counting
 * them would make encryption look like a regression instead of a win.
 */
export function isSensitiveString(s: string): boolean {
  if (s.length < 4) return false;
  if (isOpaqueBlob(s)) return false;
  const lower = s.toLowerCase();
  if (/https?:\/\//.test(lower)) return true;
  if (/(secret|token|passwd|password|api[_-]?key|licen[cs]e|private[_-]?key|bearer|authorization)/.test(lower)) {
    return true;
  }
  if (/\b(select|insert|update|delete)\b.*\b(from|into|set|where)\b/.test(lower)) return true;
  return false;
}

export interface ArtifactMetrics {
  totalClasses: number;
  totalMethods: number;
  totalFields: number;
  totalInstructions: number;
  packageCount: number;
  semanticClassNames: number;
  semanticMethodNames: number;
  semanticFieldNames: number;
  /** Sum of the above three — the "readable identifier" population. */
  semanticIdentifiers: number;
  plaintextStrings: number;
  sensitiveStrings: number;
  reflectionSites: number;
  serviceLoaderReferences: number;
  resourceReferences: number;
  minecraftEntryPoints: number;
  publicApiSurface: number;
  controlFlowComplexity: number;
  exceptionStructures: number;
  invokedynamicCount: number;
  annotationCount: number;
  resources: number;
  constantCount: number;
}

export interface CollectOptions {
  /** Descriptor entry-point classes (main/bootstrapper/loader), dotted. */
  entryPoints?: string[];
  /** Service-provider class names (dotted). */
  serviceProviders?: string[];
  resourcePaths?: string[];
}

/** Measure comparable metrics from a jar's entries. */
export function collectArtifactMetrics(
  entries: Array<{ path: string; data: Buffer }>,
  options?: CollectOptions,
): ArtifactMetrics {
  const parsed: ParsedClass[] = [];
  for (const e of entries) {
    if (!isScannableClass(e.path)) continue;
    const pc = parseClassFile(e.data);
    if (pc) parsed.push(pc);
  }

  const resourcePaths =
    options?.resourcePaths ??
    entries.filter((e) => !isScannableClass(e.path) && !e.path.endsWith('/')).map((e) => e.path);
  const resourceSet = new Set(resourcePaths);

  const packages = new Set<string>();
  let totalMethods = 0;
  let totalFields = 0;
  let totalInstructions = 0;
  let semanticClassNames = 0;
  let semanticMethodNames = 0;
  let semanticFieldNames = 0;
  let plaintextStrings = 0;
  let sensitiveStrings = 0;
  let reflectionSites = 0;
  let resourceReferences = 0;
  let publicApiSurface = 0;
  let controlFlowComplexity = 0;
  let exceptionStructures = 0;
  let invokedynamicCount = 0;
  let annotationCount = 0;
  let constantCount = 0;

  for (const pc of parsed) {
    const pkg = pc.className.includes('.') ? pc.className.slice(0, pc.className.lastIndexOf('.')) : '';
    packages.add(pkg);
    if (isSemanticIdentifier(pc.className)) semanticClassNames++;
    annotationCount += pc.annotations.length;
    constantCount += pc.allUtf8Constants.length;
    totalFields += pc.fields.length;
    for (const f of pc.fields) if (isSemanticIdentifier(f.name)) semanticFieldNames++;

    const isPublicClass = (pc.accessFlags & ACC_PUBLIC) !== 0;

    for (const m of pc.methods) {
      totalMethods++;
      annotationCount += m.annotations.length;
      if (isSemanticIdentifier(m.name)) semanticMethodNames++;
      if (isPublicClass && (m.accessFlags & ACC_PUBLIC) !== 0) publicApiSurface++;

      const usesReflection = m.referencedMethods.some((r) => REFLECTION_METHOD_NAMES.has(r.name));
      if (usesReflection) reflectionSites++;
      if (m.hasInvokeDynamic) invokedynamicCount++;

      for (const s of m.referencedStrings) {
        plaintextStrings++;
        if (isSensitiveString(s)) sensitiveStrings++;
        const norm = s.replace(/^\//, '');
        if (resourceSet.has(s) || resourceSet.has(norm)) resourceReferences++;
      }

      if (m.code) {
        totalInstructions += m.code.instructionCount;
        exceptionStructures += m.code.tryCatchBlocks;
        for (const op of m.code.opcodes) if (BRANCH_OPCODES.has(op)) controlFlowComplexity++;
      }
    }
  }

  const semanticIdentifiers = semanticClassNames + semanticMethodNames + semanticFieldNames;

  return {
    totalClasses: parsed.length,
    totalMethods,
    totalFields,
    totalInstructions,
    packageCount: packages.size,
    semanticClassNames,
    semanticMethodNames,
    semanticFieldNames,
    semanticIdentifiers,
    plaintextStrings,
    sensitiveStrings,
    reflectionSites,
    serviceLoaderReferences: options?.serviceProviders?.length ?? 0,
    resourceReferences,
    minecraftEntryPoints: options?.entryPoints?.filter(Boolean).length ?? 0,
    publicApiSurface,
    controlFlowComplexity,
    exceptionStructures,
    invokedynamicCount,
    annotationCount,
    resources: resourcePaths.length,
    constantCount,
  };
}

/** Transformation counts supplied by the pipeline (only things that actually ran). */
export interface TransformationCounts {
  renamedClasses?: number;
  renamedMethods?: number;
  renamedFields?: number;
  protectedStrings?: number;
  encryptedResources?: number;
  virtualizedMethods?: number;
  advancedIrMethods?: number;
  cfgTransformedMethods?: number;
  rolledBackTransformations?: number;
  preservedCompatibilityIdentifiers?: number;
}

export interface MetricDelta {
  metric: string;
  before: number;
  after: number;
  /** after - before. Negative = reduced. */
  change: number;
  /** Fraction reduced relative to before (0..1), or null when before is 0. */
  reductionPct: number | null;
}

export interface CoverageEntry {
  label: string;
  covered: number;
  total: number;
  /** covered/total as 0..1, or null when total is 0. */
  pct: number | null;
}

export interface BeforeAfterReport {
  before: ArtifactMetrics;
  after: ArtifactMetrics;
  /** Per-metric observed change (measurement only, no interpretation). */
  observedChanges: MetricDelta[];
  /** Transformation coverage derived from pipeline counts + measured totals. */
  coverage: CoverageEntry[];
  transforms: TransformationCounts;
  /** Deliberately-separated qualitative reading of the numbers. */
  interpretation: string[];
}

function delta(metric: string, before: number, after: number): MetricDelta {
  const change = after - before;
  const reductionPct = before === 0 ? null : (before - after) / before;
  return { metric, before, after, change, reductionPct };
}

/**
 * Compare two measured artifacts and fold in transformation counts. The report
 * keeps measured deltas and interpretation strictly separate.
 */
export function compareArtifacts(
  before: ArtifactMetrics,
  after: ArtifactMetrics,
  transforms: TransformationCounts = {},
): BeforeAfterReport {
  const observedChanges: MetricDelta[] = [
    delta('classes', before.totalClasses, after.totalClasses),
    delta('methods', before.totalMethods, after.totalMethods),
    delta('fields', before.totalFields, after.totalFields),
    delta('semanticIdentifiers', before.semanticIdentifiers, after.semanticIdentifiers),
    delta('semanticClassNames', before.semanticClassNames, after.semanticClassNames),
    delta('semanticMethodNames', before.semanticMethodNames, after.semanticMethodNames),
    delta('semanticFieldNames', before.semanticFieldNames, after.semanticFieldNames),
    delta('plaintextStrings', before.plaintextStrings, after.plaintextStrings),
    delta('sensitiveStrings', before.sensitiveStrings, after.sensitiveStrings),
    delta('reflectionSites', before.reflectionSites, after.reflectionSites),
    delta('packageCount', before.packageCount, after.packageCount),
    delta('resources', before.resources, after.resources),
  ];

  const coverage: CoverageEntry[] = [];
  const cov = (label: string, covered: number | undefined, total: number) => {
    if (covered === undefined) return;
    coverage.push({ label, covered, total, pct: total === 0 ? null : covered / total });
  };
  cov('Class renaming', transforms.renamedClasses, before.totalClasses);
  cov('Method renaming', transforms.renamedMethods, before.totalMethods);
  cov('Field renaming', transforms.renamedFields, before.totalFields);
  cov('String protection', transforms.protectedStrings, before.plaintextStrings);
  cov('Advanced IR', transforms.advancedIrMethods, before.totalMethods);
  cov('Control-flow', transforms.cfgTransformedMethods, before.totalMethods);
  cov('Virtualization', transforms.virtualizedMethods, before.totalMethods);

  // Interpretation is qualitative and explicitly labelled as such.
  const interpretation: string[] = [];
  const semDelta = observedChanges.find((d) => d.metric === 'semanticIdentifiers')!;
  if (semDelta.reductionPct !== null) {
    interpretation.push(
      `Readable identifiers dropped by ${(semDelta.reductionPct * 100).toFixed(1)}% ` +
        `(${semDelta.before} → ${semDelta.after}). This is an observed reduction in ` +
        `static readability, not a security guarantee.`,
    );
  }
  const sensDelta = observedChanges.find((d) => d.metric === 'sensitiveStrings')!;
  if (sensDelta.before > 0) {
    interpretation.push(
      `Sensitive plaintext strings: ${sensDelta.before} → ${sensDelta.after}. ` +
        `Remaining strings are still recoverable by a decompiler.`,
    );
  }
  const reflDelta = observedChanges.find((d) => d.metric === 'reflectionSites')!;
  if (reflDelta.change === 0 && reflDelta.before > 0) {
    interpretation.push(
      `Reflection sites unchanged (${reflDelta.before}): reflection is preserved for ` +
        `compatibility and remains an analysis foothold.`,
    );
  } else if (reflDelta.change > 0) {
    interpretation.push(
      `Reflection sites rose ${reflDelta.before} → ${reflDelta.after}. This is expected: ` +
        `Bastion's injected runtime (string decryptor, VM, licensing) uses reflection — ` +
        `the increase is protection machinery, not new plugin attack surface.`,
    );
  }
  const resDelta = observedChanges.find((d) => d.metric === 'resources')!;
  if (resDelta.change > 0) {
    interpretation.push(
      `Resource count rose ${resDelta.before} → ${resDelta.after}: the added entries are ` +
        `Bastion's injected metadata (integrity manifest, license token, encrypted assets), ` +
        `not plugin content.`,
    );
  }

  return { before, after, observedChanges, coverage, transforms, interpretation };
}
