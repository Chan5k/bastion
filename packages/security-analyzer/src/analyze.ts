import type {
  ArtifactMetrics,
  BuildComparison,
  ProtectionScore,
  Recoverability,
  SecurityFinding,
  SecurityMeasurements,
  SecurityReport,
} from '@bastion/shared';
import { parseClass } from './classfile.js';
import {
  classifyString,
  cryptoSignatureHits,
  isInfrastructure,
  isSemanticName,
  parseMapping,
  simpleName,
} from './measure.js';

/** A class entry from a jar: its path and raw bytes. */
export interface ClassEntry {
  name: string;
  bytes: Buffer;
}

export interface AnalyzeInput {
  buildId: string;
  buildNumber: number;
  profile: string;
  buildSeed: string;
  originalClasses: ClassEntry[];
  protectedClasses: ClassEntry[];
  mappingText: string;
  originalBytes: number;
  protectedBytes: number;
  /** Which transform ids the toolchain actually applied. */
  appliedTransformIds: string[];
  /** Methods translated to the polymorphic VM (measured by the toolchain). */
  virtualizedMethods?: number;
  /** Methods control-flow obfuscated (measured by the toolchain). */
  controlFlowMethods?: number;
  /** Resource/asset files encrypted (measured by the toolchain). */
  protectedResources?: number;
  /** Licensing/integrity configured on the profile (for coverage layers). */
  config: {
    stringEncryption: boolean;
    controlFlow: boolean;
    integrity: boolean;
    licensing?: boolean;
  };
}

interface Corpus {
  classNames: string[];
  memberNames: string[];
  strings: string[];
}

function readCorpus(classes: ClassEntry[]): Corpus {
  const classNames: string[] = [];
  const memberNames: string[] = [];
  const strings: string[] = [];
  for (const c of classes) {
    const parsed = parseClass(c.bytes);
    if (!parsed) continue;
    if (parsed.className) classNames.push(parsed.className);
    memberNames.push(...parsed.methodNames, ...parsed.fieldNames);
    strings.push(...parsed.stringLiterals);
  }
  return { classNames, memberNames, strings };
}

function band(value: number): ProtectionScore['band'] {
  if (value >= 85) return 'high';
  if (value >= 65) return 'strong';
  if (value >= 40) return 'moderate';
  return 'minimal';
}

export function analyzeSecurity(input: AnalyzeInput): SecurityReport {
  const original = readCorpus(input.originalClasses);
  const prot = readCorpus(input.protectedClasses);
  const raw = parseMapping(input.mappingText);
  // Exclude Bastion's own injected runtime (bastion.*) from customer-code stats.
  const mapping = {
    classes: raw.classes.filter((c) => !isInfrastructure(c.original)),
    members: raw.members.filter((m) => !isInfrastructure(m.owner)),
  };

  // --- identifiers (measured from the authoritative R8 mapping) -------------
  const classesTransformed = mapping.classes.filter((c) => c.original !== c.renamed).length;
  const methodsTransformed = mapping.members.filter((m) => m.original !== m.renamed).length;

  // "Semantic remaining" = human-meaningful names that were KEPT (renamed==
  // original) — these are still exposed. Renamed entries are obfuscated, so we
  // never count an obfuscated output name as semantic (fixes false positives).
  const keptSemanticClasses = mapping.classes.filter(
    (c) => c.renamed === c.original && isSemanticName(simpleName(c.original)),
  );
  const keptSemanticMembers = mapping.members.filter(
    (m) => m.renamed === m.original && isSemanticName(m.original),
  );
  const semanticRemaining = keptSemanticClasses.length + keptSemanticMembers.length;

  const origSemanticClassNames = mapping.classes
    .filter((c) => isSemanticName(simpleName(c.original)))
    .map((c) => simpleName(c.original));
  const origSemanticMemberNames = mapping.members
    .filter((m) => isSemanticName(m.original))
    .map((m) => m.original);
  const origSemantic = [...origSemanticClassNames, ...origSemanticMemberNames];

  // --- strings (measured as original secrets still present verbatim) --------
  const protStringSet = new Set(prot.strings);
  const origSensitive = original.strings.map(classifyString).filter((s) => s.sensitive);
  // A sensitive string is "still exposed" only if the ORIGINAL secret survives
  // verbatim in the protected artifact. Encrypted ciphertexts are NOT counted.
  const sensitiveStillExposed = origSensitive.filter((s) => protStringSet.has(s.value));
  const stringsAnalyzed = original.strings.length;
  const stringsProtected = original.strings.filter((s) => !protStringSet.has(s)).length;

  // --- coverage (methods, from mapping) -------------------------------------
  const eligibleMethods = mapping.members.length;
  const protectedMethods = methodsTransformed;
  const excludedMethods = Math.max(0, eligibleMethods - protectedMethods);
  const coveragePct = eligibleMethods > 0 ? (protectedMethods / eligibleMethods) * 100 : 0;

  // --- artifact metrics -----------------------------------------------------
  const artifact: ArtifactMetrics = {
    originalBytes: input.originalBytes,
    protectedBytes: input.protectedBytes,
    sizeOverheadPct:
      input.originalBytes > 0
        ? Math.round(((input.protectedBytes - input.originalBytes) / input.originalBytes) * 1000) / 10
        : null,
  };

  // --- reverse-engineering ratings (measured) -------------------------------
  const idRatio = origSemantic.length > 0 ? semanticRemaining / origSemantic.length : 0;
  const identifierRecovery: Recoverability = idRatio < 0.1 ? 'low' : idRatio < 0.4 ? 'medium' : 'high';
  const strExposure: Recoverability =
    origSensitive.length === 0
      ? 'low'
      : sensitiveStillExposed.length === 0
        ? 'low'
        : sensitiveStillExposed.length / origSensitive.length < 0.25
          ? 'medium'
          : 'high';
  const cfCount = input.controlFlowMethods ?? 0;
  const applied = new Set(input.appliedTransformIds);
  const cf = applied.has('control-flow') || applied.has('control-flow-flattening') || applied.has('advanced-ir');
  const vmCount = input.virtualizedMethods ?? 0;
  const virt = applied.has('virtualization');
  const identifiersApplied = applied.has('identifier-renaming') || classesTransformed + methodsTransformed > 0;
  const stringsApplied = applied.has('string-encryption');
  const integrityApplied = applied.has('integrity') || applied.has('integrity-runtime-guard');
  const licensingApplied = applied.has('license-injection');
  const resourcesApplied =
    applied.has('resource-protection') ||
    applied.has('resource-shrinking') ||
    applied.has('resource-name-obfuscation');

  const reverseEngineering = {
    identifierRecovery,
    plaintextStringExposure: strExposure,
    cfgRecoverability: cf ? ('medium' as Recoverability) : ('high' as Recoverability),
    semanticRecoverability: identifierRecovery,
    virtualizedCodeRecoverability: virt ? ('low' as Recoverability) : ('not_evaluated' as Recoverability),
  };

  // --- score (weighted, evaluated dimensions only) --------------------------
  const idScore = Math.round((1 - idRatio) * 100);
  const strScore =
    origSensitive.length === 0 ? 100 : Math.round((1 - sensitiveStillExposed.length / origSensitive.length) * 100);
  const covScore = Math.round(coveragePct);
  const dimensions = [
    { id: 'identifiers', label: 'Identifier exposure', weight: 3, score: idScore, evaluated: true, detail: `${semanticRemaining} semantic names remain of ${origSemantic.length}` },
    { id: 'strings', label: 'Sensitive string exposure', weight: 3, score: strScore, evaluated: true, detail: `${sensitiveStillExposed.length} sensitive plaintext strings remain of ${origSensitive.length}` },
    { id: 'coverage', label: 'Code coverage', weight: 2, score: covScore, evaluated: true, detail: `${protectedMethods}/${eligibleMethods} methods transformed` },
    { id: 'control-flow', label: 'Control-flow protection', weight: 2, score: cf ? 70 : null, evaluated: cf, detail: cf ? 'applied' : 'not applied' },
    { id: 'virtualization', label: 'Virtualization coverage', weight: 2, score: virt ? 80 : null, evaluated: virt, detail: virt ? 'applied' : 'not applied' },
    { id: 'integrity', label: 'Integrity coverage', weight: 1, score: integrityApplied ? 60 : null, evaluated: integrityApplied, detail: integrityApplied ? 'runtime integrity checks applied' : 'not applied' },
  ];
  const evaluated = dimensions.filter((d) => d.evaluated && d.score !== null);
  const totalWeight = evaluated.reduce((a, d) => a + d.weight, 0) || 1;
  const value = Math.round(evaluated.reduce((a, d) => a + (d.score as number) * d.weight, 0) / totalWeight);
  const score: ProtectionScore = {
    value,
    band: band(value),
    dimensions,
    notEvaluated: dimensions.filter((d) => !d.evaluated).map((d) => d.label),
  };

  // --- layers ---------------------------------------------------------------
  const layers = [
    layer('identifiers', 'Identifier protection', identifiersApplied, true, identifiersApplied && eligibleMethods > 0 ? 1 - idRatio : null, {
      classesTransformed,
      methodsTransformed,
      semanticRemaining,
    }),
    layer('strings', 'String protection', stringsApplied, true, stringsApplied ? (origSensitive.length ? 1 - sensitiveStillExposed.length / origSensitive.length : 1) : 0, {
      analyzed: stringsAnalyzed,
      protected: stringsProtected,
      sensitiveRemaining: sensitiveStillExposed.length,
    }),
    layer('control-flow', 'Control-flow protection', cf, cf, cf ? null : 0, { methodsTransformed: cfCount }, cf ? [] : ['Enable control-flow obfuscation (MAXIMUM).']),
    layer('virtualization', 'Virtualization', virt, virt, virt ? null : 0, { methodsVirtualized: vmCount }, virt ? [] : ['Enable virtualization (MAXIMUM) to translate eligible methods to the polymorphic VM.']),
    layer('integrity', 'Integrity', integrityApplied, integrityApplied, integrityApplied ? 1 : 0, { checks: integrityApplied ? 1 : 0 }, integrityApplied ? [] : ['Integrity checks were not injected into this artifact.']),
    layer('licensing', 'Licensing', licensingApplied, licensingApplied, licensingApplied ? 1 : 0, {}, licensingApplied ? [] : ['No licensing runtime was injected into this artifact.']),
    layer('resources', 'Resource protection', resourcesApplied, resourcesApplied, resourcesApplied ? 1 : 0, { encryptedResources: input.protectedResources ?? 0 }, resourcesApplied ? [] : ['Enable asset encryption (STRONG/MAXIMUM) or use the Gradle path for name obfuscation.']),
    layer('native', 'Native protection', false, false, 0, { components: 0 }, ['No native components analyzed.']),
  ];

  // --- findings -------------------------------------------------------------
  const findings: SecurityFinding[] = [];
  if (sensitiveStillExposed.length > 0) {
    findings.push({
      severity: 'high',
      title: `${sensitiveStillExposed.length} sensitive plaintext string(s) remain`,
      detail: `Detected in the protected artifact: ${sensitiveStillExposed.slice(0, 3).map((s) => truncate(s.value)).join(', ')}${sensitiveStillExposed.length > 3 ? '…' : ''}`,
      recommendation: 'Ensure string protection is enabled and not excluded for these values.',
    });
  }
  if (semanticRemaining > 0 && idRatio >= 0.4) {
    findings.push({
      severity: 'medium',
      title: `${semanticRemaining} semantic identifier(s) still exposed`,
      detail: 'A significant share of human-meaningful class/member names survived obfuscation (often kept for reflection or as public API).',
      recommendation: 'Review keep rules; narrow public-API keeps and add targeted rules for reflection.',
    });
  }
  // Adversarial: does the string runtime leak its cryptographic mechanism?
  const sigHits = cryptoSignatureHits(prot.strings);
  if (sigHits.length > 0) {
    findings.push({
      severity: 'high',
      title: 'String-protection mechanism is statically exposed',
      detail: `The protected artifact contains recognizable crypto signatures (${sigHits.join(', ')}), giving a stable cross-build fingerprint and revealing the scheme.`,
      recommendation: 'Build cipher/type names at runtime (reflection + char-array construction); avoid a base64 alphabet constant.',
    });
  }

  if (!cf) {
    findings.push({
      severity: 'low',
      title: 'Control-flow protection not applied',
      detail: 'Method bodies retain their original control-flow structure, which aids static analysis.',
      recommendation: 'Enable control-flow transformation (roadmap) for sensitive packages.',
    });
  }
  if (artifact.sizeOverheadPct !== null && artifact.sizeOverheadPct > 25) {
    findings.push({
      severity: 'low',
      title: `Size overhead +${artifact.sizeOverheadPct}%`,
      detail: 'Protection increased artifact size. Expected for string encryption + injected runtime.',
    });
  }

  return {
    version: 1,
    buildId: input.buildId,
    buildNumber: input.buildNumber,
    profile: input.profile,
    buildSeed: input.buildSeed,
    score,
    reverseEngineering,
    layers,
    coverage: {
      eligibleMethods,
      protectedMethods,
      excludedMethods,
      pct: Math.round(coveragePct * 10) / 10,
    },
    strings: {
      analyzed: stringsAnalyzed,
      protected: stringsProtected,
      excluded: Math.max(0, stringsAnalyzed - stringsProtected),
      sensitiveRemaining: sensitiveStillExposed.length,
      sensitiveSamples: sensitiveStillExposed.slice(0, 5).map((s) => truncate(s.value)),
      mechanismSignatures: sigHits,
    },
    identifiers: {
      classesTransformed,
      methodsTransformed,
      fieldsTransformed: 0,
      semanticRemaining,
    },
    beforeAfter: {
      originalSemanticNames: unique(origSemantic).slice(0, 12),
      remainingSemanticNames: unique([
        ...keptSemanticClasses.map((c) => simpleName(c.original)),
        ...keptSemanticMembers.map((m) => m.original),
      ]).slice(0, 12),
      originalSemanticCount: origSemantic.length,
      remainingSemanticCount: semanticRemaining,
    },
    artifact,
    findings,
    fingerprint: {
      classRenames: mapping.classes
        .filter((c) => c.original !== c.renamed)
        .sort((a, b) => a.original.localeCompare(b.original))
        .slice(0, 300)
        .map((c) => [c.original, c.renamed] as [string, string]),
      stringSamples: prot.strings.filter((s) => s.length >= 8).slice(0, 300),
    },
    generatedAt: new Date().toISOString(),
  };
}

/**
 * Compare two builds from their reports' fingerprints — measures REAL
 * polymorphism of the protected representation (identifier renaming + string
 * ciphertexts), not random bytes/metadata, plus security regressions.
 */
export function compareReports(a: SecurityReport, b: SecurityReport): BuildComparison {
  const fa = a.fingerprint ?? { classRenames: [], stringSamples: [] };
  const fb = b.fingerprint ?? { classRenames: [], stringSamples: [] };

  const mapB = new Map(fb.classRenames);
  let common = 0;
  let differing = 0;
  for (const [orig, renamed] of fa.classRenames) {
    const other = mapB.get(orig);
    if (other !== undefined) {
      common++;
      if (other !== renamed) differing++;
    }
  }
  const identifierMappingDifferencePct = common > 0 ? Math.round((differing / common) * 100) : 0;

  const setA = new Set(fa.stringSamples);
  const setB = new Set(fb.stringSamples);
  const union = new Set([...setA, ...setB]);
  const inter = [...setA].filter((s) => setB.has(s)).length;
  const stringRepresentationDifferencePct = union.size > 0 ? Math.round((1 - inter / union.size) * 100) : 0;
  const structuralSimilarityPct = Math.max(
    0,
    100 - Math.round((identifierMappingDifferencePct + stringRepresentationDifferencePct) / 2),
  );

  const items: BuildComparison['regression']['items'] = [];
  if (b.strings.sensitiveRemaining > a.strings.sensitiveRemaining) {
    items.push({ metric: 'sensitive plaintext strings', from: a.strings.sensitiveRemaining, to: b.strings.sensitiveRemaining, severity: 'high' });
  }
  if (b.beforeAfter.remainingSemanticCount > a.beforeAfter.remainingSemanticCount * 1.2) {
    items.push({ metric: 'semantic identifiers exposed', from: a.beforeAfter.remainingSemanticCount, to: b.beforeAfter.remainingSemanticCount, severity: 'medium' });
  }
  if (b.score.value < a.score.value - 5) {
    items.push({ metric: 'protection score', from: a.score.value, to: b.score.value, severity: 'medium' });
  }

  return {
    buildA: a.buildId,
    buildB: b.buildId,
    polymorphism: { identifierMappingDifferencePct, stringRepresentationDifferencePct, structuralSimilarityPct },
    regression: { detected: items.length > 0, items },
  };
}

export function measurements(report: SecurityReport): SecurityMeasurements {
  return {
    identifiers: {
      originalSemanticNames: report.beforeAfter.originalSemanticCount,
      remainingSemanticNames: report.beforeAfter.remainingSemanticCount,
    },
    strings: {
      sensitiveStrings: report.strings.analyzed,
      triviallyRecoverable: report.strings.sensitiveRemaining,
    },
    virtualization: {
      methodsVirtualized: report.layers.find((l) => l.id === 'virtualization')?.metrics.methodsVirtualized ?? 0,
    },
    controlFlow: {
      methodsTransformed: report.layers.find((l) => l.id === 'control-flow')?.metrics.methodsTransformed ?? 0,
    },
  };
}

/**
 * Compare two builds for regression and polymorphism. Polymorphism is measured
 * on the actual protected representation (identifier mapping + string set), not
 * on random bytes/metadata.
 */
export function compareBuilds(
  a: { report: SecurityReport; mappingText: string; protectedStrings: string[] },
  b: { report: SecurityReport; mappingText: string; protectedStrings: string[] },
): BuildComparison {
  const ma = parseMapping(a.mappingText);
  const mb = parseMapping(b.mappingText);
  // Identifier mapping difference: for classes with the same original name, how
  // often did the renamed target differ?
  const mapB = new Map(mb.classes.map((c) => [c.original, c.renamed]));
  let common = 0;
  let differing = 0;
  for (const c of ma.classes) {
    const other = mapB.get(c.original);
    if (other !== undefined) {
      common++;
      if (other !== c.renamed) differing++;
    }
  }
  const identifierMappingDifferencePct = common > 0 ? Math.round((differing / common) * 100) : 0;

  const setA = new Set(a.protectedStrings);
  const setB = new Set(b.protectedStrings);
  const union = new Set([...setA, ...setB]);
  const inter = [...setA].filter((s) => setB.has(s)).length;
  const stringRepresentationDifferencePct = union.size > 0 ? Math.round((1 - inter / union.size) * 100) : 0;

  const structuralSimilarityPct = 100 - Math.round((identifierMappingDifferencePct + stringRepresentationDifferencePct) / 2);

  // Regression: measured worsening on key exposure metrics.
  const items: BuildComparison['regression']['items'] = [];
  if (b.report.strings.sensitiveRemaining > a.report.strings.sensitiveRemaining) {
    items.push({ metric: 'sensitive plaintext strings', from: a.report.strings.sensitiveRemaining, to: b.report.strings.sensitiveRemaining, severity: 'high' });
  }
  if (b.report.beforeAfter.remainingSemanticCount > a.report.beforeAfter.remainingSemanticCount * 1.2) {
    items.push({ metric: 'semantic identifiers exposed', from: a.report.beforeAfter.remainingSemanticCount, to: b.report.beforeAfter.remainingSemanticCount, severity: 'medium' });
  }
  if (b.report.score.value < a.report.score.value - 5) {
    items.push({ metric: 'protection score', from: a.report.score.value, to: b.report.score.value, severity: 'medium' });
  }

  return {
    buildA: a.report.buildId,
    buildB: b.report.buildId,
    polymorphism: { identifierMappingDifferencePct, stringRepresentationDifferencePct, structuralSimilarityPct },
    regression: { detected: items.length > 0, items },
  };
}

function layer(
  id: string,
  label: string,
  applied: boolean,
  evaluated: boolean,
  coverage: number | null,
  metrics: Record<string, number>,
  notes?: string[],
) {
  return { id, label, applied, evaluated, coverage, metrics, notes };
}

const truncate = (s: string, n = 40) => (s.length > n ? `${s.slice(0, n)}…` : s);
const unique = <T,>(arr: T[]) => [...new Set(arr)];
