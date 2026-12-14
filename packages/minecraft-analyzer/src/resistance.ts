/**
 * Reverse-engineering resistance benchmark (§ Part 4).
 *
 * Answers "what did a reverse engineer actually recover?" — NOT "how secure is
 * this on a made-up 0-100 scale". It decompiles the original and protected jars
 * with whatever engines are installed, then measures how much readable structure
 * survived.
 *
 * Hard rules:
 *   - Engines are detected dynamically. A missing engine is reported UNAVAILABLE,
 *     never silently skipped and never fabricated as a pass/fail.
 *   - Actual decompilation shells out to real tools. That is expensive and
 *     harness-dependent, so it is OPTIONAL and injected via a runner. The pure
 *     measurement/parse functions below are unit-testable without any tool.
 *   - Numbers are recovery MEASUREMENTS, never "uncrackability" scores.
 */

import { isSemanticIdentifier, isSensitiveString, type ArtifactMetrics } from './before-after.js';

export type DecompilerEngine = 'cfr' | 'vineflower' | 'procyon' | 'fernflower' | 'jadx';

export const ALL_ENGINES: DecompilerEngine[] = ['cfr', 'vineflower', 'procyon', 'fernflower', 'jadx'];

export type EngineAvailability = 'AVAILABLE' | 'UNAVAILABLE';

export interface EngineStatus {
  engine: DecompilerEngine;
  availability: EngineAvailability;
  /** Where we found it (jar/bin path), or why it is unavailable. */
  detail: string;
}

/** How to locate each engine. Paths usually come from env in production. */
export interface DecompilerLocations {
  cfr?: string;
  vineflower?: string;
  procyon?: string;
  fernflower?: string;
  jadx?: string;
}

/** Injected existence check so detection is testable without a filesystem. */
export type ExistsFn = (path: string) => boolean;

/**
 * Detect which engines are available. `locations` are candidate paths (e.g. from
 * BASTION_CFR_JAR etc.); `exists` decides if a path is real.
 */
export function detectDecompilers(
  locations: DecompilerLocations,
  exists: ExistsFn,
): EngineStatus[] {
  return ALL_ENGINES.map((engine) => {
    const path = locations[engine];
    if (path && exists(path)) {
      return { engine, availability: 'AVAILABLE' as const, detail: path };
    }
    return {
      engine,
      availability: 'UNAVAILABLE' as const,
      detail: path ? `Configured path not found: ${path}` : 'No path configured for this engine',
    };
  });
}

/** A decompiled source file recovered by an engine. */
export interface DecompiledSource {
  path: string;
  content: string;
}

/** Result of running one engine on one jar. */
export interface DecompileRun {
  ok: boolean;
  sources: DecompiledSource[];
  /** Raw stderr/log for diagnostics. */
  log: string;
}

/**
 * Runner abstraction. Production supplies a real implementation that shells out;
 * tests supply a fake. Returns null when the engine cannot run at all.
 */
export type DecompilerRunner = (
  engine: DecompilerEngine,
  jarPath: string,
) => Promise<DecompileRun | null>;

const JAVA_KEYWORDS = new Set([
  'abstract', 'assert', 'boolean', 'break', 'byte', 'case', 'catch', 'char', 'class',
  'const', 'continue', 'default', 'do', 'double', 'else', 'enum', 'extends', 'final',
  'finally', 'float', 'for', 'goto', 'if', 'implements', 'import', 'instanceof', 'int',
  'interface', 'long', 'native', 'new', 'package', 'private', 'protected', 'public',
  'return', 'short', 'static', 'strictfp', 'super', 'switch', 'synchronized', 'this',
  'throw', 'throws', 'transient', 'try', 'void', 'volatile', 'while', 'var', 'record',
  'yield', 'sealed', 'permits', 'true', 'false', 'null',
]);

/** Extract double-quoted string literals from Java source (best-effort). */
export function extractStringLiterals(source: string): string[] {
  const out: string[] = [];
  const re = /"(?:\\.|[^"\\])*"/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(source)) !== null) {
    out.push(m[0].slice(1, -1));
  }
  return out;
}

/** Distinct semantic identifiers appearing in Java source (recovery proxy). */
export function extractSemanticIdentifiers(source: string): Set<string> {
  // Strip string/char literals and comments so their contents don't count.
  const stripped = source
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\/\/[^\n]*/g, ' ')
    .replace(/"(?:\\.|[^"\\])*"/g, ' ')
    .replace(/'(?:\\.|[^'\\])*'/g, ' ');
  const out = new Set<string>();
  const re = /[A-Za-z_$][\w$]*/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(stripped)) !== null) {
    const id = m[0];
    if (JAVA_KEYWORDS.has(id)) continue;
    if (isSemanticIdentifier(id)) out.add(id);
  }
  return out;
}

export type ControlFlowRecovery = 'LOW' | 'MEDIUM' | 'HIGH';

export interface RecoveryMeasurement {
  engine: DecompilerEngine;
  decompiled: boolean;
  classesRecovered: number;
  /** Distinct readable identifiers recovered from the protected output. */
  identifiersRecovered: number;
  /** identifiersRecovered / original semanticIdentifiers (0..1), null if 0. */
  identifierRecoveryPct: number | null;
  stringsRecovered: number;
  stringRecoveryPct: number | null;
  sensitivePlaintextRecovered: number;
  /** Density of generated/opaque markers (goto labels, `var10000`, etc.). */
  controlFlowRecovery: ControlFlowRecovery;
  note: string;
}

/** Markers decompilers emit when they cannot reconstruct clean control flow. */
const GENERATED_MARKERS = [
  /\bvar\d{3,}\b/, // fernflower/vineflower synthetic locals var10000
  /\blabel\d+:/, // explicit goto labels
  /\bgoto\b/, // recovered goto (CFR/Procyon on obfuscated flow)
  /\/\*\s*(?:synthetic|EnumSwitchMapping|WARNING)/i,
  /\bthrow new (?:RuntimeException|IllegalStateException)\("(?:Method|Code) /,
];

function scoreControlFlowRecovery(sources: DecompiledSource[]): ControlFlowRecovery {
  let markerHits = 0;
  let totalLines = 0;
  for (const s of sources) {
    const lines = s.content.split('\n');
    totalLines += lines.length;
    for (const line of lines) {
      if (GENERATED_MARKERS.some((re) => re.test(line))) markerHits++;
    }
  }
  if (totalLines === 0) return 'LOW';
  const density = markerHits / totalLines;
  // More generated cruft => LESS clean control flow recovered.
  if (density >= 0.02) return 'LOW';
  if (density >= 0.005) return 'MEDIUM';
  return 'HIGH';
}

/**
 * Measure how much readable structure a run recovered, relative to the ORIGINAL
 * artifact's measured metrics. Pure — no tool invocation.
 */
export function measureRecovery(
  engine: DecompilerEngine,
  run: DecompileRun | null,
  originalMetrics: ArtifactMetrics,
): RecoveryMeasurement {
  if (!run || !run.ok) {
    return {
      engine,
      decompiled: false,
      classesRecovered: 0,
      identifiersRecovered: 0,
      identifierRecoveryPct: null,
      stringsRecovered: 0,
      stringRecoveryPct: null,
      sensitivePlaintextRecovered: 0,
      controlFlowRecovery: 'LOW',
      note: run ? 'Decompiler ran but reported failure' : 'Engine unavailable or not run',
    };
  }

  const identifiers = new Set<string>();
  const strings: string[] = [];
  for (const src of run.sources) {
    for (const id of extractSemanticIdentifiers(src.content)) identifiers.add(id);
    for (const s of extractStringLiterals(src.content)) strings.push(s);
  }

  const sensitive = strings.filter((s) => isSensitiveString(s)).length;

  const identifierRecoveryPct =
    originalMetrics.semanticIdentifiers === 0 ? null : identifiers.size / originalMetrics.semanticIdentifiers;
  const stringRecoveryPct =
    originalMetrics.plaintextStrings === 0 ? null : strings.length / originalMetrics.plaintextStrings;

  return {
    engine,
    decompiled: true,
    classesRecovered: run.sources.filter((s) => s.path.endsWith('.java')).length,
    identifiersRecovered: identifiers.size,
    identifierRecoveryPct,
    stringsRecovered: strings.length,
    stringRecoveryPct,
    sensitivePlaintextRecovered: sensitive,
    controlFlowRecovery: scoreControlFlowRecovery(run.sources),
    note: 'Recovery measured from decompiled protected output',
  };
}

export type CompileBackStatus = 'COMPILES' | 'DOES_NOT_COMPILE' | 'PARTIAL' | 'UNAVAILABLE';

export interface ResistanceReport {
  engines: EngineStatus[];
  original: RecoveryMeasurement[];
  protected: RecoveryMeasurement[];
  compileBack: CompileBackStatus;
  /** Sensitive plaintext: measured before vs. the best (max) recovery after. */
  sensitivePlaintext: { before: number; after: number };
  notes: string[];
}

export interface RunResistanceOptions {
  originalJar: string;
  protectedJar: string;
  originalMetrics: ArtifactMetrics;
  locations: DecompilerLocations;
  exists: ExistsFn;
  runner?: DecompilerRunner;
  compileBack?: () => Promise<CompileBackStatus>;
}

/**
 * Orchestrate a resistance benchmark. When no runner is provided (e.g. no
 * decompiler harness), every engine is reported UNAVAILABLE and no numbers are
 * fabricated.
 */
export async function runResistanceBenchmark(opts: RunResistanceOptions): Promise<ResistanceReport> {
  const engines = detectDecompilers(opts.locations, opts.exists);
  const original: RecoveryMeasurement[] = [];
  const protectedM: RecoveryMeasurement[] = [];
  const notes: string[] = [];

  for (const status of engines) {
    if (status.availability !== 'AVAILABLE' || !opts.runner) {
      original.push(measureRecovery(status.engine, null, opts.originalMetrics));
      protectedM.push(measureRecovery(status.engine, null, opts.originalMetrics));
      if (status.availability !== 'AVAILABLE') {
        notes.push(`${status.engine}: UNAVAILABLE — ${status.detail}`);
      }
      continue;
    }
    const origRun = await opts.runner(status.engine, opts.originalJar);
    const protRun = await opts.runner(status.engine, opts.protectedJar);
    original.push(measureRecovery(status.engine, origRun, opts.originalMetrics));
    protectedM.push(measureRecovery(status.engine, protRun, opts.originalMetrics));
  }

  const compileBack = opts.compileBack ? await opts.compileBack() : 'UNAVAILABLE';

  const sensitiveBefore = opts.originalMetrics.sensitiveStrings;
  const sensitiveAfter = protectedM.reduce((max, m) => Math.max(max, m.sensitivePlaintextRecovered), 0);

  return {
    engines,
    original,
    protected: protectedM,
    compileBack,
    sensitivePlaintext: { before: sensitiveBefore, after: sensitiveAfter },
    notes,
  };
}
