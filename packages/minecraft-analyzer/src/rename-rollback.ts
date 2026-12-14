import type { LoadTestResult, RenameRollbackSummary } from '@bastion/shared';

/**
 * §28 — Automatic per-rename rollback / bisection engine.
 *
 * When a protected plugin fails the isolated server load test with a
 * rename-correlated error, this engine isolates which R8 class rename(s) broke
 * the plugin and permanently keeps those original names, so a validated,
 * mostly-obfuscated artifact can still ship instead of abandoning the build.
 *
 * The engine is PURE and generic: it takes the authoritative R8 rename map plus
 * a `test(rolledBackOriginals)` oracle that rebuilds from the immutable input
 * with those classes' names kept and returns the load-test verdict. It never
 * renames bytecode itself, never edits mapping.txt, and never assumes a class is
 * unsafe without the oracle actually establishing it. This keeps it fully
 * unit-testable with a mock oracle and identical in behavior to the live path.
 */

export type RenameCategory =
  | 'ENTRY_CLASS'
  | 'REFLECTION_SENSITIVE'
  | 'SERVICE_PROVIDER'
  | 'NORMAL_CLASS';

export interface RenameCandidate {
  /** Dotted original FQN. */
  originalName: string;
  /** Dotted renamed FQN assigned by R8. */
  renamedName: string;
  category: RenameCategory;
  /** Descriptors that reference this class by name (plugin.yml, paper-plugin.yml). */
  affectedDescriptors: string[];
  /** Resources that reference this class by name (e.g. META-INF/services/…). */
  affectedResources: string[];
  /**
   * Suspicion weight in [0,1] — how likely a rename of this class is to break
   * runtime linkage/reflection. Higher = tested (rolled back) earlier. This is a
   * prioritization hint only; the load-test oracle is the sole authority.
   */
  confidence: number;
}

/** Signals used to categorize/prioritize a renamed class. */
export interface RollbackClassInfo {
  /** Owned entry classes: plugin.yml main, paper-plugin.yml bootstrapper/loader. */
  entryClasses?: Iterable<string>;
  /** Classes referenced by a reflection literal / reflection-sensitive. */
  reflectionClasses?: Iterable<string>;
  /** Classes that are ServiceLoader SPI/provider types. */
  serviceClasses?: Iterable<string>;
  /** Optional: descriptors referencing a given original class name. */
  descriptorsFor?: (originalName: string) => string[];
  /** Optional: resources referencing a given original class name. */
  resourcesFor?: (originalName: string) => string[];
}

const CATEGORY_WEIGHT: Record<RenameCategory, number> = {
  ENTRY_CLASS: 0.95,
  REFLECTION_SENSITIVE: 0.75,
  SERVICE_PROVIDER: 0.6,
  NORMAL_CLASS: 0.1,
};

const CATEGORY_ORDER: Record<RenameCategory, number> = {
  ENTRY_CLASS: 0,
  REFLECTION_SENSITIVE: 1,
  SERVICE_PROVIDER: 2,
  NORMAL_CLASS: 3,
};

/**
 * Build the set of rename candidates from the authoritative R8 rename map and
 * static compatibility signals. Only classes R8 actually renamed appear (the map
 * already excludes identity/kept classes).
 */
export function extractRenameCandidates(
  renameMap: Map<string, string>,
  info: RollbackClassInfo = {},
): RenameCandidate[] {
  const entry = new Set(info.entryClasses ?? []);
  const reflection = new Set(info.reflectionClasses ?? []);
  const service = new Set(info.serviceClasses ?? []);

  const out: RenameCandidate[] = [];
  for (const [originalName, renamedName] of renameMap) {
    const category: RenameCategory = entry.has(originalName)
      ? 'ENTRY_CLASS'
      : reflection.has(originalName)
        ? 'REFLECTION_SENSITIVE'
        : service.has(originalName)
          ? 'SERVICE_PROVIDER'
          : 'NORMAL_CLASS';
    out.push({
      originalName,
      renamedName,
      category,
      affectedDescriptors: info.descriptorsFor?.(originalName) ?? [],
      affectedResources: info.resourcesFor?.(originalName) ?? [],
      confidence: CATEGORY_WEIGHT[category],
    });
  }
  return orderCandidates(out);
}

/**
 * Deterministic suspicion ordering: entry classes first, then reflection-
 * sensitive, then service providers, then normal classes; ties broken by
 * confidence desc then original name asc. Given the same inputs this is stable,
 * which keeps the whole rollback process deterministic (§7).
 */
export function orderCandidates(candidates: RenameCandidate[]): RenameCandidate[] {
  return [...candidates].sort((a, b) => {
    const byCat = CATEGORY_ORDER[a.category] - CATEGORY_ORDER[b.category];
    if (byCat !== 0) return byCat;
    if (b.confidence !== a.confidence) return b.confidence - a.confidence;
    return a.originalName < b.originalName ? -1 : a.originalName > b.originalName ? 1 : 0;
  });
}

/**
 * Decide whether a failed load test looks like it was caused by class renaming
 * (§4). Conservative: only linkage/verification/reflection-style failures are
 * treated as rename-correlated. Java-version, dependency, licensing, integrity,
 * malformed-jar and generic startup exceptions are reported as NOT applicable so
 * the existing failure behavior is preserved.
 */
export function classifyLoadTestFailure(loadTest: LoadTestResult): {
  renameRelated: boolean;
  reason: string;
} {
  const hay = `${loadTest.detail}\n${loadTest.logExcerpt ?? ''}\n${loadTest.crashes.join('\n')}`;
  const has = (re: RegExp) => re.test(hay);

  // Definitely NOT rename-related — preserve existing failure behavior.
  if (has(/Unsupported class file major version|has been compiled by a more recent|UnsupportedClassVersionError/i)) {
    return { renameRelated: false, reason: 'java-version mismatch' };
  }
  if (has(/Unknown\/missing dependency|Could not load .* dependency|depend(ency)? .* not found|is not enabled/i)) {
    return { renameRelated: false, reason: 'plugin dependency failure' };
  }
  if (has(/License validation failed|Online license verification failed|license (revoked|expired|invalid)/i)) {
    return { renameRelated: false, reason: 'licensing failure' };
  }
  if (has(/integrity (self-?test|manifest).*fail|tamper|component hash mismatch/i)) {
    return { renameRelated: false, reason: 'integrity failure' };
  }
  if (has(/zip file closed|Error while reading zip|invalid CEN|corrupt|not a (valid )?zip|Invalid or corrupt jar/i)) {
    return { renameRelated: false, reason: 'malformed jar' };
  }
  if (has(/Cannot find (the )?main class|Invalid plugin\.yml|Could not load 'plugin\.yml'|does not contain a main/i)) {
    // Descriptor/main resolution is part of the rename+descriptor-rewrite path,
    // so a missing main is rename-correlated (the rewrite or a rename may be off).
    return { renameRelated: true, reason: 'main class not resolvable (descriptor/rename)' };
  }

  // Linkage / verification / reflection failures — the classic rename breakage.
  if (
    has(
      /ClassNotFoundException|NoClassDefFoundError|NoSuchMethodError|NoSuchFieldError|AbstractMethodError|VerifyError|IllegalAccessError|IncompatibleClassChangeError|BootstrapMethodError|LinkageError|ClassCastException|InstantiationException|MethodHandle|LambdaConversionException/i,
    )
  ) {
    return { renameRelated: true, reason: 'runtime linkage/verification error (rename-correlated)' };
  }

  // Unknown startup exception — do NOT blame renaming blindly (§4).
  return { renameRelated: false, reason: 'unrecognized startup failure (not attributed to renaming)' };
}

/** Keep-rule lines that pin the ORIGINAL name of each rolled-back class (§11). */
export function rollbackKeepRules(rolledBackOriginals: string[]): string[] {
  const lines = ['# ---- generated: rename rollback (§28) — original names preserved ----'];
  for (const cls of [...rolledBackOriginals].sort()) {
    // Narrowest safe rollback: pin the class NAME (no allowobfuscation) so R8
    // cannot rename it. Members remain obfuscatable; this overrides any prior
    // -keep,allowobfuscation for the same class (the stricter constraint wins).
    lines.push(`-keep class ${cls}`);
  }
  return lines;
}

export interface BisectOptions {
  /** All classes R8 renamed, already suspicion-ordered (most-suspect first). */
  candidates: RenameCandidate[];
  /**
   * Oracle: rebuild from the immutable input with `rolledBackOriginals` kept and
   * run the load test; resolve 'pass' if the rebuilt artifact loads, else 'fail'.
   * Every call consumes one unit of budget.
   */
  test: (rolledBackOriginals: string[]) => Promise<'pass' | 'fail'>;
  /** Maximum number of `test` invocations (§6). */
  budget: number;
  /** Renamed-class count of the initial (failing) build, for reporting. */
  initialRenamedClasses: number;
}

/**
 * Bisect the suspicion-ordered candidate list to find the smallest most-suspect
 * prefix whose rollback yields a passing load test, keeping obfuscation coverage
 * maximal (§19). Deterministic and budget-bounded; fails closed if no passing
 * artifact can be established (§18).
 *
 * Invariants used:
 *  - test([])  is FAIL (the initial build already failed) — not re-run here.
 *  - test(all) is tried first; if it FAILS, renaming is not the cause →
 *    'unrecoverable' (fail closed).
 *  - rolling back a larger prefix is assumed at least as likely to pass; the
 *    chosen prefix is always re-validated by the oracle before it is reported,
 *    so a non-monotonic case still ends on a genuinely passing set or fails closed.
 */
export async function bisectRenameRollback(opts: BisectOptions): Promise<RenameRollbackSummary> {
  const { candidates, test, budget, initialRenamedClasses } = opts;
  const n = candidates.length;
  const attempts: RenameRollbackSummary['attempts'] = [];
  let used = 0;

  const base: RenameRollbackSummary = {
    triggered: true,
    status: 'unrecoverable',
    initialRenamedClasses,
    initialLoadTest: 'failed',
    attempts,
    suspectedRenames: [],
    rolledBackClasses: [],
    finalLoadTest: 'not-tested',
    budget,
  };

  if (n === 0 || budget <= 0) {
    return { ...base, status: 'budget-exhausted', reason: budget <= 0 ? 'rollback budget is zero' : 'no rename candidates' };
  }

  const prefixOriginals = (k: number) => candidates.slice(0, k).map((c) => c.originalName);
  const runTest = async (k: number): Promise<'pass' | 'fail'> => {
    used++;
    const verdict = await test(prefixOriginals(k));
    attempts.push({ attempt: used, rolledBack: k, renamed: Math.max(0, initialRenamedClasses - k), status: verdict });
    return verdict;
  };

  // 1. Confirm renaming is the cause by rolling everything back.
  const full = await runTest(n);
  if (full === 'fail') {
    return { ...base, status: 'unrecoverable', finalLoadTest: 'failed', rolledBackClasses: prefixOriginals(n), reason: 'rolling back every rename still fails — not a rename problem' };
  }

  // Known-passing fallback: full rollback. Now minimize the rolled-back prefix.
  let lo = 0; // known FAIL (initial build, not re-run)
  let hi = n; // known PASS (full rollback, just tested)
  while (hi - lo > 1) {
    if (used >= budget) break; // budget exhausted — ship the best known-passing set (hi)
    const mid = lo + Math.floor((hi - lo) / 2);
    const verdict = await runTest(mid);
    if (verdict === 'pass') hi = mid;
    else lo = mid;
  }

  const rolledBack = candidates.slice(0, hi);
  // Suspected offender(s): the marginal candidates whose inclusion flipped the
  // verdict from fail (lo) to pass (hi). These are load-test-correlated, not
  // proven incompatible.
  const suspected = candidates.slice(lo, hi);

  // We reach here only because full rollback PASSED, so a validated artifact
  // always exists — we recovered. `hi` is the smallest passing prefix we could
  // confirm within budget (equal to n if the budget did not allow narrowing).
  const budgetLimited = used >= budget && hi > 1;
  return {
    ...base,
    status: 'recovered',
    finalLoadTest: 'passed',
    rolledBackClasses: rolledBack.map((c) => c.originalName),
    suspectedRenames: suspected.map((c) => ({ originalName: c.originalName, renamedName: c.renamedName, category: c.category })),
    reason: budgetLimited
      ? `budget (${budget}) reached before full minimization; shipped smallest confirmed passing set (${hi} rolled back)`
      : undefined,
  };
}
