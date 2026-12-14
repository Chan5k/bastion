/**
 * Adaptive transformation selection (§ Part 2 — control-flow engine policy).
 *
 * A HIGH-LEVEL policy — `controlFlowEngine` = existing | advanced | adaptive —
 * decides, per method, which transformation strategy to use:
 *
 *   NONE          — do not transform this method at all.
 *   EXISTING_CFG  — use Bastion's existing control-flow engine (today's behavior).
 *   ADVANCED_IR   — route through the new SSA-style IR pipeline.
 *   IR_PLUS_CFG   — IR normalization followed by control-flow restructuring.
 *
 * DEFAULT IS `existing`, which returns EXISTING_CFG for everything: the new
 * subsystem is a pure pass-through and existing builds are byte-for-byte
 * unaffected. The advanced/adaptive modes only ever *upgrade* a method to IR
 * when it is provably representable; anything unsupported falls back to the
 * existing engine (never to "no protection", never to a broken transform).
 *
 * This module makes the DECISION only. Emission + verifier validation happens in
 * the Java toolchain, which is authoritative and fail-closed: if the IR pipeline
 * cannot faithfully round-trip a method, it discards the attempt and keeps the
 * original, and the decision here is treated as advisory.
 */

export type ControlFlowEngine = 'existing' | 'advanced' | 'adaptive';

export type TransformationStrategy = 'NONE' | 'EXISTING_CFG' | 'ADVANCED_IR' | 'IR_PLUS_CFG';

/** Per-method facts the selector reasons over (subset of VmMethodAnalysis). */
export interface MethodFact {
  owner: string;
  name: string;
  descriptor: string;
  isStatic: boolean;
  isNative: boolean;
  isAbstract: boolean;
  hasReflection: boolean;
  hasInvokedynamic: boolean;
  hasExceptionHandlers: boolean;
  hasLoops: boolean;
  instructionCount: number;
  unsupportedOpcodeCount: number;
  /** True for Minecraft lifecycle overrides (onEnable/onDisable/event handlers). */
  isLifecycle?: boolean;
  /** True for classes/methods bound to licensing (protected by existing mechanisms). */
  isLicenseSensitive?: boolean;
  /** True for Minecraft/dependency API boundary methods. */
  isApiBoundary?: boolean;
}

export interface StrategyDecision {
  owner: string;
  name: string;
  descriptor: string;
  strategy: TransformationStrategy;
  reason: string;
  /** Confidence that the IR pipeline can faithfully represent this method. */
  irRepresentable: boolean;
}

/**
 * Can the IR pipeline faithfully represent this method? Conservative: features we
 * cannot yet round-trip with a verified emitter are excluded so we never ship an
 * invalid method. (The Java emitter re-checks and fails closed regardless.)
 */
export function isIrRepresentable(fact: MethodFact): boolean {
  if (fact.isNative || fact.isAbstract) return false;
  if (fact.hasInvokedynamic) return false; // lambdas / dynamic call sites: preserved verbatim
  if (fact.unsupportedOpcodeCount > 0) return false;
  // Exception-handler-bearing methods are representable in principle but require
  // the handler-table-preserving emitter path; until that path is validated by
  // the load-test harness we keep them on the existing engine.
  if (fact.hasExceptionHandlers) return false;
  return true;
}

function isConservativeTarget(fact: MethodFact): boolean {
  return Boolean(fact.hasReflection || fact.isLifecycle || fact.isLicenseSensitive || fact.isApiBoundary);
}

/**
 * Select a transformation strategy for one method under the given engine policy.
 */
export function selectStrategy(fact: MethodFact, engine: ControlFlowEngine): StrategyDecision {
  const base = { owner: fact.owner, name: fact.name, descriptor: fact.descriptor };
  const representable = isIrRepresentable(fact);

  // existing: pure pass-through — defer entirely to the existing engine.
  if (engine === 'existing') {
    return { ...base, strategy: 'EXISTING_CFG', reason: 'Engine=existing (default): defer to existing control-flow engine', irRepresentable: representable };
  }

  // advanced: prefer IR when representable, else fall back to existing engine.
  if (engine === 'advanced') {
    if (!representable) {
      return { ...base, strategy: 'EXISTING_CFG', reason: 'Not IR-representable (native/abstract/invokedynamic/exception/unsupported opcode) — fallback to existing engine', irRepresentable: false };
    }
    return { ...base, strategy: 'ADVANCED_IR', reason: 'Engine=advanced: method is IR-representable', irRepresentable: true };
  }

  // adaptive: score per method.
  if (!representable) {
    return { ...base, strategy: 'EXISTING_CFG', reason: 'Not IR-representable — conservative fallback to existing engine', irRepresentable: false };
  }
  if (isConservativeTarget(fact)) {
    // Reflection/lifecycle/license/API boundary: never stack aggressive IR.
    return { ...base, strategy: 'EXISTING_CFG', reason: 'Compatibility-sensitive method (reflection/lifecycle/license/API boundary) — conservative existing engine only', irRepresentable: true };
  }
  // Tiny methods aren't worth transforming.
  if (fact.instructionCount < 6) {
    return { ...base, strategy: 'NONE', reason: 'Trivial method — no transformation applied', irRepresentable: true };
  }
  // Substantial, branchy utility method → strongest safe combination.
  if (fact.hasLoops || fact.instructionCount >= 40) {
    return { ...base, strategy: 'IR_PLUS_CFG', reason: 'Substantial internal method — IR normalization + control-flow restructuring', irRepresentable: true };
  }
  return { ...base, strategy: 'ADVANCED_IR', reason: 'Internal utility method — advanced IR transformation', irRepresentable: true };
}

export interface StrategySelectionSummary {
  engine: ControlFlowEngine;
  total: number;
  byStrategy: Record<TransformationStrategy, number>;
  decisions: StrategyDecision[];
}

export function selectStrategies(facts: MethodFact[], engine: ControlFlowEngine): StrategySelectionSummary {
  const decisions = facts.map((f) => selectStrategy(f, engine));
  const byStrategy: Record<TransformationStrategy, number> = {
    NONE: 0,
    EXISTING_CFG: 0,
    ADVANCED_IR: 0,
    IR_PLUS_CFG: 0,
  };
  for (const d of decisions) byStrategy[d.strategy]++;
  return { engine, total: facts.length, byStrategy, decisions };
}
