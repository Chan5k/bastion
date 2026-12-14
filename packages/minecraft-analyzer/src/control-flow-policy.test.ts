import { describe, it, expect } from 'vitest';
import {
  isIrRepresentable,
  selectStrategy,
  selectStrategies,
  type MethodFact,
} from './control-flow-policy.js';

function fact(over: Partial<MethodFact> = {}): MethodFact {
  return {
    owner: 'a.B',
    name: 'compute',
    descriptor: '(II)I',
    isStatic: true,
    isNative: false,
    isAbstract: false,
    hasReflection: false,
    hasInvokedynamic: false,
    hasExceptionHandlers: false,
    hasLoops: false,
    instructionCount: 20,
    unsupportedOpcodeCount: 0,
    ...over,
  };
}

describe('isIrRepresentable', () => {
  it('accepts a plain integer method', () => {
    expect(isIrRepresentable(fact())).toBe(true);
  });
  it('rejects native/abstract/invokedynamic/unsupported/exceptions', () => {
    expect(isIrRepresentable(fact({ isNative: true }))).toBe(false);
    expect(isIrRepresentable(fact({ isAbstract: true }))).toBe(false);
    expect(isIrRepresentable(fact({ hasInvokedynamic: true }))).toBe(false);
    expect(isIrRepresentable(fact({ unsupportedOpcodeCount: 1 }))).toBe(false);
    expect(isIrRepresentable(fact({ hasExceptionHandlers: true }))).toBe(false);
  });
});

describe('selectStrategy — existing (default)', () => {
  it('always defers to the existing engine, unchanged behavior', () => {
    expect(selectStrategy(fact(), 'existing').strategy).toBe('EXISTING_CFG');
    expect(selectStrategy(fact({ hasReflection: true }), 'existing').strategy).toBe('EXISTING_CFG');
    expect(selectStrategy(fact({ isNative: true }), 'existing').strategy).toBe('EXISTING_CFG');
  });
});

describe('selectStrategy — advanced', () => {
  it('routes representable methods to IR and falls back otherwise', () => {
    expect(selectStrategy(fact(), 'advanced').strategy).toBe('ADVANCED_IR');
    expect(selectStrategy(fact({ hasInvokedynamic: true }), 'advanced').strategy).toBe('EXISTING_CFG');
  });
});

describe('selectStrategy — adaptive', () => {
  it('is conservative for reflection/lifecycle/license/API methods', () => {
    expect(selectStrategy(fact({ hasReflection: true }), 'adaptive').strategy).toBe('EXISTING_CFG');
    expect(selectStrategy(fact({ isLifecycle: true }), 'adaptive').strategy).toBe('EXISTING_CFG');
    expect(selectStrategy(fact({ isLicenseSensitive: true }), 'adaptive').strategy).toBe('EXISTING_CFG');
    expect(selectStrategy(fact({ isApiBoundary: true }), 'adaptive').strategy).toBe('EXISTING_CFG');
  });
  it('skips trivial methods', () => {
    expect(selectStrategy(fact({ instructionCount: 3 }), 'adaptive').strategy).toBe('NONE');
  });
  it('uses IR+CFG for substantial or loopy methods', () => {
    expect(selectStrategy(fact({ hasLoops: true }), 'adaptive').strategy).toBe('IR_PLUS_CFG');
    expect(selectStrategy(fact({ instructionCount: 50 }), 'adaptive').strategy).toBe('IR_PLUS_CFG');
  });
  it('uses plain advanced IR for medium internal methods', () => {
    expect(selectStrategy(fact({ instructionCount: 20 }), 'adaptive').strategy).toBe('ADVANCED_IR');
  });
  it('never routes unrepresentable methods to IR', () => {
    expect(selectStrategy(fact({ isNative: true }), 'adaptive').strategy).toBe('EXISTING_CFG');
  });
});

describe('selectStrategies', () => {
  it('summarizes strategy counts', () => {
    const facts = [fact(), fact({ instructionCount: 3 }), fact({ hasReflection: true })];
    const summary = selectStrategies(facts, 'adaptive');
    expect(summary.total).toBe(3);
    expect(summary.byStrategy.ADVANCED_IR).toBe(1);
    expect(summary.byStrategy.NONE).toBe(1);
    expect(summary.byStrategy.EXISTING_CFG).toBe(1);
  });
});
