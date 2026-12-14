import { describe, expect, it } from 'vitest';
import { licensingMemberNames } from './licensing.js';

describe('licensing runtime self-test mapping', () => {
  it('uses renamed runtime methods and fields from the exact R8 owner', () => {
    const mapping = [
      'other.Class -> a.b:',
      '    java.lang.String verifyLocal() -> wrong',
      'net.internal.L -> x.y:',
      '    java.lang.String LICENSE_TOKEN_DATA -> p',
      '    java.lang.String PUBLIC_KEY_DATA -> q',
      '    public static java.lang.String verifyLocal(java.lang.String,java.lang.String,java.lang.String,java.lang.String) -> r',
    ].join('\n');
    expect(licensingMemberNames(mapping, 'net.internal.L')).toEqual({
      verifyLocal: 'r', LICENSE_TOKEN_DATA: 'p', PUBLIC_KEY_DATA: 'q',
    });
  });
});
