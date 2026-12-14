import { describe, expect, it } from 'vitest';
import {
  consumeRecoveryCode,
  createTotpSetup,
  generateTotpCode,
  hashRecoveryCode,
  verifyTotpCode,
} from './mfa.js';

describe('MFA helpers', () => {
  it('verifies a current TOTP and rejects an incorrect code', async () => {
    const { secret, uri } = createTotpSetup('user@example.com', 'Bastion');
    const epoch = 1_800_000_000;
    const code = await generateTotpCode(secret, epoch);

    expect(uri).toMatch(/^otpauth:\/\/totp\//);
    expect(await verifyTotpCode(secret, code, epoch)).toBe(true);
    expect(await verifyTotpCode(secret, code === '000000' ? '000001' : '000000', epoch)).toBe(
      false,
    );
  });

  it('consumes a matching recovery code only once', () => {
    const stored = [
      { id: 'one', code_hash: hashRecoveryCode('ABCD-EFGH-IJKL-MNOP') },
      { id: 'two', code_hash: hashRecoveryCode('1234-5678-90AB-CDEF') },
    ];

    const first = consumeRecoveryCode(stored, 'abcd efgh ijkl mnop');
    expect(first?.consumedId).toBe('one');
    expect(first?.remaining).toEqual([stored[1]]);
    expect(consumeRecoveryCode(first!.remaining, 'ABCD-EFGH-IJKL-MNOP')).toBeNull();
  });
});
