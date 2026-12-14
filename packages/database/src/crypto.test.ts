import { beforeAll, describe, expect, it } from 'vitest';
import { decryptSecret, encryptSecret, hashPassword, verifyPassword } from './crypto.js';

beforeAll(() => {
  process.env.DATA_ENCRYPTION_KEY = Buffer.alloc(32, 9).toString('base64');
});

describe('column encryption', () => {
  it('round-trips a secret and produces distinct ciphertexts (random IV)', () => {
    const plain = 'private-key-material';
    const a = encryptSecret(plain);
    const b = encryptSecret(plain);
    expect(a).not.toEqual(b);
    expect(decryptSecret(a)).toBe(plain);
    expect(decryptSecret(b)).toBe(plain);
  });

  it('fails to decrypt tampered ciphertext (GCM auth)', () => {
    const enc = encryptSecret('x');
    const [iv, tag, ct] = enc.split('.');
    const tampered = `${iv}.${tag}.${Buffer.from('zzzz').toString('base64')}${ct}`;
    expect(() => decryptSecret(tampered)).toThrow();
  });
});

describe('password hashing', () => {
  it('verifies correct passwords and rejects wrong ones', async () => {
    const stored = await hashPassword('correct horse battery staple');
    expect(await verifyPassword('correct horse battery staple', stored)).toBe(true);
    expect(await verifyPassword('wrong', stored)).toBe(false);
  });

  it('still verifies legacy (parameterless) hashes', async () => {
    // Historical format: `scrypt$<salt>$<hash>` at the old default cost.
    const { randomBytes, scryptSync } = await import('node:crypto');
    const salt = randomBytes(16);
    const derived = scryptSync('legacy-secret', salt, 64);
    const legacy = `scrypt$${salt.toString('base64')}$${derived.toString('base64')}`;
    expect(await verifyPassword('legacy-secret', legacy)).toBe(true);
    expect(await verifyPassword('nope', legacy)).toBe(false);
  });

  it('rejects malformed stored hashes without throwing', async () => {
    expect(await verifyPassword('x', 'not-a-hash')).toBe(false);
    expect(await verifyPassword('x', 'bcrypt$a$b')).toBe(false);
  });
});
