import { createCipheriv, createDecipheriv, randomBytes, timingSafeEqual, createHash, scrypt } from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(scrypt) as (
  password: string | Buffer,
  salt: Buffer,
  keylen: number,
  options: { N: number; r: number; p: number; maxmem: number },
) => Promise<Buffer>;

// scrypt cost parameters. Kept explicit (and encoded into each hash) so the cost
// can be raised over time without invalidating existing password hashes.
const SCRYPT_N = 16_384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;
// 128 * N * r bytes are needed; give scrypt generous headroom above the default 32 MiB.
const SCRYPT_MAXMEM = 128 * SCRYPT_N * SCRYPT_R * 2;

/**
 * Column-level encryption for secrets at rest (license signing private keys).
 * AES-256-GCM with a random IV per value. Key comes from DATA_ENCRYPTION_KEY
 * (base64, 32 bytes). Format: base64(iv).base64(tag).base64(ciphertext).
 */
function dataKey(): Buffer {
  const raw = process.env.DATA_ENCRYPTION_KEY;
  if (!raw) throw new Error('DATA_ENCRYPTION_KEY is not set');
  const key = Buffer.from(raw, 'base64');
  if (key.length !== 32) throw new Error('DATA_ENCRYPTION_KEY must decode to 32 bytes');
  return key;
}

export function encryptSecret(plaintext: string): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', dataKey(), iv);
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64')}.${tag.toString('base64')}.${ct.toString('base64')}`;
}

export function decryptSecret(payload: string): string {
  const [ivB64, tagB64, ctB64] = payload.split('.');
  if (!ivB64 || !tagB64 || !ctB64) throw new Error('malformed encrypted secret');
  const decipher = createDecipheriv('aes-256-gcm', dataKey(), Buffer.from(ivB64, 'base64'));
  decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(ctB64, 'base64')), decipher.final()]).toString(
    'utf8',
  );
}

/** SHA-256 hex — used for API keys and session tokens (opaque, high-entropy). */
export const sha256Hex = (s: string): string => createHash('sha256').update(s).digest('hex');

/**
 * Password hashing with scrypt + per-password salt. Async so the (deliberately
 * expensive) key derivation runs off the libuv thread pool instead of blocking
 * the event loop on every login/registration.
 *
 * Format: `scrypt$<N>$<r>$<p>$<saltB64>$<hashB64>`. The cost parameters are
 * embedded so hashes stay verifiable if the defaults are raised later.
 */
export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const derived = await scryptAsync(password, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('base64')}$${derived.toString('base64')}`;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  let saltB64: string | undefined;
  let hashB64: string | undefined;
  let N = SCRYPT_N;
  let r = SCRYPT_R;
  let p = SCRYPT_P;
  if (parts[0] !== 'scrypt') return false;
  if (parts.length === 6) {
    // Current format with embedded cost parameters.
    N = Number(parts[1]);
    r = Number(parts[2]);
    p = Number(parts[3]);
    saltB64 = parts[4];
    hashB64 = parts[5];
    if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p)) return false;
  } else if (parts.length === 3) {
    // Legacy format `scrypt$salt$hash` (default parameters at time of hashing).
    saltB64 = parts[1];
    hashB64 = parts[2];
  } else {
    return false;
  }
  if (!saltB64 || !hashB64) return false;
  const expected = Buffer.from(hashB64, 'base64');
  let actual: Buffer;
  try {
    actual = await scryptAsync(password, Buffer.from(saltB64, 'base64'), expected.length, {
      N,
      r,
      p,
      maxmem: Math.max(SCRYPT_MAXMEM, 128 * N * r * 2),
    });
  } catch {
    return false;
  }
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}
