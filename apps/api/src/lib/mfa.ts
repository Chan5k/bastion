import { randomBytes, timingSafeEqual } from 'node:crypto';
import { generate, generateSecret, generateURI, verify } from 'otplib';
import { sha256Hex } from '@bastion/database';

const TOTP_TOLERANCE_SECONDS = 30;
const RECOVERY_CODE_COUNT = 10;

export interface StoredRecoveryCode {
  id: string;
  code_hash: string;
}

export function createTotpSetup(email: string, issuer: string): { secret: string; uri: string } {
  const secret = generateSecret();
  return { secret, uri: generateURI({ issuer, label: email, secret }) };
}

export async function generateTotpCode(secret: string, epoch?: number): Promise<string> {
  return generate({ secret, epoch });
}

export async function verifyTotpCode(
  secret: string,
  code: string,
  epoch?: number,
): Promise<boolean> {
  if (!/^\d{6}$/.test(code)) return false;
  try {
    return (
      await verify({
        secret,
        token: code,
        epoch,
        // One adjacent 30-second step accommodates ordinary device clock drift.
        epochTolerance: TOTP_TOLERANCE_SECONDS,
      })
    ).valid;
  } catch {
    return false;
  }
}

export function generateRecoveryCodes(count = RECOVERY_CODE_COUNT): string[] {
  return Array.from({ length: count }, () =>
    randomBytes(8)
      .toString('hex')
      .toUpperCase()
      .replace(/(.{4})(?=.)/g, '$1-'),
  );
}

export function hashRecoveryCode(code: string): string {
  return sha256Hex(code.replace(/[^a-zA-Z0-9]/g, '').toUpperCase());
}

/** Pure matching helper; the route performs the actual single-use update atomically in SQL. */
export function consumeRecoveryCode(
  codes: readonly StoredRecoveryCode[],
  presentedCode: string,
): { consumedId: string; remaining: StoredRecoveryCode[] } | null {
  const candidate = Buffer.from(hashRecoveryCode(presentedCode), 'hex');
  const match = codes.find((code) => {
    const stored = Buffer.from(code.code_hash, 'hex');
    return stored.length === candidate.length && timingSafeEqual(stored, candidate);
  });
  if (!match) return null;
  return { consumedId: match.id, remaining: codes.filter((code) => code.id !== match.id) };
}
