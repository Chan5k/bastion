import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
} from 'node:crypto';
import { createHash, randomBytes } from 'node:crypto';
import { toB64Url } from './base64url.js';

/**
 * Per-project Ed25519 signing keypair.
 *
 * - The private key is generated and stored server-side only, encrypted at rest.
 * - The public key is safe to embed in the Android app and to expose via a
 *   public JWKS-style endpoint for the SDK to fetch.
 * - `keyId` lets multiple keys coexist so rotation is non-breaking: old tokens
 *   still verify against the old key while new tokens use the new one.
 */
export interface GeneratedKeyPair {
  keyId: string;
  /** PKCS#8 PEM. Sensitive. */
  privateKeyPem: string;
  /** SPKI PEM. Publishable. */
  publicKeyPem: string;
  /** Raw 32-byte Ed25519 public key, base64url — convenient for mobile SDKs. */
  publicKeyRaw: string;
}

export function generateSigningKeyPair(): GeneratedKeyPair {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const publicKeyRaw = rawPublicKey(publicKey);
  return { keyId: deriveKeyId(publicKeyRaw), privateKeyPem, publicKeyPem, publicKeyRaw };
}

/** Deterministic short key id: first 16 hex chars of SHA-256(rawPublicKey). */
export function deriveKeyId(publicKeyRawB64Url: string): string {
  return createHash('sha256').update(publicKeyRawB64Url).digest('hex').slice(0, 16);
}

export function rawPublicKey(key: KeyObject): string {
  // SPKI DER for Ed25519 is a fixed 44-byte structure; the trailing 32 bytes
  // are the raw public key.
  const der = key.export({ type: 'spki', format: 'der' });
  return toB64Url(der.subarray(der.length - 32));
}

export function rawPrivateKey(key: KeyObject): string {
  // PKCS#8 DER for Ed25519 is a 48-byte structure; trailing 32 bytes are the raw seed.
  const der = key.export({ type: 'pkcs8', format: 'der' });
  return toB64Url(der.subarray(der.length - 32));
}

export const loadPrivateKey = (pem: string): KeyObject => createPrivateKey(pem);
export const loadPublicKey = (pem: string): KeyObject => createPublicKey(pem);

/** Human-friendly license key (not a secret in itself; it maps to a record). */
export function generateLicenseKey(): string {
  const raw = randomBytes(20).toString('hex').toUpperCase();
  return raw.match(/.{1,5}/g)!.join('-'); // e.g. 8 groups of 5
}
