import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { LicenseClaims, type LicenseVerdict } from '@bastion/shared';
import { fromB64Url, toB64Url } from './base64url.js';

/**
 * Deterministic canonical JSON serialization (sorted keys, compact).
 * Prevents whitespace/key-order tampering when verifying claims across JVM / Node.
 */
export function canonicalJson(obj: unknown): string {
  if (obj === null || typeof obj !== 'object') {
    return JSON.stringify(obj);
  }
  if (Array.isArray(obj)) {
    return '[' + obj.map(canonicalJson).join(',') + ']';
  }
  const keys = Object.keys(obj as Record<string, unknown>).sort();
  const pairs = keys
    .filter((k) => (obj as Record<string, unknown>)[k] !== undefined)
    .map((k) => JSON.stringify(k) + ':' + canonicalJson((obj as Record<string, unknown>)[k]));
  return '{' + pairs.join(',') + '}';
}

/**
 * License token wire format (v1):
 *
 *   <base64url(canonical-claims-json)>.<base64url(ed25519-signature)>
 *
 * The signature covers the exact claims segment bytes, so re-serialization
 * differences can never invalidate a token.
 */
export function signLicenseToken(claims: LicenseClaims, privateKey: KeyObject): string {
  const parsed = LicenseClaims.parse(claims);
  const payload = toB64Url(Buffer.from(canonicalJson(parsed), 'utf8'));
  const signature = sign(null, Buffer.from(payload, 'utf8'), privateKey);
  return `${payload}.${toB64Url(signature)}`;
}

export interface VerifyOptions {
  /** Resolve a public key by its `kid`. Return null for unknown keys. */
  resolveKey: (keyId: string) => KeyObject | null;
  /** Expected product / application id or plugin name. */
  expectedProduct?: string;
  /** Expected project id. */
  expectedProjectId?: string;
  /** Expected bound build id. */
  expectedBuildId?: string;
  /** Expected plugin / app version. */
  expectedVersion?: string;
  /** Expected bound device id or server fingerprint. */
  expectedDeviceId?: string;
  /** Expected domain / hostname. */
  expectedDomain?: string;
  /**
   * Expected activation nonce. When set, the token's `nonce` claim must match —
   * a token captured from another exchange (replay) will not match.
   */
  expectedNonce?: string;
  /**
   * Rollback resistance: reject a token whose `iat` is older than the newest one
   * this client has already accepted.
   */
  minIssuedAt?: number;
  /**
   * Offline grace period, seconds. A token expired for less than this is
   * accepted with `grace: true` so the plugin can run while offline.
   */
  graceSeconds?: number;
  /** Clock, unix seconds. Injectable for tests. */
  now?: () => number;
}

export function verifyLicenseToken(token: string, opts: VerifyOptions): LicenseVerdict {
  const now = (opts.now ?? (() => Math.floor(Date.now() / 1000)))();
  const dot = token.indexOf('.');
  if (dot <= 0 || dot === token.length - 1) return { ok: false, reason: 'malformed' };

  const payloadSeg = token.slice(0, dot);
  const sigSeg = token.slice(dot + 1);

  let claims: LicenseClaims;
  try {
    claims = LicenseClaims.parse(JSON.parse(fromB64Url(payloadSeg).toString('utf8')));
  } catch {
    return { ok: false, reason: 'malformed' };
  }

  const key = opts.resolveKey(claims.kid);
  if (!key) return { ok: false, reason: 'unknown_key' };

  let sigOk = false;
  try {
    sigOk = verify(null, Buffer.from(payloadSeg, 'utf8'), key, fromB64Url(sigSeg));
  } catch {
    sigOk = false;
  }
  if (!sigOk) return { ok: false, reason: 'bad_signature' };

  if (opts.expectedProduct && claims.prd !== opts.expectedProduct) {
    return { ok: false, reason: 'wrong_product' };
  }
  if (opts.expectedProjectId && claims.pid && claims.pid !== opts.expectedProjectId) {
    return { ok: false, reason: 'wrong_project' };
  }
  if (opts.expectedBuildId && claims.bid && claims.bid !== opts.expectedBuildId) {
    return { ok: false, reason: 'wrong_build' };
  }

  // Version constraint check
  if (opts.expectedVersion && claims.ver) {
    if (!matchesVersionConstraint(opts.expectedVersion, claims.ver)) {
      return { ok: false, reason: 'wrong_version' };
    }
  }

  // Server binding / Domain restriction check
  if (claims.bnd && claims.bnd.length > 0) {
    const matchesBinding = claims.bnd.some((b) => {
      if (b.domain && opts.expectedDomain && b.domain.toLowerCase() === opts.expectedDomain.toLowerCase()) {
        return true;
      }
      if (b.fingerprint && opts.expectedDeviceId && b.fingerprint === opts.expectedDeviceId) {
        return true;
      }
      return false;
    });
    if (!matchesBinding && (opts.expectedDomain || opts.expectedDeviceId)) {
      return { ok: false, reason: 'wrong_server' };
    }
  }

  if (opts.expectedDeviceId && claims.did && claims.did !== opts.expectedDeviceId) {
    return { ok: false, reason: 'wrong_device' };
  }
  if (opts.expectedNonce && claims.nonce !== opts.expectedNonce) {
    return { ok: false, reason: 'wrong_nonce' };
  }
  // Rollback resistance: an older token than one already accepted is a replay.
  if (opts.minIssuedAt !== undefined && claims.iat < opts.minIssuedAt) {
    return { ok: false, reason: 'rolled_back' };
  }

  // Expiry, with optional offline grace window.
  if (claims.exp !== null && now >= claims.exp) {
    const grace = opts.graceSeconds ?? claims.grc ?? 0;
    if (grace > 0 && now < claims.exp + grace) return { ok: true, claims, grace: true };
    return { ok: false, reason: 'expired' };
  }

  return { ok: true, claims };
}

/** Check if version matches pattern (supports wildcard "1.6.*" or exact "1.6.0"). */
export function matchesVersionConstraint(version: string, pattern: string): boolean {
  if (pattern === '*' || version === pattern) return true;
  if (pattern.endsWith('*')) {
    const prefix = pattern.slice(0, -1);
    return version.startsWith(prefix);
  }
  return version === pattern;
}

/**
 * Generate a non-PII, deterministic server fingerprint based on server characteristics.
 */
export function deriveServerFingerprint(info: {
  os?: string;
  arch?: string;
  cores?: number;
  mac?: string;
  hostname?: string;
  serverId?: string;
}): string {
  const parts = [
    info.os ?? '',
    info.arch ?? '',
    String(info.cores ?? 0),
    info.mac ?? '',
    info.hostname ?? '',
    info.serverId ?? '',
  ];
  return createHash('sha256').update(parts.join('|')).digest('hex');
}
