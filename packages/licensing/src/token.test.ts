import { describe, expect, it } from 'vitest';
import type { LicenseClaims } from '@bastion/shared';
import { generateSigningKeyPair, loadPrivateKey, loadPublicKey } from './keys.js';
import {
  canonicalJson,
  deriveServerFingerprint,
  signLicenseToken,
  verifyLicenseToken,
} from './token.js';

const baseClaims = (over: Partial<LicenseClaims> = {}): LicenseClaims => ({
  v: 1,
  lid: 'lic_test',
  kid: 'kid_test',
  prd: 'com.acme.app',
  typ: 'subscription',
  tier: 'pro',
  iat: 1_700_000_000,
  exp: 1_800_000_000,
  did: null,
  nonce: null,
  feat: { premium: true },
  ...over,
});

describe('license token sign/verify', () => {
  const kp = generateSigningKeyPair();
  const priv = loadPrivateKey(kp.privateKeyPem);
  const pub = loadPublicKey(kp.publicKeyPem);
  const resolveKey = (kid: string) => (kid === kp.keyId ? pub : null);
  const now = () => 1_750_000_000;

  it('round-trips a valid token', () => {
    const token = signLicenseToken(baseClaims({ kid: kp.keyId }), priv);
    const v = verifyLicenseToken(token, { resolveKey, now, expectedProduct: 'com.acme.app' });
    expect(v.ok).toBe(true);
    if (v.ok) expect(v.claims.feat.premium).toBe(true);
  });

  it('rejects a tampered payload (bad signature)', () => {
    const token = signLicenseToken(baseClaims({ kid: kp.keyId }), priv);
    const [payload, sig] = token.split('.') as [string, string];
    // flip a payload character
    const tampered = `${payload.slice(0, -1)}${payload.at(-1) === 'A' ? 'B' : 'A'}.${sig}`;
    const v = verifyLicenseToken(tampered, { resolveKey, now });
    expect(v).toMatchObject({ ok: false });
  });

  it('rejects an expired token', () => {
    const token = signLicenseToken(baseClaims({ kid: kp.keyId, exp: 1_700_000_100 }), priv);
    const v = verifyLicenseToken(token, { resolveKey, now });
    expect(v).toEqual({ ok: false, reason: 'expired' });
  });

  it('treats null exp as perpetual', () => {
    const token = signLicenseToken(baseClaims({ kid: kp.keyId, exp: null }), priv);
    const v = verifyLicenseToken(token, { resolveKey, now });
    expect(v.ok).toBe(true);
  });

  it('rejects an unknown signing key id', () => {
    const token = signLicenseToken(baseClaims({ kid: 'someone-else' }), priv);
    const v = verifyLicenseToken(token, { resolveKey, now });
    expect(v).toEqual({ ok: false, reason: 'unknown_key' });
  });

  it('rejects a product mismatch', () => {
    const token = signLicenseToken(baseClaims({ kid: kp.keyId }), priv);
    const v = verifyLicenseToken(token, { resolveKey, now, expectedProduct: 'com.other.app' });
    expect(v).toEqual({ ok: false, reason: 'wrong_product' });
  });

  it('binds per-device tokens to the device', () => {
    const token = signLicenseToken(baseClaims({ kid: kp.keyId, did: 'device-1', typ: 'per_device' }), priv);
    expect(verifyLicenseToken(token, { resolveKey, now, expectedDeviceId: 'device-1' }).ok).toBe(true);
    expect(verifyLicenseToken(token, { resolveKey, now, expectedDeviceId: 'device-2' })).toEqual({
      ok: false,
      reason: 'wrong_device',
    });
  });

  it('rejects a foreign key even with a valid-looking token', () => {
    const other = generateSigningKeyPair();
    const otherPriv = loadPrivateKey(other.privateKeyPem);
    const token = signLicenseToken(baseClaims({ kid: kp.keyId }), otherPriv); // signed by wrong key
    const v = verifyLicenseToken(token, { resolveKey, now });
    expect(v).toEqual({ ok: false, reason: 'bad_signature' });
  });

  it('rejects malformed tokens', () => {
    for (const bad of ['', 'nodot', '.only', 'only.', 'a.b.c']) {
      expect(verifyLicenseToken(bad, { resolveKey, now }).ok).toBe(false);
    }
  });

  it('binds a token to its activation nonce (replay resistance)', () => {
    const token = signLicenseToken(baseClaims({ kid: kp.keyId, nonce: 'abc123nonce' }), priv);
    expect(verifyLicenseToken(token, { resolveKey, now, expectedNonce: 'abc123nonce' }).ok).toBe(true);
    expect(verifyLicenseToken(token, { resolveKey, now, expectedNonce: 'different' })).toEqual({
      ok: false,
      reason: 'wrong_nonce',
    });
  });

  it('rejects a rolled-back (older) token', () => {
    const older = signLicenseToken(baseClaims({ kid: kp.keyId, iat: 1_700_000_000 }), priv);
    // Client has already accepted a token issued at 1_750_000_000.
    expect(verifyLicenseToken(older, { resolveKey, now, minIssuedAt: 1_750_000_000 })).toEqual({
      ok: false,
      reason: 'rolled_back',
    });
  });

  it('honors an offline grace window for a just-expired token', () => {
    const exp = 1_749_999_000; // expired at `now` = 1_750_000_000 (1000s ago)
    const token = signLicenseToken(baseClaims({ kid: kp.keyId, exp }), priv);
    // No grace → expired.
    expect(verifyLicenseToken(token, { resolveKey, now })).toEqual({ ok: false, reason: 'expired' });
    // 2000s grace → accepted, flagged as grace.
    const g = verifyLicenseToken(token, { resolveKey, now, graceSeconds: 2000 });
    expect(g.ok).toBe(true);
    if (g.ok) expect(g.grace).toBe(true);
    // Past the grace window → expired.
    expect(verifyLicenseToken(token, { resolveKey, now, graceSeconds: 500 })).toEqual({
      ok: false,
      reason: 'expired',
    });
  });

  it('verifies deterministic canonical JSON serialization', () => {
    const a = { b: 1, a: 2, c: { z: 9, y: 8 } };
    const b = { a: 2, c: { y: 8, z: 9 }, b: 1 };
    expect(canonicalJson(a)).toBe('{"a":2,"b":1,"c":{"y":8,"z":9}}');
    expect(canonicalJson(a)).toBe(canonicalJson(b));
  });

  it('validates plugin version constraints', () => {
    const token = signLicenseToken(baseClaims({ kid: kp.keyId, ver: '1.6.*' }), priv);
    expect(verifyLicenseToken(token, { resolveKey, now, expectedVersion: '1.6.0' }).ok).toBe(true);
    expect(verifyLicenseToken(token, { resolveKey, now, expectedVersion: '1.6.5-SNAPSHOT' }).ok).toBe(true);
    expect(verifyLicenseToken(token, { resolveKey, now, expectedVersion: '2.0.0' })).toEqual({
      ok: false,
      reason: 'wrong_version',
    });
  });

  it('validates server and domain binding rules', () => {
    const token = signLicenseToken(
      baseClaims({
        kid: kp.keyId,
        typ: 'per_server',
        bnd: [{ domain: 'play.auraclimate.net' }, { fingerprint: 'srv_fp_12345' }],
      }),
      priv,
    );
    expect(verifyLicenseToken(token, { resolveKey, now, expectedDomain: 'play.auraclimate.net' }).ok).toBe(true);
    expect(verifyLicenseToken(token, { resolveKey, now, expectedDeviceId: 'srv_fp_12345' }).ok).toBe(true);
    expect(
      verifyLicenseToken(token, { resolveKey, now, expectedDomain: 'other.server.net', expectedDeviceId: 'wrong_fp' }),
    ).toEqual({
      ok: false,
      reason: 'wrong_server',
    });
  });

  it('validates project ID and build ID binding', () => {
    const token = signLicenseToken(
      baseClaims({ kid: kp.keyId, pid: 'proj-123', bid: 'build-456' }),
      priv,
    );
    expect(
      verifyLicenseToken(token, {
        resolveKey,
        now,
        expectedProjectId: 'proj-123',
        expectedBuildId: 'build-456',
      }).ok,
    ).toBe(true);
    expect(
      verifyLicenseToken(token, {
        resolveKey,
        now,
        expectedProjectId: 'proj-other',
      }),
    ).toEqual({
      ok: false,
      reason: 'wrong_project',
    });
  });

  it('computes deterministic non-PII server fingerprints', () => {
    const fp1 = deriveServerFingerprint({ os: 'Windows 11', arch: 'amd64', cores: 16, mac: '00:11:22:33:44:55' });
    const fp2 = deriveServerFingerprint({ os: 'Windows 11', arch: 'amd64', cores: 16, mac: '00:11:22:33:44:55' });
    const fp3 = deriveServerFingerprint({ os: 'Linux', arch: 'amd64', cores: 8, mac: '00:11:22:33:44:55' });
    expect(fp1).toBe(fp2);
    expect(fp1).not.toBe(fp3);
    expect(fp1).toHaveLength(64);
  });
});
