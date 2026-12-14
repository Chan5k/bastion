import type { FastifyInstance } from 'fastify';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import {
  ActivationInput,
  AppError,
  LicenseSecurityEventInput,
  PluginValidationInput,
  type LicenseClaims,
} from '@bastion/shared';
import {
  fromB64Url,
  loadPrivateKey,
  loadPublicKey,
  matchesVersionConstraint,
  signLicenseToken,
  verifyLicenseToken,
} from '@bastion/licensing';
import { decryptSecret, query, withTransaction } from '@bastion/database';
import { assertCanActivate } from '../lib/limits.js';

/**
 * Plugin/Device-facing licensing API. These endpoints are unauthenticated by session —
 * they are called by plugins / end-user apps via the runtime using a license key.
 *
 * Flow:
 *   POST /v1/license/activate  → binds a server/device, returns a signed entitlement token
 *   POST /v1/license/verify    → validates token + refreshes last-seen + logs validation
 *   GET  /v1/projects/:pid/jwks → public verification keys for offline checks
 */
export async function publicLicensingRoutes(app: FastifyInstance): Promise<void> {
  app.post('/v1/license/loader-key', async (req, reply) => {
    const body = z.object({
      token: z.string().min(16),
      serverFingerprint: z.string().min(4).max(256),
      domain: z.string().max(256).optional(),
      timestamp: z.number().int().positive(),
      requestSignature: z.string().min(32).max(128),
    }).parse(req.body);
    const claims = tokenClaims(body.token);
    if (!claims.bid) throw new AppError('license_invalid', 'Build-bound entitlement required.');
    const license = (await query(
      `SELECT * FROM licenses WHERE id=$1`, [claims.lid],
    )).rows[0];
    if (!license) throw new AppError('license_invalid', 'Unknown license.');
    await assertSignedRuntimeRequest(body, license, 'loader-key', body.serverFingerprint, undefined);
    assertLicenseUsable(license);
    assertBindingAllowed(license, body.serverFingerprint, body.domain);

    await withTransaction(async (client) => {
      await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [license.id]);
      const existing = (await client.query(
        `SELECT id,status FROM license_activations WHERE license_id=$1 AND device_id=$2`,
        [license.id, body.serverFingerprint],
      )).rows[0];
      if (existing?.status === 'deactivated') {
        throw new AppError('license_invalid', 'This server activation was deactivated.');
      }
      if (!existing) {
        const active = Number((await client.query(
          `SELECT count(*)::text FROM license_activations WHERE license_id=$1 AND status='active'`,
          [license.id],
        )).rows[0].count);
        const cap = activationCap(license);
        if (cap !== null && active >= cap) {
          throw new AppError('activation_limit_reached', 'Activation limit reached for this license.');
        }
        await assertCanActivate(license.organization_id);
        await client.query(
          `INSERT INTO license_activations
           (license_id,organization_id,device_id,device_name,ip_prefix)
           VALUES ($1,$2,$3,$4,$5)`,
          [license.id, license.organization_id, body.serverFingerprint,
            body.domain ?? null, coarseIp(req.ip)],
        );
      } else {
        await client.query(`UPDATE license_activations SET last_seen_at=now() WHERE id=$1`,
          [existing.id]);
      }
    });

    const stored = (await query<{ key_enc: string }>(
      `SELECT k.key_enc FROM wholejar_remote_keys k
       JOIN builds b ON b.id=k.build_id
       WHERE k.build_id=$1 AND k.license_id=$2 AND b.license_id=$2
         AND b.status IN ('running','succeeded')`,
      [claims.bid, license.id],
    )).rows[0];
    if (!stored) throw new AppError('license_invalid', 'Loader key is unavailable for this build.');
    const key = Buffer.from(decryptSecret(stored.key_enc), 'base64');
    if (key.length !== 32) throw new AppError('internal_error', 'Stored loader key is invalid.');
    await recordValidation(license, body.serverFingerprint, body.domain,
      undefined, coarseIp(req.ip), 'valid', null);
    return reply.header('Content-Type', 'application/octet-stream')
      .header('Cache-Control', 'no-store').send(key);
  });

  app.post('/v1/license/activate', async (req) => {
    const input = ActivationInput.parse(req.body);

    const { rows } = await query(`SELECT * FROM licenses WHERE license_key = $1 OR id::text = $1`, [
      input.licenseKey,
    ]);
    const license = rows[0];
    if (!license) {
      throw new AppError('license_invalid', 'Unknown license key.');
    }
    await assertSignedRuntimeRequest(
      input,
      license,
      'activation',
      input.deviceId,
      input.appVersion,
    );

    try {
      assertLicenseUsable(license);
      assertVersionAllowed(license, input.appVersion);
      assertBindingAllowed(license, input.deviceId, input.domain);

      // Serialize activation decisions per license. Without this transaction two
      // simultaneous first activations could both observe count < cap.
      await withTransaction(async (client) => {
        await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [license.id]);
        const existing = (
          await client.query(
            `SELECT * FROM license_activations WHERE license_id=$1 AND device_id=$2`,
            [license.id, input.deviceId],
          )
        ).rows[0];
        if (!existing) {
          const active = Number(
            (
              await client.query(
                `SELECT count(*)::text FROM license_activations WHERE license_id=$1 AND status='active'`,
                [license.id],
              )
            ).rows[0].count,
          );
          const cap = activationCap(license);
          if (cap !== null && active >= cap) {
            throw new AppError(
              'activation_limit_reached',
              'Activation limit reached for this license.',
              {
                suggestion: 'Deactivate an existing server or contact the vendor.',
              },
            );
          }
          await assertCanActivate(license.organization_id);
          await client.query(
            `INSERT INTO license_activations(license_id,organization_id,device_id,device_name,app_version,ip_prefix)
             VALUES ($1,$2,$3,$4,$5,$6)`,
            [
              license.id,
              license.organization_id,
              input.deviceId,
              input.deviceName ?? input.domain ?? null,
              input.appVersion ?? null,
              coarseIp(req.ip),
            ],
          );
        } else {
          if (existing.status === 'deactivated') {
            throw new AppError('license_invalid', 'This server activation was deactivated.', {
              suggestion: 'Contact the vendor to re-enable this server.',
            });
          }
          await client.query(
            `UPDATE license_activations SET last_seen_at=now(), app_version=COALESCE($2,app_version) WHERE id=$1`,
            [existing.id, input.appVersion ?? null],
          );
        }
      });

      await recordValidation(
        license,
        input.deviceId,
        input.domain,
        input.appVersion,
        coarseIp(req.ip),
        'valid',
        null,
      );
      const token = await issueToken(license, input.deviceId, input.nonce ?? null);
      return { token, license: publicLicenseView(license) };
    } catch (err) {
      await recordValidation(
        license,
        input.deviceId,
        input.domain,
        input.appVersion,
        coarseIp(req.ip),
        'rejected',
        (err as Error).message,
      );
      throw err;
    }
  });

  app.post('/v1/license/verify', async (req) => {
    // Verification is a refresh operation, not an alternate activation path.
    // Require proof of possession of the previously issued token and bind every
    // refresh to a concrete server/device fingerprint.
    const body = PluginValidationInput.required({
      token: true,
      timestamp: true,
      requestSignature: true,
    }).parse(req.body ?? {});

    // Embedded runtimes use the non-secret license UUID as the lookup value; the
    // signed token/HMAC below is the credential, not this identifier.
    const { rows } = await query(`SELECT * FROM licenses WHERE license_key=$1 OR id::text=$1`, [
      body.licenseKey,
    ]);
    const license = rows[0];
    if (!license) throw new AppError('license_invalid', 'Unknown license key.');

    const fp = body.serverFingerprint;
    await assertSignedRuntimeRequest(body, license, 'verification', fp, body.appVersion);
    try {
      assertLicenseUsable(license);
      assertVersionAllowed(license, body.appVersion);
      assertBindingAllowed(license, fp, body.domain);

      // An unbound token is the bootstrap credential shipped in an artifact.
      // Its first refresh must consume an activation atomically; otherwise the
      // verify endpoint would be an unlimited alternate activation path.
      await withTransaction(async (client) => {
        await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [license.id]);
        const existing = (
          await client.query(
            `SELECT * FROM license_activations WHERE license_id=$1 AND device_id=$2`,
            [license.id, fp],
          )
        ).rows[0];
        if (existing?.status === 'deactivated') {
          throw new AppError('license_invalid', 'This server activation was deactivated.');
        }
        if (!existing) {
          const active = Number(
            (
              await client.query(
                `SELECT count(*)::text FROM license_activations WHERE license_id=$1 AND status='active'`,
                [license.id],
              )
            ).rows[0].count,
          );
          const cap = activationCap(license);
          if (cap !== null && active >= cap) {
            throw new AppError(
              'activation_limit_reached',
              'Activation limit reached for this license.',
            );
          }
          await assertCanActivate(license.organization_id);
          await client.query(
            `INSERT INTO license_activations
             (license_id,organization_id,device_id,device_name,app_version,ip_prefix)
             VALUES ($1,$2,$3,$4,$5,$6)`,
            [
              license.id,
              license.organization_id,
              fp,
              body.domain ?? null,
              body.appVersion ?? null,
              coarseIp(req.ip),
            ],
          );
        } else {
          await client.query(
            `UPDATE license_activations SET last_seen_at=now(), app_version=COALESCE($2,app_version)
              WHERE id=$1`,
            [existing.id, body.appVersion ?? null],
          );
        }
      });
      await recordValidation(
        license,
        fp,
        body.domain,
        body.appVersion,
        coarseIp(req.ip),
        'valid',
        null,
      );
      const token = await issueToken(license, fp, body.nonce ?? null);
      return { token, license: publicLicenseView(license) };
    } catch (err) {
      await recordValidation(
        license,
        fp,
        body.domain,
        body.appVersion,
        coarseIp(req.ip),
        'rejected',
        (err as Error).message,
      );
      throw err;
    }
  });

  app.post('/v1/license/events', async (req) => {
    const input = LicenseSecurityEventInput.parse(req.body);
    const claims = tokenClaims(input.token);
    const { rows } = await query(`SELECT * FROM licenses WHERE id::text=$1`, [claims.lid]);
    const license = rows[0];
    if (!license) throw new AppError('license_invalid', 'Unknown license.');
    await assertSignedRuntimeRequest(
      input,
      license,
      input.event,
      input.serverFingerprint,
      input.appVersion,
    );
    await query(
      `INSERT INTO license_security_events
       (license_id,organization_id,project_id,event_type,server_fingerprint,app_version,detail)
       VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [
        license.id,
        license.organization_id,
        license.project_id,
        input.event,
        input.serverFingerprint,
        input.appVersion ?? null,
        input.detail ?? null,
      ],
    );
    return { ok: true };
  });

  app.get('/v1/projects/:projectId/jwks', async (req) => {
    const projectId = (req.params as { projectId: string }).projectId;
    const { rows } = await query<{
      key_id: string;
      public_key_raw: string;
      public_key_pem: string;
      active: boolean;
    }>(
      `SELECT key_id, public_key_raw, public_key_pem, active FROM signing_keys WHERE project_id=$1`,
      [projectId],
    );
    // Publishable: raw + PEM public keys only. Both active and rotated keys are
    // returned so old tokens still verify.
    return {
      keys: rows.map((k) => ({
        kid: k.key_id,
        alg: 'Ed25519',
        publicKeyRaw: k.public_key_raw,
        publicKeyPem: k.public_key_pem,
        active: k.active,
      })),
    };
  });
}

type SignedRuntimeBody = {
  token?: string;
  timestamp?: number;
  requestSignature?: string;
};

function tokenClaims(token: string): { lid: string; kid: string; bid?: string } {
  try {
    const dot = token.indexOf('.');
    const value = JSON.parse(fromB64Url(token.slice(0, dot)).toString('utf8')) as {
      lid?: string;
      kid?: string;
      bid?: string;
    };
    if (!value.lid || !value.kid) throw new Error('missing claims');
    return { lid: value.lid, kid: value.kid, bid: value.bid };
  } catch {
    throw new AppError('license_invalid', 'Malformed signed runtime token.');
  }
}

async function assertSignedRuntimeRequest(
  body: SignedRuntimeBody,
  license: { id: string; project_id: string },
  event: string,
  fingerprint: string | null | undefined,
  appVersion: string | undefined,
): Promise<void> {
  // Legacy SDK requests remain accepted when no auth fields are supplied. A
  // partially-signed request is always rejected; hardened runtimes send all three.
  if (!body.token && !body.timestamp && !body.requestSignature) return;
  if (!body.token || !body.timestamp || !body.requestSignature || !fingerprint) {
    throw new AppError('license_invalid', 'Incomplete signed runtime request.');
  }
  if (Math.abs(Math.floor(Date.now() / 1000) - body.timestamp) > 300) {
    throw new AppError('license_invalid', 'Stale signed runtime request.');
  }
  const claims = tokenClaims(body.token);
  if (claims.lid !== license.id)
    throw new AppError('license_invalid', 'Runtime token belongs to another license.');
  const key = (
    await query<{ public_key_pem: string }>(
      `SELECT public_key_pem FROM signing_keys WHERE project_id=$1 AND key_id=$2`,
      [license.project_id, claims.kid],
    )
  ).rows[0];
  if (!key) throw new AppError('license_invalid', 'Unknown runtime signing key.');
  const verdict = verifyLicenseToken(body.token, {
    resolveKey: (kid) => (kid === claims.kid ? loadPublicKey(key.public_key_pem) : null),
    expectedProjectId: license.project_id,
  });
  if (!verdict.ok)
    throw new AppError('license_invalid', `Invalid runtime token (${verdict.reason}).`);
  if (verdict.claims.did && verdict.claims.did !== fingerprint) {
    throw new AppError('license_invalid', 'Runtime token belongs to another server fingerprint.');
  }
  const sigPart = body.token.slice(body.token.indexOf('.') + 1);
  const expected = createHmac('sha256', fromB64Url(sigPart))
    .update(`${body.timestamp}\n${event}\n${fingerprint}\n${appVersion ?? ''}`)
    .digest();
  let actual: Buffer;
  try {
    actual = fromB64Url(body.requestSignature);
  } catch {
    actual = Buffer.alloc(0);
  }
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    throw new AppError('license_invalid', 'Runtime request signature mismatch.');
  }
}

function assertLicenseUsable(license: { status: string; expires_at: string | null }): void {
  if (license.status === 'revoked')
    throw new AppError('license_revoked', 'This license has been revoked.');
  if (license.status === 'suspended')
    throw new AppError('license_suspended', 'This license is suspended.');
  if (license.expires_at && new Date(license.expires_at) < new Date()) {
    throw new AppError('license_expired', 'This license has expired.');
  }
  if (license.status !== 'active')
    throw new AppError('license_invalid', 'This license is not active.');
}

function assertVersionAllowed(
  license: { allowed_versions?: string | null },
  version?: string,
): void {
  if (license.allowed_versions && version) {
    if (!matchesVersionConstraint(version, license.allowed_versions)) {
      throw new AppError(
        'license_invalid',
        `Plugin version ${version} is not permitted by this license (${license.allowed_versions}).`,
      );
    }
  }
}

function assertBindingAllowed(
  license: { server_binding?: Array<{ domain?: string; fingerprint?: string }> },
  fingerprint?: string | null,
  domain?: string,
): void {
  const bindings = license.server_binding ?? [];
  if (bindings.length > 0) {
    const ok = bindings.some((b) => {
      if (b.domain && domain && b.domain.toLowerCase() === domain.toLowerCase()) return true;
      if (b.fingerprint && fingerprint && b.fingerprint === fingerprint) return true;
      return false;
    });
    if (!ok) {
      throw new AppError(
        'license_invalid',
        'This server/domain is not permitted by the license binding policy.',
      );
    }
  }
}

async function recordValidation(
  license: { id: string; organization_id: string; project_id: string },
  fingerprint: string | null,
  domain: string | undefined,
  appVersion: string | undefined,
  ipPrefix: string | null,
  verdict: string,
  reason: string | null,
): Promise<void> {
  await query(
    `INSERT INTO license_validations(license_id, organization_id, project_id, server_fingerprint, domain, app_version, ip_prefix, verdict, reason)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
    [
      license.id,
      license.organization_id,
      license.project_id,
      fingerprint ?? null,
      domain ?? null,
      appVersion ?? null,
      ipPrefix ?? null,
      verdict,
      reason,
    ],
  ).catch(() => {});
}

async function issueToken(
  license: {
    id: string;
    project_id: string;
    product: string;
    type: string;
    tier: string;
    expires_at: string | null;
    allowed_versions?: string | null;
    server_binding?: Array<{ domain?: string; fingerprint?: string; ipPrefix?: string }>;
    grace_period_seconds?: number;
    features: Record<string, unknown>;
    organization_id: string;
  },
  deviceId: string | null,
  nonce: string | null = null,
): Promise<string> {
  const key = (
    await query<{ key_id: string; private_key_enc: string }>(
      `SELECT key_id, private_key_enc FROM signing_keys
        WHERE project_id=$1 AND active=true ORDER BY created_at DESC LIMIT 1`,
      [license.project_id],
    )
  ).rows[0];
  if (!key) throw new AppError('internal_error', 'No active signing key for this project.');

  const now = Math.floor(Date.now() / 1000);
  const claims: LicenseClaims = {
    v: 1,
    lid: license.id,
    kid: key.key_id,
    pid: license.project_id,
    prd: license.product,
    typ: license.type as LicenseClaims['typ'],
    tier: license.tier,
    iat: now,
    exp: license.expires_at ? Math.floor(new Date(license.expires_at).getTime() / 1000) : null,
    did: deviceId,
    ver: license.allowed_versions ?? undefined,
    bnd: license.server_binding ?? [],
    grc: license.grace_period_seconds ?? 259200,
    nonce,
    feat: (license.features ?? {}) as LicenseClaims['feat'],
  };
  return signLicenseToken(claims, loadPrivateKey(decryptSecret(key.private_key_enc)));
}

function publicLicenseView(license: {
  type: string;
  tier: string;
  product: string;
  expires_at: string | null;
  features: Record<string, unknown>;
}) {
  return {
    type: license.type,
    tier: license.tier,
    product: license.product,
    expiresAt: license.expires_at,
    features: license.features,
  };
}

function activationCap(license: {
  max_activations?: number | null;
  max_devices?: number | null;
}): number | null {
  const limits = [license.max_activations, license.max_devices].filter(
    (value): value is number => value !== null && value !== undefined,
  );
  return limits.length > 0 ? Math.min(...limits) : null;
}

/** Store only a coarse network prefix, never the full client IP. */
function coarseIp(ip: string | undefined): string | null {
  if (!ip) return null;
  if (ip.includes(':')) return ip.split(':').slice(0, 3).join(':') + '::/48';
  const parts = ip.split('.');
  return parts.length === 4 ? `${parts[0]}.${parts[1]}.${parts[2]}.0/24` : null;
}
