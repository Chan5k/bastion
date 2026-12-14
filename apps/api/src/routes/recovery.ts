import { createHash, createHmac, createPublicKey, randomBytes, sign, timingSafeEqual, verify } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { AppError, PLAN_LIMITS, ProtectionConfig, type Plan } from '@bastion/shared';
import { fromB64Url, loadPrivateKey, loadPublicKey, verifyLicenseToken } from '@bastion/licensing';
import { decryptSecret, query, withTransaction } from '@bastion/database';
import { getStorage } from '@bastion/storage';
import { recoveryMetric } from '../lib/recovery-metrics.js';
import type { PoolClient } from 'pg';

const Request = z.object({
  token: z.string().min(16).max(8192),
  serverFingerprint: z.string().regex(/^[a-f0-9]{64}$/),
  timestamp: z.number().int().positive(),
  nonce: z.string().regex(/^[A-Za-z0-9_-]{22,80}$/),
  requestSignature: z.string().regex(/^[A-Za-z0-9_-]{40,100}$/),
  observedDigest: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  jobId: z.string().uuid().optional(),
  outcome: z.enum(['superseded', 'install_failed']).optional(),
  installationPublicKey: z.string().regex(/^[A-Za-z0-9_-]{43}$/).optional(),
  installationSignature: z.string().regex(/^[A-Za-z0-9_-]{86}$/).optional(),
});
type RecoveryRequest = z.infer<typeof Request>;

type Authorized = {
  build: {
    id: string; project_id: string; organization_id: string; license_id: string;
    upload_id: string; profile_id: string | null; config_snapshot: unknown;
    env: string; output_format: string; trusted_original_key: string | null;
    created_by: string | null; status: string;
  };
  license: { id: string; status: string; expires_at: Date | null };
  keyId: string;
  installationId: string;
};

/**
 * The build token authorizes capped enrollment; an independent installation key
 * signs subsequent operations. A copied JAR cannot impersonate an enrolled key.
 * Host administrators can still steal that local key; this is not attestation.
 */
async function authorize(input: RecoveryRequest, operation: 'request' | 'status' | 'installed' | 'outcome'): Promise<Authorized> {
  if (process.env.BASTION_AUTO_RECOVERY_EXPERIMENTAL !== '1') {
    throw new AppError('license_invalid', 'Recovery is unavailable.');
  }
  if (Math.abs(Math.floor(Date.now() / 1000) - input.timestamp) > 300) {
    throw new AppError('license_invalid', 'Recovery request expired.');
  }
  const dot = input.token.indexOf('.');
  if (dot <= 0) throw new AppError('license_invalid', 'Invalid recovery credential.');
  let claims: { bid: string; pid: string; lid: string; kid: string; did?: string | null };
  try {
    claims = z.object({ bid: z.string().uuid(), pid: z.string().uuid(), lid: z.string().uuid(),
      kid: z.string().regex(/^[a-f0-9]{16}$/), did: z.string().max(256).nullable().optional() })
      .parse(JSON.parse(fromB64Url(input.token.slice(0, dot)).toString('utf8')));
  } catch {
    throw new AppError('license_invalid', 'Invalid recovery credential.');
  }
  const build = (await query<Authorized['build']>(
    `SELECT id,project_id,organization_id,license_id,upload_id,profile_id,
            config_snapshot,env,output_format,trusted_original_key,created_by,status
       FROM builds WHERE id=$1 AND project_id=$2 AND license_id=$3`,
    [claims.bid, claims.pid, claims.lid],
  )).rows[0];
  const license = (await query<Authorized['license']>(
    `SELECT id,status,expires_at FROM licenses WHERE id=$1 AND project_id=$2`,
    [claims.lid, claims.pid],
  )).rows[0];
  const key = (await query<{ public_key_pem: string }>(
    `SELECT public_key_pem FROM signing_keys WHERE project_id=$1 AND key_id=$2`,
    [claims.pid, claims.kid],
  )).rows[0];
  if (!build || !license || !key || build.status !== 'succeeded' || !build.trusted_original_key) {
    throw new AppError('license_invalid', 'Recovery is unavailable.');
  }
  const config = ProtectionConfig.parse(build.config_snapshot);
  if (config.target !== 'minecraft' || !config.integrity.autoRecovery.enabled ||
      !config.integrity.signatureVerification || !config.integrity.tamperDetection) {
    throw new AppError('license_invalid', 'Recovery is unavailable.');
  }
  if (license.status !== 'active' ||
      (license.expires_at && new Date(license.expires_at).getTime() <= Date.now())) {
    throw new AppError('license_invalid', 'Recovery is unavailable.');
  }
  const result = verifyLicenseToken(input.token, {
    resolveKey: (kid) => kid === claims.kid ? loadPublicKey(key.public_key_pem) : null,
    expectedProjectId: claims.pid,
  });
  if (!result.ok || result.claims.bid !== build.id || result.claims.lid !== license.id ||
      (result.claims.did && result.claims.did !== input.serverFingerprint)) {
    throw new AppError('license_invalid', 'Invalid recovery credential.');
  }
  if (input.installationPublicKey && input.installationSignature) {
    const raw = fromB64Url(input.installationPublicKey);
    const installationId = createHash('sha256').update(raw).digest('hex');
    const message = ['recovery-v2', operation, build.project_id, build.id, license.id,
      installationId, input.serverFingerprint, String(input.timestamp), input.nonce,
      input.observedDigest ?? '', input.jobId ?? '', input.outcome ?? ''].join('\n');
    const key = createPublicKey({ format: 'der', type: 'spki',
      key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]) });
    if (!verify(null, Buffer.from(message), key, fromB64Url(input.installationSignature))) {
      recoveryMetric('signature_failure');
      throw new AppError('license_invalid', 'Invalid installation proof.');
    }
    const enrolled = (await query<{ public_key: string; server_fingerprint: string; status: string }>(
      `SELECT public_key,server_fingerprint,status FROM recovery_installations
       WHERE license_id=$1 AND installation_id=$2`, [license.id, installationId],
    )).rows[0];
    if ((enrolled && (enrolled.status !== 'active' || enrolled.public_key !== input.installationPublicKey ||
      enrolled.server_fingerprint !== input.serverFingerprint)) || (!enrolled && operation !== 'request')) {
      throw new AppError('license_invalid', 'Installation is not authorized.');
    }
    if (enrolled && (await query(`SELECT 1 FROM license_activations
      WHERE license_id=$1 AND device_id=$2 AND status='deactivated'`,
    [license.id, input.serverFingerprint])).rowCount) {
      throw new AppError('license_invalid', 'Installation activation is deactivated.');
    }
    return { build, license, keyId: claims.kid, installationId };
  }
  // Existing experimental artifacts can be tested locally during migration. A
  // production deployment never accepts the old copied-JAR proof protocol.
  if (process.env.NODE_ENV === 'production' || process.env.BASTION_RECOVERY_ALLOW_LEGACY_AUTH !== '1' ||
    input.installationPublicKey || input.installationSignature) {
    throw new AppError('license_invalid', 'An independent installation proof is required.');
  }
  const macKey = fromB64Url(input.token.slice(dot + 1));
  const message = [
    'recovery-v1', operation, build.id, input.serverFingerprint,
    String(input.timestamp), input.nonce, input.observedDigest ?? '', input.jobId ?? '',
    ...(operation === 'outcome' ? [input.outcome ?? ''] : []),
  ].join('\n');
  const expected = createHmac('sha256', macKey).update(message).digest();
  let actual: Buffer;
  try { actual = fromB64Url(input.requestSignature); } catch { actual = Buffer.alloc(0); }
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    recoveryMetric('signature_failure');
    throw new AppError('license_invalid', 'Invalid recovery request proof.');
  }
  return { build, license, keyId: claims.kid, installationId: input.serverFingerprint };
}

export async function recoveryRoutes(app: FastifyInstance): Promise<void> {
  app.post('/v1/license/recovery/request', async (req) => {
    recoveryMetric('request');
    const input = Request.required({ observedDigest: true }).parse(req.body);
    const { build, license, installationId } = await authorize(input, 'request');
    const cfg = ProtectionConfig.parse(build.config_snapshot).integrity.autoRecovery;
    const job = await withTransaction(async (c) => {
      const org = (await c.query<{ plan: Plan }>(
        `SELECT plan FROM organizations WHERE id=$1 FOR UPDATE`, [build.organization_id],
      )).rows[0];
      if (!org) throw new AppError('license_invalid', 'Recovery is unavailable.');
      await c.query(`SELECT id FROM projects WHERE id=$1 FOR UPDATE`, [build.project_id]);
      await lockAuthorization(c, build, input, installationId, true);
      let activation = (await c.query<{ status: string }>(
        `SELECT status FROM license_activations WHERE license_id=$1 AND device_id=$2`,
        [license.id, input.serverFingerprint],
      )).rows[0];
      if (activation?.status === 'deactivated') throw new AppError('license_invalid', 'Recovery is unavailable.');
      if (!activation) {
        const orgActive = Number((await c.query<{ n: string }>(
          `SELECT count(*)::text AS n FROM license_activations
           WHERE organization_id=$1 AND status='active'`, [build.organization_id],
        )).rows[0]!.n);
        if (orgActive >= PLAN_LIMITS[org.plan].maxLicenseActivations) {
          throw new AppError('activation_limit_reached', 'Recovery is unavailable for this installation.');
        }
        const fullLicense = (await c.query<{ max_activations: number | null }>(
          `SELECT max_activations FROM licenses WHERE id=$1`, [license.id],
        )).rows[0];
        const count = Number((await c.query<{ n: string }>(
          `SELECT count(*)::text AS n FROM license_activations WHERE license_id=$1 AND status='active'`,
          [license.id],
        )).rows[0]!.n);
        if (fullLicense?.max_activations != null && count >= fullLicense.max_activations) {
          throw new AppError('activation_limit_reached', 'Recovery is unavailable for this installation.');
        }
        await c.query(
          `INSERT INTO license_activations(license_id,organization_id,device_id,status)
           VALUES ($1,$2,$3,'active')`,
          [license.id, build.organization_id, input.serverFingerprint],
        );
        activation = { status: 'active' };
      }

      if (input.installationPublicKey) {
        const enrolled = (await c.query<{ status: string }>(
          `SELECT status FROM recovery_installations WHERE license_id=$1 AND installation_id=$2`,
          [license.id, installationId],
        )).rows[0];
        if (enrolled?.status === 'revoked') throw new AppError('license_invalid', 'Installation key is revoked.');
        if (!enrolled) {
          const counts = (await c.query<{ license_count: string; org_count: string; max_activations: number | null }>(
            `SELECT l.max_activations,
              (SELECT count(*) FROM recovery_installations WHERE license_id=l.id AND status='active')::text AS license_count,
              (SELECT count(*) FROM recovery_installations WHERE organization_id=$2 AND status='active')::text AS org_count
             FROM licenses l WHERE id=$1`, [license.id, build.organization_id],
          )).rows[0]!;
          if (Number(counts.org_count) >= PLAN_LIMITS[org.plan].maxLicenseActivations ||
              (counts.max_activations != null && Number(counts.license_count) >= counts.max_activations)) {
            throw new AppError('activation_limit_reached', 'Installation enrollment limit reached.');
          }
          await c.query(`INSERT INTO recovery_installations
            (license_id,organization_id,installation_id,public_key,server_fingerprint)
            VALUES ($1,$2,$3,$4,$5)`, [license.id, build.organization_id,
            installationId, input.installationPublicKey, input.serverFingerprint]);
        }
      }

      // A client may disappear after a build finishes. Retire stale single-flight
      // reservations so one abandoned installation cannot block repair forever.
      await c.query(
        `UPDATE tamper_recovery_jobs SET status='failed',error_code='stale',
                updated_at=now(),finished_at=now()
          WHERE source_build_id=$1 AND installation_fingerprint=$2
            AND status IN ('queued','building','ready')
            AND ((status='ready' AND updated_at < now()-interval '1 day')
              OR (status IN ('queued','building') AND created_at < now()-interval '1 day'))`,
        [build.id, installationId],
      );

      const active = (await c.query<{ id: string; status: string; request_nonce: string; observed_digest: string }>(
        `SELECT id,status,request_nonce,observed_digest FROM tamper_recovery_jobs
         WHERE source_build_id=$1 AND installation_fingerprint=$2
           AND status IN ('queued','building','ready') LIMIT 1`,
        [build.id, installationId],
      )).rows[0];
      if (active) {
        if (active.observed_digest !== input.observedDigest) {
          throw new AppError('conflict', 'Recovery is already in progress for this installation.');
        }
        return active;
      }

      // Consume the nonce only when a new job can be created. An authenticated
      // caller can replay an active request safely, but cannot grow this table
      // without bound while one job is already in flight.
      const consumed = await c.query(
        `INSERT INTO tamper_recovery_nonces(source_build_id,installation_fingerprint,nonce)
         VALUES ($1,$2,$3) ON CONFLICT DO NOTHING RETURNING nonce`,
        [build.id, installationId, input.nonce],
      );
      if (!consumed.rowCount) throw new AppError('license_invalid', 'Recovery request replayed.');

      const history = (await c.query<{
        project_count: string; installation_last_at: Date | null;
        organization_count: string; organization_active: string;
      }>(
        `SELECT
          (SELECT count(*) FROM tamper_recovery_jobs WHERE project_id=$1
            AND created_at>now()-interval '1 day')::text AS project_count,
          (SELECT created_at FROM tamper_recovery_jobs WHERE source_build_id=$2
            AND installation_fingerprint=$3 ORDER BY created_at DESC LIMIT 1) AS installation_last_at,
          (SELECT count(*) FROM tamper_recovery_jobs WHERE organization_id=$4
            AND created_at>now()-interval '1 day')::text AS organization_count,
          (SELECT count(*) FROM tamper_recovery_jobs WHERE organization_id=$4
            AND status IN ('queued','building','ready'))::text AS organization_active`,
        [build.project_id, build.id, installationId, build.organization_id],
      )).rows[0];
      if (Number(history!.project_count) >= cfg.maxPerDay ||
          Number(history!.organization_count) >= 100 ||
          Number(history!.organization_active) >= 20 ||
          (history!.installation_last_at &&
            Date.now() - new Date(history!.installation_last_at).getTime() < cfg.cooldownSeconds * 1000)) {
        recoveryMetric('rate_limited');
        throw new AppError('rate_limited', 'Automatic recovery is cooling down.');
      }

      const next = Number((await c.query<{ n: string }>(
        `SELECT COALESCE(max(build_number),0)+1 AS n FROM builds WHERE project_id=$1`,
        [build.project_id],
      )).rows[0]!.n);
      const seed = randomBytes(24).toString('hex');
      const replacement = (await c.query<{ id: string }>(
        `INSERT INTO builds(organization_id,project_id,build_number,upload_id,profile_id,license_id,
                            config_snapshot,env,output_format,status,stage,created_by,
                            trusted_original_key,build_seed,recovery_of)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'queued','preparing',$10,$11,$12,$13)
         RETURNING id`,
        [build.organization_id, build.project_id, next, build.upload_id, build.profile_id,
          build.license_id, JSON.stringify(build.config_snapshot), build.env, build.output_format,
          build.created_by, build.trusted_original_key, seed, build.id],
      )).rows[0];
      const created = (await c.query<{ id: string; status: string; request_nonce: string }>(
        `INSERT INTO tamper_recovery_jobs
         (organization_id,project_id,source_build_id,replacement_build_id,license_id,
          installation_fingerprint,request_nonce,observed_digest,status)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'queued') RETURNING id,status,request_nonce`,
        [build.organization_id, build.project_id, build.id, replacement!.id, license.id,
          installationId, input.nonce, input.observedDigest],
      )).rows[0];
      await c.query(
        `INSERT INTO build_logs(build_id,stage,level,message)
         VALUES ($1,'preparing','info','Automatic recovery build queued from trusted original.')`,
        [replacement!.id],
      );
      return created;
    });
    return { v: 1, jobId: job!.id, status: job!.status, requestNonce: job!.request_nonce };
  });

  app.post('/v1/license/recovery/status', async (req) => {
    const input = Request.required({ jobId: true }).parse(req.body);
    const { build, installationId } = await authorize(input, 'status');
    // Serialize status evaluation with installation/outcome acknowledgements.
    // A stale snapshot must never change an already terminal job back to ready.
    return withTransaction(async (c) => {
    await lockAuthorization(c, build, input, installationId);
    const row = (await c.query<{
      id: string; status: string; replacement_build_id: string; observed_digest: string;
      request_nonce: string; installation_fingerprint: string; build_status: string;
      created_at: Date; updated_at: Date;
    }>(
      `SELECT j.id,j.status,j.replacement_build_id,j.observed_digest,j.request_nonce,j.created_at,j.updated_at,
              j.installation_fingerprint,b.status AS build_status
         FROM tamper_recovery_jobs j JOIN builds b ON b.id=j.replacement_build_id
        WHERE j.id=$1 AND j.source_build_id=$2 AND j.installation_fingerprint=$3 FOR UPDATE OF j`,
      [input.jobId, build.id, installationId],
    )).rows[0];
    if (!row) throw new AppError('not_found', 'Recovery job not found.');
    if (row.status === 'installed') return { v: 1, status: 'installed' };
    if (row.status === 'failed') return { v: 1, status: 'failed' };
    const staleSince = row.status === 'ready' ? row.updated_at : row.created_at;
    if (row.status === 'failed' || new Date(staleSince).getTime() < Date.now() - 86400_000) {
      if (row.status !== 'failed') {
        await c.query(`UPDATE tamper_recovery_jobs SET status='failed',error_code='stale',
                     updated_at=now(),finished_at=now() WHERE id=$1 AND status IN ('queued','building','ready')`, [row.id]);
      }
      return { v: 1, status: 'failed' };
    }
    if (row.build_status === 'failed' || row.build_status === 'cancelled') {
      await c.query(`UPDATE tamper_recovery_jobs SET status='failed',updated_at=now(),finished_at=now(),error_code='build_failed' WHERE id=$1 AND status IN ('queued','building','ready')`, [row.id]);
      return { v: 1, status: 'failed' };
    }
    if (row.build_status !== 'succeeded') {
      if (row.status === 'queued' && row.build_status === 'running') {
        await c.query(`UPDATE tamper_recovery_jobs SET status='building',updated_at=now() WHERE id=$1 AND status='queued'`, [row.id]);
      }
      return { v: 1, status: row.build_status === 'running' ? 'building' : 'queued' };
    }
    const artifact = (await c.query<{
      sha256: string; size_bytes: string; storage_key: string; filename: string;
    }>(
      `SELECT sha256,size_bytes,storage_key,filename FROM build_artifacts
       WHERE build_id=$1 AND kind='protected_jar' LIMIT 1`,
      [row.replacement_build_id],
    )).rows[0];
    if (!artifact) return { v: 1, status: 'building' };
    const signingKey = (await c.query<{ private_key_enc: string }>(
      `SELECT private_key_enc FROM signing_keys WHERE project_id=$1 AND key_id=$2`,
      [build.project_id, tokenKeyId(input.token)],
    )).rows[0];
    if (!signingKey) throw new AppError('license_invalid', 'Recovery signing key unavailable.');
    const now = Math.floor(Date.now() / 1000);
    const payload = Buffer.from(JSON.stringify({
      v: 1, jobId: row.id, sourceBuildId: build.id, replacementBuildId: row.replacement_build_id,
      projectId: build.project_id, installationFingerprint: installationId,
      requestNonce: row.request_nonce, expectedSourceDigest: row.observed_digest,
      sha256: artifact.sha256, sizeBytes: Number(artifact.size_bytes),
      issuedAt: now, expiresAt: now + 600, installBefore: now + 86400,
    }), 'utf8').toString('base64url');
    const signature = sign(null, Buffer.from(payload, 'ascii'),
      loadPrivateKey(decryptSecret(signingKey.private_key_enc))).toString('base64url');
    const url = await getStorage().presignDownload('artifacts', artifact.storage_key, artifact.filename);
    await c.query(`UPDATE tamper_recovery_jobs SET status='ready',updated_at=now() WHERE id=$1 AND status IN ('queued','building')`, [row.id]);
    return { v: 1, status: 'ready', envelope: `${payload}.${signature}`, url };
    });
  });

  app.post('/v1/license/recovery/installed', async (req) => {
    const input = Request.required({ jobId: true }).parse(req.body);
    const { build, installationId } = await authorize(input, 'installed');
    return withTransaction(async (c) => {
    await lockAuthorization(c, build, input, installationId);
    const updated = await c.query(
      `UPDATE tamper_recovery_jobs SET status='installed',updated_at=now(),finished_at=now()
       WHERE id=$1 AND source_build_id=$2 AND installation_fingerprint=$3 AND status='ready'`,
      [input.jobId, build.id, installationId],
    );
    if (!updated.rowCount && !(await c.query(`SELECT 1 FROM tamper_recovery_jobs
      WHERE id=$1 AND source_build_id=$2 AND installation_fingerprint=$3 AND status='installed'`,
    [input.jobId, build.id, installationId])).rowCount) {
      throw new AppError('conflict', 'Recovery job is not ready.');
    }
    return { ok: true };
    });
  });

  app.post('/v1/license/recovery/outcome', async (req) => {
    const input = Request.required({ jobId: true, outcome: true }).parse(req.body);
    const { build, installationId } = await authorize(input, 'outcome');
    return withTransaction(async (c) => {
    await lockAuthorization(c, build, input, installationId);
    const updated = await c.query(
      `UPDATE tamper_recovery_jobs
          SET status='failed',error_code=$4,updated_at=now(),finished_at=now()
        WHERE id=$1 AND source_build_id=$2 AND installation_fingerprint=$3 AND status='ready'`,
      [input.jobId, build.id, installationId, input.outcome],
    );
    if (!updated.rowCount) throw new AppError('conflict', 'Recovery job is not ready.');
    return { ok: true };
    });
  });
}

/** Serialize entitlement use with revocation, then recheck the mutable state.
 * Lock order is organization -> license -> activation -> installation -> job;
 * installation revocation takes the organization lock before changing its key.
 */
async function lockAuthorization(c: PoolClient, build: Authorized['build'], input: RecoveryRequest,
  installationId: string, allowEnrollment = false): Promise<void> {
  await c.query('SELECT id FROM organizations WHERE id=$1 FOR SHARE', [build.organization_id]);
  const license = (await c.query<{ status: string; expires_at: Date | null }>(
    'SELECT status,expires_at FROM licenses WHERE id=$1 AND project_id=$2 FOR SHARE',
    [build.license_id, build.project_id],
  )).rows[0];
  if (!license || license.status !== 'active' ||
      (license.expires_at && new Date(license.expires_at).getTime() <= Date.now())) {
    throw new AppError('license_invalid', 'Recovery is unavailable.');
  }
  const activation = (await c.query<{ status: string }>(
    'SELECT status FROM license_activations WHERE license_id=$1 AND device_id=$2 FOR SHARE',
    [build.license_id, input.serverFingerprint],
  )).rows[0];
  if (activation?.status === 'deactivated') throw new AppError('license_invalid', 'Installation is deactivated.');
  if (input.installationPublicKey) {
    const enrolled = (await c.query<{ status: string; public_key: string; server_fingerprint: string }>(
      `SELECT status,public_key,server_fingerprint FROM recovery_installations
       WHERE license_id=$1 AND installation_id=$2 FOR SHARE`, [build.license_id, installationId],
    )).rows[0];
    if ((!enrolled && !allowEnrollment) || (enrolled && (enrolled.status !== 'active' ||
        enrolled.public_key !== input.installationPublicKey || enrolled.server_fingerprint !== input.serverFingerprint))) {
      throw new AppError('license_invalid', 'Installation is not authorized.');
    }
  }
  // A lock wait must not extend the signed proof or entitlement's lifetime.
  // authorize() has already parsed and cryptographically verified this token.
  const expiresAt = JSON.parse(fromB64Url(input.token.slice(0, input.token.indexOf('.'))).toString('utf8')).exp as number | null;
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - input.timestamp) > 300 || (expiresAt !== null && expiresAt <= now) ||
      (license.expires_at && new Date(license.expires_at).getTime() <= Date.now())) {
    throw new AppError('license_invalid', 'Recovery request expired.');
  }
}

function tokenKeyId(token: string): string {
  return JSON.parse(fromB64Url(token.slice(0, token.indexOf('.'))).toString('utf8')).kid as string;
}
