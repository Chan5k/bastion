import { randomBytes, sign, timingSafeEqual } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { AppError, type LicenseClaims } from '@bastion/shared';
import { generateSigningKeyPair, loadPrivateKey, signLicenseToken } from '@bastion/licensing';
import { decryptSecret, encryptSecret, query, withTransaction } from '@bastion/database';
import { getStorage } from '@bastion/storage';
import { writeAudit } from '../lib/audit.js';

/**
 * Internal API surface consumed only by protection workers. Authenticated with
 * a shared bearer token (WORKER_API_TOKEN). Never exposed to browsers or CORS.
 *
 * This is the contract that keeps the worker independently replaceable: the
 * worker claims jobs, streams logs, and posts results — it does not touch the
 * customer-facing schema directly beyond this contract.
 */
export async function internalRoutes(app: FastifyInstance): Promise<void> {
  app.addHook('preHandler', async (req) => {
    const header = req.headers.authorization ?? '';
    const provided = header.startsWith('Bearer ') ? header.slice(7) : '';
    const expected = process.env.WORKER_API_TOKEN ?? 'dev-worker-token';
    const a = Buffer.from(provided);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      throw new AppError('unauthenticated', 'Worker authentication failed.');
    }
  });

  /** Atomically claim the oldest queued build for this worker. */
  app.post('/internal/builds/claim', async (req) => {
    const { workerId } = z.object({ workerId: z.string().min(1) }).parse(req.body);
    const claimed = await withTransaction(async (c) => {
      const leaseSeconds = Math.max(
        30,
        Math.min(3600, Number(process.env.BUILD_LEASE_SECONDS ?? 180)),
      );
      const maxAttempts = Math.max(1, Math.min(10, Number(process.env.BUILD_MAX_ATTEMPTS ?? 3)));
      // A build cannot be claimed until its upload has a verified digest.
      // Once that upload session has expired, the prerequisite can no longer
      // become valid; surface a failure instead of displaying "queued" forever.
      await c.query(
        `UPDATE builds b SET status='failed', error_code='upload_unverified',
                error_message='The input upload expired before its checksum was verified.',
                finished_at=now()
           FROM uploads u
          WHERE b.upload_id=u.id AND b.status='queued' AND u.expires_at < now()
            AND (u.status <> 'completed' OR u.sha256 IS NULL)`,
      );
      await c.query(
        `UPDATE builds SET status='failed', error_code='worker_attempts_exhausted',
                error_message='Build exceeded the maximum number of worker attempts.', finished_at=now(), lease_token=NULL
           WHERE status='running' AND heartbeat_at < now() - ($1 * interval '1 second')
             AND attempt_count >= $2`,
        [leaseSeconds, maxAttempts],
      );
      await c.query(
        `UPDATE builds SET status='queued', stage='preparing', worker_id=NULL,
                claimed_at=NULL, heartbeat_at=NULL, lease_token=NULL
           WHERE status='running' AND heartbeat_at < now() - ($1 * interval '1 second')
             AND attempt_count < $2`,
        [leaseSeconds, maxAttempts],
      );
      const next = (
        await c.query(
          `SELECT b.id FROM builds b
             JOIN uploads u ON u.id=b.upload_id
            WHERE b.status='queued' AND u.status='completed' AND u.sha256 IS NOT NULL
             ORDER BY b.created_at ASC FOR UPDATE OF b SKIP LOCKED LIMIT 1`,
        )
      ).rows[0];
      if (!next) return null;
      const { rows } = await c.query(
        `UPDATE builds SET status='running', stage='analyzing', worker_id=$1,
                claimed_at=now(), started_at=COALESCE(started_at,now()), heartbeat_at=now(),
                lease_token=gen_random_uuid(), attempt_count=attempt_count+1
          WHERE id=$2 RETURNING *`,
        [workerId, next.id],
      );
      // A crashed attempt may have registered only part of its output. A new
      // attempt must publish a complete, validated set of its own artifacts.
      await c.query('DELETE FROM build_artifacts WHERE build_id=$1', [next.id]);
      return rows[0];
    });
    if (!claimed) return { build: null };

    // Provide the worker a signed download URL for the encrypted input.
    const upload = (await query(`SELECT * FROM uploads WHERE id=$1`, [claimed.upload_id])).rows[0];
    const inputUrl = upload
      ? await getStorage().presignDownload('uploads', claimed.trusted_original_key ?? upload.storage_key, upload.filename, 'internal')
      : null;

    // Resolve licensing configuration if enabled for this build/project
    let licensing: {
      enabled: boolean;
      licenseId: string;
      licenseKey: string;
      keyId: string;
      publicKeyRaw: string;
      token: string;
      validationUrl: string;
    } | null = null;

    let license = null;
    if (claimed.license_id) {
      license = (await query(`SELECT * FROM licenses WHERE id=$1`, [claimed.license_id])).rows[0];
    } else {
      const proj = (
        await query<{ licensing_enabled: boolean }>(
          `SELECT licensing_enabled FROM projects WHERE id=$1`,
          [claimed.project_id],
        )
      ).rows[0];
      if (proj?.licensing_enabled) {
        license = (
          await query(
            `SELECT * FROM licenses WHERE project_id=$1 AND status='active' ORDER BY created_at DESC LIMIT 1`,
            [claimed.project_id],
          )
        ).rows[0];
      }
    }

    if (license) {
      let key = (
        await query<{ key_id: string; public_key_raw: string; private_key_enc: string }>(
          `SELECT key_id, public_key_raw, private_key_enc FROM signing_keys WHERE project_id=$1 AND active=true ORDER BY created_at DESC LIMIT 1`,
          [claimed.project_id],
        )
      ).rows[0];

      if (!key) {
        const kp = generateSigningKeyPair();
        const enc = encryptSecret(kp.privateKeyPem);
        await query(
          `INSERT INTO signing_keys(organization_id, project_id, key_id, algorithm, public_key_pem, public_key_raw, private_key_enc, active)
           VALUES ($1, $2, $3, 'ed25519', $4, $5, $6, true)`,
          [
            claimed.organization_id,
            claimed.project_id,
            kp.keyId,
            kp.publicKeyPem,
            kp.publicKeyRaw,
            enc,
          ],
        );
        key = { key_id: kp.keyId, public_key_raw: kp.publicKeyRaw, private_key_enc: enc };
      }

      const now = Math.floor(Date.now() / 1000);
      const claims: LicenseClaims = {
        v: 1,
        lid: license.id,
        kid: key.key_id,
        pid: claimed.project_id,
        prd: license.product,
        bid: claimed.id,
        typ: license.type,
        tier: license.tier,
        iat: now,
        exp: license.expires_at ? Math.floor(new Date(license.expires_at).getTime() / 1000) : null,
        did: null,
        ver: license.allowed_versions ?? undefined,
        bnd: license.server_binding ?? [],
        grc: license.grace_period_seconds ?? 259200,
        nonce: null,
        feat: license.features ?? {},
      };

      let token: string;
      try {
        const privKeyObj = loadPrivateKey(decryptSecret(key.private_key_enc));
        token = signLicenseToken(claims, privKeyObj);
      } catch {
        // A historical or corrupt signing key must not strand a claimed build
        // in running, or repeatedly make the oldest job block the entire queue.
        const message =
          'The project signing key cannot be opened with the configured encryption key.';
        await withTransaction(async (c) => {
          const failed = await c.query(
            `UPDATE builds SET status='failed', error_code='license_key_unavailable',
                    error_message=$3, finished_at=now(), lease_token=NULL
               WHERE id=$1 AND status='running' AND lease_token=$2 RETURNING id`,
            [claimed.id, claimed.lease_token, message],
          );
          if (failed.rowCount) {
            await c.query(
              `INSERT INTO build_logs(build_id,stage,level,message) VALUES ($1,'preparing','error',$2)`,
              [claimed.id, message],
            );
          }
        });
        return { build: null };
      }
      licensing = {
        enabled: true,
        licenseId: license.id,
        licenseKey: license.license_key,
        keyId: key.key_id,
        publicKeyRaw: key.public_key_raw,
        token,
        validationUrl: process.env.PUBLIC_API_URL ?? 'http://localhost:4000',
      };
    }

    return {
      build: claimed,
      leaseToken: claimed.lease_token,
      input: upload
        ? { url: inputUrl, kind: upload.kind, filename: upload.filename, sha256: upload.sha256 }
        : null,
      licensing,
    };
  });

  app.post('/internal/builds/:id/heartbeat', async (req) => {
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { stage, leaseToken } = z
      .object({ stage: z.string().optional(), leaseToken: z.string().uuid() })
      .parse(req.body ?? {});
    const updateRes = await query(
      `UPDATE builds SET heartbeat_at=now(), stage=COALESCE($2,stage)
        WHERE id=$1 AND status='running' AND lease_token=$3 RETURNING id`,
      [id, stage ?? null, leaseToken],
    );
    if (updateRes.rowCount === 0) {
      const check = await query(`SELECT status FROM builds WHERE id=$1`, [id]);
      if (check.rows[0]?.status === 'cancelled') {
        return { ok: true, cancelled: true };
      }
      throw new AppError('conflict', 'Worker lease is no longer active for this build.');
    }
    return { ok: true, cancelled: false };
  });

  /** Issue one server-held decryption key for a licensed, leased build. */
  app.post('/internal/builds/:id/wholejar-key', async (req) => {
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { leaseToken } = z.object({ leaseToken: z.string().uuid() }).parse(req.body);
    const build = (await query<{ license_id: string | null }>(
      `SELECT license_id FROM builds WHERE id=$1 AND status='running' AND lease_token=$2`,
      [id, leaseToken],
    )).rows[0];
    if (!build?.license_id) throw new AppError('conflict', 'Licensed worker lease is required.');
    const candidate = randomBytes(32);
    await query(
      `INSERT INTO wholejar_remote_keys(build_id,license_id,key_enc) VALUES ($1,$2,$3)
       ON CONFLICT (build_id) DO NOTHING`,
      [id, build.license_id, encryptSecret(candidate.toString('base64'))],
    );
    const stored = (await query<{ key_enc: string }>(
      `SELECT key_enc FROM wholejar_remote_keys WHERE build_id=$1 AND license_id=$2`,
      [id, build.license_id],
    )).rows[0];
    if (!stored) throw new AppError('internal_error', 'Loader key could not be stored.');
    return { keyBase64: decryptSecret(stored.key_enc) };
  });

  /** Sign a completed integrity-manifest payload without exposing project keys. */
  app.post('/internal/builds/:id/sign-integrity', { bodyLimit: 8 * 1024 * 1024 }, async (req) => {
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const body = z
      .object({
        leaseToken: z.string().uuid(),
        keyId: z.string().min(1).max(200),
        payload: z
          .string()
          .regex(/^[A-Za-z0-9_-]+$/)
          .max(7 * 1024 * 1024),
      })
      .parse(req.body);
    const key = (
      await query<{ private_key_enc: string }>(
        `SELECT k.private_key_enc
           FROM builds b
           JOIN signing_keys k ON k.project_id=b.project_id AND k.key_id=$3
          WHERE b.id=$1 AND b.status='running' AND b.lease_token=$2`,
        [id, body.leaseToken, body.keyId],
      )
    ).rows[0];
    if (!key) throw new AppError('conflict', 'Worker lease or signing key is no longer valid.');
    const privateKey = loadPrivateKey(decryptSecret(key.private_key_enc));
    const signature = sign(null, Buffer.from(body.payload, 'ascii'), privateKey).toString(
      'base64url',
    );
    return { signature };
  });

  app.post('/internal/builds/:id/logs', async (req) => {
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { lines, leaseToken } = z
      .object({
        leaseToken: z.string().uuid(),
        lines: z.array(
          z.object({
            stage: z.string(),
            level: z.enum(['debug', 'info', 'warn', 'error']),
            message: z.string(),
          }),
        ),
      })
      .parse(req.body);
    const ownsAttempt = await query(
      `SELECT 1 FROM builds WHERE id=$1 AND status='running' AND lease_token=$2`,
      [id, leaseToken],
    );
    if (!ownsAttempt.rowCount) throw new AppError('conflict', 'Worker lease is no longer active.');
    for (const line of lines) {
      await query(`INSERT INTO build_logs(build_id,stage,level,message) VALUES ($1,$2,$3,$4)`, [
        id,
        line.stage,
        line.level,
        line.message,
      ]);
    }
    return { ok: true };
  });

  /** Register a produced artifact (worker has already uploaded it to storage). */
  app.post('/internal/builds/:id/artifacts', async (req) => {
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const a = z
      .object({
        leaseToken: z.string().uuid(),
        kind: z.enum([
          'protected_apk',
          'protected_aab',
          'protected_jar',
          'mapping',
          'report',
          'security_report',
          'metadata',
          'seeds',
        ]),
        filename: z.string(),
        sizeBytes: z.number().int().nonnegative(),
        sha256: z.string().regex(/^[a-f0-9]{64}$/),
        storageKey: z.string(),
        sensitive: z.boolean().default(false),
      })
      .parse(req.body);
    return withTransaction(async (c) => {
    const org = (
      await c.query(
        `SELECT organization_id FROM builds WHERE id=$1 AND status='running' AND lease_token=$2 FOR UPDATE`,
        [id, a.leaseToken],
      )
    ).rows[0];
    if (!org) throw new AppError('not_found', 'Build not found.');
    const requiredPrefix = `org/${org.organization_id}/builds/${id}/attempts/${a.leaseToken}/`;
    const suffix = a.storageKey.slice(requiredPrefix.length);
    if (!a.storageKey.startsWith(requiredPrefix) || !suffix || /[\\/]/.test(suffix) || suffix === '.' || suffix === '..') {
      throw new AppError(
        'forbidden',
        'Artifact storage key is outside the claimed build namespace.',
      );
    }
    await c.query(
      `INSERT INTO build_artifacts(build_id,organization_id,kind,filename,size_bytes,sha256,storage_key,sensitive)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
       ON CONFLICT (build_id,kind,filename) DO UPDATE SET
         size_bytes=EXCLUDED.size_bytes,
         sha256=EXCLUDED.sha256,
         storage_key=EXCLUDED.storage_key,
         sensitive=EXCLUDED.sensitive`,
      [
        id,
        org.organization_id,
        a.kind,
        a.filename,
        a.sizeBytes,
        a.sha256,
        a.storageKey,
        a.sensitive,
      ],
    );
    return { ok: true };
    });
  });

  // The completion payload carries the full protection + security reports, which
  // can legitimately be several MB for large plugins. This is a trusted worker→API
  // call, so allow a generous body (well above the global 5 MiB default).
  app.post('/internal/builds/:id/complete', { bodyLimit: 48 * 1024 * 1024 }, async (req) => {
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const body = z
      .object({
        leaseToken: z.string().uuid(),
        status: z.enum(['succeeded', 'failed']),
        report: z.unknown().optional(),
        securityReport: z.unknown().nullish(),
        version: z.string().nullish(),
        durationMs: z.number().int().optional(),
        error: z.object({ code: z.string(), message: z.string() }).optional(),
      })
      .parse(req.body);

    return withTransaction(async (c) => {
      const toolchain = z.object({ toolVersions: z.object({ mode: z.enum(['r8-direct', 'gradle-r8']) }) });
      const realResult = body.status === 'failed' || toolchain.safeParse(body.report).success;
      const { rows: [build] } = await c.query(
        `UPDATE builds SET status=$1, stage=$2, report=$3, security_report=$4, version=$5, duration_ms=$6,
              error_code=$7, error_message=$8, finished_at=now()
        WHERE id=$9 AND status='running' AND lease_token=$10 AND (NOT requires_real_toolchain OR $11)
        RETURNING organization_id, project_id, build_number, created_by`,
        [
          body.status,
          body.status === 'succeeded' ? 'complete' : 'protecting',
          body.report ? JSON.stringify(body.report) : null,
          body.securityReport ? JSON.stringify(body.securityReport) : null,
          body.version ?? null,
          body.durationMs ?? null,
          body.error?.code ?? null,
          body.error?.message ?? null,
          id,
          body.leaseToken,
          realResult,
        ],
      );
      if (!build) {
        const alreadyCompleted = await c.query(
          `SELECT 1 FROM builds WHERE id=$1 AND status=$2 AND lease_token=$3`,
          [id, body.status, body.leaseToken],
        );
        if (alreadyCompleted.rowCount) return { ok: true, idempotent: true };
        throw new AppError('conflict', 'Worker lease is no longer active for this build.');
      }

      if (body.durationMs) {
        const period = new Date();
        period.setUTCDate(1);
        await c.query(
          `INSERT INTO usage_records(organization_id,metric,quantity,period)
           VALUES ($1,'build_minutes',$2,$3)`,
          [build.organization_id, body.durationMs / 60_000, period.toISOString().slice(0, 10)],
        );
      }
      await writeAudit(
        { organizationId: build.organization_id, userId: build.created_by, actorLabel: 'build-worker' },
        body.status === 'succeeded' ? 'build.succeeded' : 'build.failed',
        `build #${build.build_number} ${body.status}`,
        { type: 'build', id },
        undefined,
        c.query.bind(c),
      );
      return { ok: true };
    });
  });
}
