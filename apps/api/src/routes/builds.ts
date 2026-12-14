import type { FastifyReply, FastifyRequest } from 'fastify';
import type { RouteRegistrar } from '../lib/route-registrar.js';
import { createHash, randomBytes } from 'node:crypto';
import { z } from 'zod';
import {
  AppError,
  BuildRequest,
  clampConfigToPlan,
  notFound,
  ProtectionConfig,
  renderBuildReportHtml,
  recoveryLocalHttpAllowed,
  recoveryTransportAllowed,
  SENSITIVE_ARTIFACTS,
  type Plan,
  type ProtectionReport,
  type SecurityReport,
} from '@bastion/shared';
import { query, withTransaction } from '@bastion/database';
import { getStorage } from '@bastion/storage';
import {
  assertUserCapability,
  loadProject,
  projectScopeId,
  requirePermission,
} from '../lib/context.js';
import { loadPlanOverrides } from '../lib/plan.js';
import { audit, writeAudit } from '../lib/audit.js';
import { assertInlineProtectionRules, CustomerBuildRequest } from '../lib/protection-rules.js';

type BuildSubmission = Omit<z.infer<typeof CustomerBuildRequest>, 'config'> & { config?: unknown };
const retryableErrors = new Set(['toolchain_unavailable', 'worker_attempts_exhausted']);

function realBuildFilter(req: FastifyRequest) {
  return req.routeOptions.config.customerApi
    ? "AND (report->'toolVersions'->>'mode') IS DISTINCT FROM 'simulation'"
    : '';
}

function buildResponse(row: Record<string, any>, customerApi: boolean | undefined) {
  const {
    lease_token, build_seed, trusted_original_key, idempotency_key, request_hash, requires_real_toolchain, ...build
  } = row;
  if (customerApi) {
    delete build.worker_id;
    delete build.heartbeat_at;
    delete build.claimed_at;
    delete build.error_message;
    build.report = customerReport(build.report);
  }
  return build;
}

function customerReport(report: ProtectionReport | null | undefined) {
  if (!report?.licensing) return report;
  const { licenseKey, ...licensing } = report.licensing;
  return { ...report, licensing };
}

export async function buildRoutes(app: RouteRegistrar): Promise<void> {
  app.get('/builds', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'build:read');
    const q = z
      .object({
        projectId: z.string().uuid().optional(),
        limit: z.coerce.number().int().min(1).max(100).default(50),
        offset: z.coerce.number().int().min(0).max(100_000).default(0),
      })
      .parse(req.query);
    const { rows } = await query(
      `SELECT id, project_id, build_number, status, stage, env, output_format, version,
              error_code, duration_ms, created_at, finished_at,
              (security_report->'score'->>'value')::int AS score,
              (security_report->'score'->>'band') AS score_band,
              (SELECT kind FROM build_artifacts a
                 WHERE a.build_id = builds.id
                   AND a.kind IN ('protected_jar','protected_aab','protected_apk')
                 ORDER BY a.created_at LIMIT 1) AS artifact_kind
         FROM builds WHERE organization_id=$1 AND ($2::uuid IS NULL OR project_id=$2)
          AND ($3::uuid IS NULL OR project_id=$3) ${realBuildFilter(req)}
        ORDER BY created_at DESC,id DESC LIMIT $4 OFFSET $5`,
      [ctx.organizationId, projectScopeId(ctx), q.projectId ?? null, q.limit, q.offset],
    );
    return { builds: rows };
  });

  const submit = async (
    req: FastifyRequest, reply: FastifyReply, id: string, input: BuildSubmission, retryOf?: string,
  ) => {
    const ctx = req.auth!;
    const customerApi = req.routeOptions.config.customerApi;
    requirePermission(ctx, 'build:start');
    await assertUserCapability(ctx, 'builds');
    const project = await loadProject(ctx, id);
    if (!project) throw notFound('Project');
    const invalidBuild = customerApi ? 'validation_failed' : 'build_failed';
    const idempotencyKey = customerApi && !retryOf
      ? z.string().uuid().optional().parse(req.headers['idempotency-key'])
      : undefined;
    const requestHash = idempotencyKey
      ? createHash('sha256').update(JSON.stringify(input)).digest('hex')
      : null;
    const replay = (row: Record<string, any>) => {
      if (row.request_hash !== requestHash) {
        throw new AppError('conflict', 'Idempotency key was already used for a different build request.');
      }
      return reply.status(200).send({ build: buildResponse(row, customerApi) });
    };
    if (idempotencyKey) {
      const { rows: [existing] } = await query(
        'SELECT * FROM builds WHERE organization_id=$1 AND project_id=$2 AND idempotency_key=$3',
        [ctx.organizationId, id, idempotencyKey],
      );
      if (existing) return replay(existing);
    }
    if (retryOf) {
      const { rows: [existing] } = await query(
        'SELECT * FROM builds WHERE organization_id=$1 AND project_id=$2 AND retry_of=$3',
        [ctx.organizationId, id, retryOf],
      );
      if (existing) return replay(existing);
    }
    if (project.deleted_at) throw notFound('Project');
    if (project.archived_at) {
      throw new AppError('conflict', 'This project is archived.', {
        suggestion: 'Restore the project before starting a new build.',
      });
    }

    // Resolve upload + profile, both org-scoped.
    const upload = (
      await query(`SELECT * FROM uploads WHERE id=$1 AND organization_id=$2 AND project_id=$3`, [
        input.uploadId,
        ctx.organizationId,
        id,
      ])
    ).rows[0];
    if (!upload) throw notFound('Upload');
    if (upload.status !== 'completed') {
      throw new AppError(invalidBuild, 'Upload is not ready for building.', {
        suggestion:
          'Wait for the upload to finish and analysis to complete before starting a build.',
      });
    }
    if (upload.kind === 'apk' || upload.kind === 'aab') {
      throw new AppError(
        'unsupported_artifact',
        `Precompiled ${String(upload.kind).toUpperCase()} rewriting is not supported safely.`,
        { suggestion: 'Upload a Gradle source project ZIP, JVM JAR, or AAR instead.' },
      );
    }

    let rawConfig = input.config;
    if (input.protectionProfileId) {
      const { rows: [profile] } = await query(
        `SELECT config FROM protection_profiles WHERE id=$1 AND organization_id=$2 AND project_id=$3`,
        [input.protectionProfileId, ctx.organizationId, id],
      );
      if (!profile) throw notFound('Protection profile');
      rawConfig = profile.config;
    }

    let selectedLicense: { status: string; expires_at: string | null } | null = null;
    if (input.licenseId) {
      const license = await query<{ status: string; expires_at: string | null }>(
        `SELECT status,expires_at FROM licenses WHERE id=$1 AND organization_id=$2 AND project_id=$3`,
        [input.licenseId, ctx.organizationId, id],
      );
      if (!license.rowCount) throw notFound('License');
      selectedLicense = license.rows[0] ?? null;
    }

    let config = ProtectionConfig.parse(rawConfig);
    if (!ctx.isPlatformAdmin) assertInlineProtectionRules(config);
    // Clamp the effective build config to the organization's PLAN. Whatever a
    // profile stores, a build can never exceed the plan's protection entitlements
    // (free = string protection only). This is the authoritative enforcement.
    // Platform admins (Bastion staff) are god-mode: they build exactly what the
    // profile stores, matching the profile editor which lets them set any toggle.
    const plan = ((
      await query<{ plan: Plan }>(`SELECT plan FROM organizations WHERE id = $1`, [
        ctx.organizationId,
      ])
    ).rows[0]?.plan ?? 'free') as Plan;
    if (!ctx.isPlatformAdmin) {
      config = clampConfigToPlan(config, plan, await loadPlanOverrides());
    }
    if (input.skipLoadTest !== undefined) {
      config.minecraft = {
        ...config.minecraft,
        loadTest: !input.skipLoadTest,
      };
    }
    if (config.target === 'minecraft' && config.minecraft.renameEntryClasses && !config.minecraft.loadTest) {
      throw new AppError(invalidBuild, 'Entry-class renaming requires a server load test.', {
        suggestion: 'Leave the server load test enabled, or disable entry-class renaming in the profile.',
      });
    }
    if (config.wholeJarEncryption.enabled &&
        (!selectedLicense || selectedLicense.status !== 'active' ||
          (selectedLicense.expires_at &&
            new Date(selectedLicense.expires_at).getTime() <= Date.now()))) {
      throw new AppError(invalidBuild,
        'Whole-jar protection requires a linked active license for online key release.');
    }

    let trustedOriginalKey: string | null = null;
    let buildSeed: string | null = null;
    if (config.integrity.autoRecovery.enabled) {
      if (!recoveryTransportAllowed(process.env.PUBLIC_API_URL ?? 'http://localhost:4000',
        recoveryLocalHttpAllowed(process.env))) {
        throw new AppError(invalidBuild, 'Auto-recovery requires a securely configured HTTPS API endpoint.');
      }
      if (process.env.BASTION_AUTO_RECOVERY_EXPERIMENTAL !== '1') {
        throw new AppError(invalidBuild,
          'Auto-recovery is not enabled on this Bastion deployment.');
      }
      if (config.target !== 'minecraft' || upload.kind !== 'jar' ||
          !config.integrity.signatureVerification || !config.integrity.tamperDetection ||
          !input.licenseId || !selectedLicense || selectedLicense.status !== 'active') {
        throw new AppError(invalidBuild,
          'Auto-recovery requires a licensed Minecraft JAR with signed integrity enabled.');
      }
      if (!config.minecraft.loadTest) {
        throw new AppError(invalidBuild, 'Auto-recovery requires a Paper server load test.');
      }
      // Recovery always refuses to run modified code; keep other policies intact
      // for profiles that do not enable this capability.
      config.integrity.onTamper = 'disable_licensing';
      const storage = getStorage();
      const bytes = await storage.getObject('uploads', upload.storage_key, Number(upload.size_bytes));
      const digest = createHash('sha256').update(bytes).digest('hex');
      if (digest !== upload.sha256 || bytes.length !== Number(upload.size_bytes)) {
        throw new AppError('build_failed', 'The original upload changed after verification.');
      }
      trustedOriginalKey = `org/${ctx.organizationId}/project/${id}/originals/${upload.id}/${digest}.jar`;
      await storage.putObject('uploads', trustedOriginalKey, bytes, 'application/java-archive');
      buildSeed = randomBytes(24).toString('hex');
    }

    const { build, reused } = await withTransaction(async (c) => {
      // Monotonic build number per project. Serialize concurrent starts by
      // locking the project row itself — `FOR UPDATE` cannot be combined with
      // an aggregate, so the lock and the max() are two separate statements.
      const { rows: [currentProject] } = await c.query(
        `SELECT archived_at,deleted_at FROM projects WHERE id=$1 AND organization_id=$2 FOR UPDATE`,
        [id, ctx.organizationId],
      );
      if (!currentProject || currentProject.deleted_at) throw notFound('Project');
      if (idempotencyKey) {
        const { rows: [existing] } = await c.query(
          'SELECT * FROM builds WHERE organization_id=$1 AND project_id=$2 AND idempotency_key=$3',
          [ctx.organizationId, id, idempotencyKey],
        );
        if (existing) return { build: existing, reused: true };
      }
      if (retryOf) {
        if (!(await c.query('SELECT id FROM builds WHERE id=$1 FOR KEY SHARE', [retryOf])).rowCount) {
          throw notFound('Original build');
        }
        const { rows: [existing] } = await c.query(
          'SELECT * FROM builds WHERE organization_id=$1 AND project_id=$2 AND retry_of=$3',
          [ctx.organizationId, id, retryOf],
        );
        if (existing) return { build: existing, reused: true };
      }
      if (currentProject.archived_at) throw new AppError('conflict', 'This project is archived.');
      const next = Number(
        (
          await c.query(
            `SELECT COALESCE(max(build_number),0)+1 AS n FROM builds WHERE project_id=$1`,
            [id],
          )
        ).rows[0].n,
      );
      const build = (
        await c.query(
          `INSERT INTO builds(organization_id,project_id,build_number,upload_id,profile_id,license_id,config_snapshot,env,output_format,status,stage,created_by,trusted_original_key,build_seed,idempotency_key,request_hash,requires_real_toolchain,retry_of)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'queued','preparing',$10,$11,$12,$13,$14,$15,$16) RETURNING *`,
          [
            ctx.organizationId,
            id,
            next,
            input.uploadId,
            input.protectionProfileId ?? null,
            input.licenseId ?? null,
            JSON.stringify(config),
            input.profileEnv,
            input.outputFormat,
            ctx.userId,
            trustedOriginalKey,
            buildSeed,
            idempotencyKey ?? null,
            requestHash,
            customerApi === true,
            retryOf ?? null,
          ],
        )
      ).rows[0];
      await c.query(
        `INSERT INTO build_logs(build_id,stage,level,message) VALUES ($1,'preparing','info',$2)`,
        [build.id, `Build #${build.build_number} queued.`],
      );
      await writeAudit(ctx, 'build.started', `started build #${build.build_number}`, {
        type: 'build',
        id: build.id,
      }, retryOf ? { retryOf } : undefined, c.query.bind(c));
      return { build, reused: false };
    });
    if (reused) return replay(build);
    return reply.status(201).send({ build: buildResponse(build, customerApi) });
  };

  app.post('/projects/:id/builds', async (req, reply) => {
    requirePermission(req.auth!, 'build:start');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const input = (req.routeOptions.config.customerApi ? CustomerBuildRequest : BuildRequest).parse(req.body);
    return submit(req, reply, id, input);
  });

  app.post('/builds/:id/retry', async (req, reply) => {
    if (!req.routeOptions.config.customerApi) throw notFound('Endpoint');
    const ctx = req.auth!;
    requirePermission(ctx, 'build:start');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { rows: [original] } = await query(
      `SELECT project_id,status,error_code,upload_id,license_id,env,output_format,config_snapshot,recovery_of
        FROM builds WHERE id=$1 AND organization_id=$2 AND ($3::uuid IS NULL OR project_id=$3)`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!original) throw notFound('Build');
    if (original.status !== 'failed' || !retryableErrors.has(original.error_code) || original.recovery_of ||
        !original.upload_id || ProtectionConfig.parse(original.config_snapshot).integrity.autoRecovery.enabled) {
      throw new AppError('conflict', 'This build cannot be retried automatically.');
    }
    const input = CustomerBuildRequest.parse({
      uploadId: original.upload_id,
      licenseId: original.license_id ?? undefined,
      profileEnv: original.env,
      outputFormat: original.output_format,
      config: original.config_snapshot,
    });
    return submit(req, reply, original.project_id, input, id);
  });

  app.get('/builds/:id', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'build:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { rows } = await query(
      `SELECT * FROM builds WHERE id=$1 AND organization_id=$2
        AND ($3::uuid IS NULL OR project_id=$3) ${realBuildFilter(req)}`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!rows[0]) throw notFound('Build');
    const artifacts = await query(
      `SELECT id, kind, filename, size_bytes, sha256, sensitive, created_at
         FROM build_artifacts WHERE build_id=$1 AND organization_id=$2
          AND ($3::boolean IS FALSE OR $4='succeeded') ORDER BY created_at,id`,
      [id, ctx.organizationId, req.routeOptions.config.customerApi === true, rows[0].status],
    );
    return { build: buildResponse(rows[0], req.routeOptions.config.customerApi), artifacts: artifacts.rows };
  });

  app.get('/builds/:id/recovery', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'build:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const build = (await query<{ config_snapshot: unknown; recovery_of: string | null }>(
      `SELECT config_snapshot,recovery_of FROM builds
       WHERE id=$1 AND organization_id=$2 AND ($3::uuid IS NULL OR project_id=$3)`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    )).rows[0];
    if (!build) throw notFound('Build');
    const enabled = ProtectionConfig.parse(build.config_snapshot).integrity.autoRecovery.enabled;
    const events = (await query<{
      id: string; status: string; replacement_build_id: string | null;
      replacement_build_number: number | null; replacement_status: string | null;
      created_at: Date; updated_at: Date; finished_at: Date | null;
      installation_fingerprint: string; error_code: string | null;
    }>(
      `SELECT j.id,j.status,j.replacement_build_id,b.build_number AS replacement_build_number,
              b.status AS replacement_status,j.created_at,j.updated_at,j.finished_at,
              j.installation_fingerprint,j.error_code
         FROM tamper_recovery_jobs j
         LEFT JOIN builds b ON b.id=j.replacement_build_id
        WHERE j.source_build_id=$1 ORDER BY j.created_at DESC LIMIT 20`,
      [id],
    )).rows.map((event) => ({
      ...event,
      installation_fingerprint: event.installation_fingerprint.slice(0, 12),
      duration_ms: event.finished_at
        ? new Date(event.finished_at).getTime() - new Date(event.created_at).getTime()
        : null,
    }));
    return { enabled, recoveryOf: build.recovery_of, events };
  });

  app.get('/builds/:id/logs', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'build:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const after = z.object({ after: z.string().regex(/^\d{1,18}$/).default('0') }).parse(req.query).after;
    // Ownership check before returning logs.
    const owns = await query(
      `SELECT 1 FROM builds WHERE id=$1 AND organization_id=$2 AND ($3::uuid IS NULL OR project_id=$3)`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!owns.rowCount) throw notFound('Build');
    const { rows } = await query(
      `SELECT id, ts, stage, level, message FROM build_logs
        WHERE build_id=$1 AND id > $2 ORDER BY id ASC LIMIT 1000`,
      [id, after],
    );
    if (req.routeOptions.config.customerApi) {
      for (const row of rows) row.message = redactLog(row.message);
    }
    return { logs: rows, cursor: rows.at(-1)?.id ?? (req.routeOptions.config.customerApi ? after : Number(after)) };
  });

  app.post('/builds/:id/cancel', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'build:start');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { rows } = await query(
      `UPDATE builds SET status='cancelled', finished_at=now()
        WHERE id=$1 AND organization_id=$2 AND ($3::uuid IS NULL OR project_id=$3)
          AND status IN ('queued','running') RETURNING build_number`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!rows[0]) throw notFound('Cancellable build');
    await audit(ctx, 'build.cancelled', `cancelled build #${rows[0].build_number}`, {
      type: 'build',
      id,
    });
    return { ok: true };
  });

  /**
   * Delete a build permanently, including its artifacts, logs and stored
   * objects. Running/queued builds must be cancelled first (we don't yank an
   * artifact out from under the worker). Storage cleanup is best-effort: if an
   * object fails to delete we still remove the metadata but log the orphan, so
   * project data is never left in a half-deleted state (see §47).
   */
  app.delete('/builds/:id', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'build:start');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { rows } = await query(
      `SELECT id, build_number, status FROM builds
        WHERE id=$1 AND organization_id=$2 AND ($3::uuid IS NULL OR project_id=$3)`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    const build = rows[0];
    if (!build) throw notFound('Build');
    if (build.status === 'queued' || build.status === 'running') {
      throw new AppError('conflict', 'Cancel the build before deleting it.', {
        suggestion: 'Cancel the running build first, then delete it.',
      });
    }

    // Remove stored objects before dropping the rows (FKs cascade logs/artifacts).
    const artifacts = await query<{ storage_key: string }>(
      `SELECT storage_key FROM build_artifacts WHERE build_id=$1`,
      [id],
    );
    const storage = getStorage();
    const orphaned: string[] = [];
    for (const a of artifacts.rows) {
      await storage.delete('artifacts', a.storage_key).catch(() => orphaned.push(a.storage_key));
    }

    await query(`DELETE FROM builds WHERE id=$1 AND organization_id=$2`, [id, ctx.organizationId]);
    await audit(
      ctx,
      'build.deleted',
      `deleted build #${build.build_number}`,
      { type: 'build', id },
      orphaned.length ? { orphanedObjects: orphaned } : undefined,
    );
    return { ok: true, orphanedObjects: orphaned.length };
  });

  /** Signed download for a specific artifact. Sensitive artifacts are audited. */
  app.get('/builds/:id/artifacts/:artifactId/download', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'build:read');
    const { id, artifactId } = z
      .object({ id: z.string().uuid(), artifactId: z.string().uuid() })
      .parse(req.params);
    const { rows } = await query(
      `SELECT a.* FROM build_artifacts a
         JOIN builds b ON b.id = a.build_id
        WHERE a.id=$1 AND a.build_id=$2 AND b.organization_id=$3 AND a.organization_id=b.organization_id
          AND ($4::uuid IS NULL OR b.project_id=$4) AND ($5::boolean IS FALSE OR b.status='succeeded')
          ${realBuildFilter(req)}`,
      [artifactId, id, ctx.organizationId, projectScopeId(ctx), req.routeOptions.config.customerApi === true],
    );
    const artifact = rows[0];
    if (!artifact) throw notFound('Artifact');
    if (req.routeOptions.config.customerApi && artifact.kind === 'report') {
      // Older raw report artifacts can contain an issued license credential.
      requirePermission(ctx, 'license:read');
    }
    const url = await getStorage().presignDownload(
      'artifacts',
      artifact.storage_key,
      artifact.filename,
    );
    if (SENSITIVE_ARTIFACTS.has(artifact.kind) || req.routeOptions.config.customerApi) {
      await audit(
        ctx,
        'artifact.downloaded',
        `downloaded sensitive artifact ${artifact.filename}`,
        {
          type: 'artifact',
          id: artifactId,
        },
      );
    }
    return { url, filename: artifact.filename, sensitive: artifact.sensitive };
  });

  app.get('/builds/:id/report', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'build:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { rows } = await query(
      `SELECT report FROM builds WHERE id=$1 AND organization_id=$2
        AND ($3::uuid IS NULL OR project_id=$3) ${realBuildFilter(req)}`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!rows[0]) throw notFound('Build');
    return { report: req.routeOptions.config.customerApi ? customerReport(rows[0].report) : rows[0].report };
  });

  // Standalone, openable HTML protection report — one page per build, rendered on
  // demand from the stored report + security report. Returns text/html so the
  // link opens directly in a browser tab.
  app.get('/builds/:id/report/html', async (req, reply) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'build:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { rows } = await query<{
      report: ProtectionReport | null;
      security_report: SecurityReport | null;
    }>(
      `SELECT report, security_report FROM builds
        WHERE id=$1 AND organization_id=$2 AND ($3::uuid IS NULL OR project_id=$3) ${realBuildFilter(req)}`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!rows[0]) throw notFound('Build');
    const report = rows[0].report;
    reply.header('content-type', 'text/html; charset=utf-8');
    if (!report) {
      reply.code(202);
      return '<!doctype html><meta charset="utf-8"><title>Report pending</title><body style="font-family:system-ui;padding:40px;color:#555">The protection report is generated when the build completes. Check back once this build has finished.</body>';
    }
    return renderBuildReportHtml({
      report: req.routeOptions.config.customerApi ? customerReport(report)! : report,
      security: rows[0].security_report ?? null,
    });
  });

  // --- security report ------------------------------------------------------
  app.get('/builds/:id/security-report', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'build:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { rows } = await query(
      `SELECT security_report FROM builds
        WHERE id=$1 AND organization_id=$2 AND ($3::uuid IS NULL OR project_id=$3) ${realBuildFilter(req)}`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!rows[0]) throw notFound('Build');
    return { securityReport: rows[0].security_report };
  });

  // Raw JSON export (same content, download-friendly headers).
  app.get('/builds/:id/security-report/json', async (req, reply) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'build:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { rows } = await query(
      `SELECT security_report FROM builds
        WHERE id=$1 AND organization_id=$2 AND ($3::uuid IS NULL OR project_id=$3) ${realBuildFilter(req)}`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!rows[0]) throw notFound('Build');
    if (req.routeOptions.config.customerApi && !rows[0].security_report) {
      throw new AppError('conflict', 'This build has no security report.');
    }
    reply.header('content-disposition', `attachment; filename="security-report-${id}.json"`);
    return rows[0].security_report ?? {};
  });

  // Compare two builds: polymorphism + regression (both org-scoped).
  app.get('/builds/:id/security-report/compare', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'build:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const other = z.object({ against: z.string().uuid() }).parse(req.query).against;
    const { rows } = await query(
      `SELECT id, security_report FROM builds
        WHERE id = ANY($1::uuid[]) AND organization_id=$2
          AND ($3::uuid IS NULL OR project_id=$3) ${realBuildFilter(req)}`,
      [[id, other], ctx.organizationId, projectScopeId(ctx)],
    );
    const a = rows.find((r) => r.id === id)?.security_report;
    const b = rows.find((r) => r.id === other)?.security_report;
    if (!a || !b) throw notFound('Build security report');
    const { compareReports } = await import('@bastion/security-analyzer');
    return { comparison: compareReports(a, b) };
  });
}

function redactLog(message: string) {
  return message
    .replace(/https?:\/\/[^\s<>"]+/gi, '[URL redacted]')
    .replace(/\bbpk_live_[A-Za-z0-9_-]{32,43}\b/g, '[API key redacted]')
    .replace(/\b(Bearer|token|password|secret|api[_-]?key|license[_-]?key|authorization)\s*[:= ]\s*\S+/gi,
      '$1 [redacted]')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*/g, '[private key redacted]');
}
