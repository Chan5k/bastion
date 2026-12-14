import type { RouteRegistrar } from '../lib/route-registrar.js';
import { z } from 'zod';
import {
  LicenseCreateInput,
  LicenseUpdateInput,
  LicenseBulkInput,
  notFound,
  AppError,
} from '@bastion/shared';
import { generateLicenseKey } from '@bastion/licensing';
import { query, withTransaction } from '@bastion/database';
import {
  loadProject,
  projectScopeId,
  requirePermission,
  requirePlatformAdmin,
  requirePlatformPermission,
} from '../lib/context.js';
import { audit } from '../lib/audit.js';
import { licenseContext, readLicenseWorkspace } from '../lib/license-access.js';

export async function licenseRoutes(app: RouteRegistrar): Promise<void> {
  app.get('/licenses', async (req) => {
    let ctx = req.auth!;
    requirePermission(ctx, 'license:read');
    const q = z
      .object({
        projectId: z.string().uuid().optional(),
        status: z.string().optional(),
        search: z.string().max(200).optional(),
        limit: z.coerce.number().int().min(1).max(100).optional(),
        offset: z.coerce.number().int().min(0).max(100_000).default(0),
      })
      .parse(req.query);

    if (ctx.isPlatformAdmin && q.projectId) {
      const project = await loadProject(ctx, q.projectId);
      if (!project) throw notFound('Project');
      ctx = { ...ctx, organizationId: project.organization_id };
    }

    const params: unknown[] = [ctx.organizationId];
    let where = 'l.organization_id = $1';
    const scopedProjectId = projectScopeId(ctx);
    if (scopedProjectId) {
      params.push(scopedProjectId);
      where += ` AND l.project_id = $${params.length}`;
    }
    if (q.projectId) {
      params.push(q.projectId);
      where += ` AND l.project_id = $${params.length}`;
    }
    if (q.status) {
      params.push(q.status);
      where += ` AND l.status = $${params.length}`;
    }
    if (q.search) {
      params.push(`%${q.search}%`);
      where += ` AND (l.license_key ILIKE $${params.length} OR l.name ILIKE $${params.length} OR l.customer_name ILIKE $${params.length} OR l.product ILIKE $${params.length})`;
    }

    params.push(q.limit ?? (req.routeOptions.config.customerApi ? 50 : 500), q.offset);
    const { rows } = await query(
      `SELECT l.*,
              p.name AS project_name,
              (SELECT count(*) FROM license_activations a WHERE a.license_id=l.id AND a.status='active')::int AS active_activations,
              (SELECT count(*) FROM license_validations v WHERE v.license_id=l.id)::int AS total_validations,
              (SELECT count(*) FROM license_security_events e WHERE e.license_id=l.id)::int AS total_security_events
         FROM licenses l
         LEFT JOIN projects p ON p.id = l.project_id
        WHERE ${where}
        ORDER BY l.created_at DESC,l.id DESC LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params,
    );
    return { licenses: rows };
  });

  app.get('/licenses/summary', async (req) => {
    let ctx = req.auth!;
    requirePermission(ctx, 'license:read');
    const q = z.object({ projectId: z.string().uuid().optional() }).parse(req.query);
    if (ctx.isPlatformAdmin && q.projectId) {
      const project = await loadProject(ctx, q.projectId);
      if (!project) throw notFound('Project');
      ctx = { ...ctx, organizationId: project.organization_id };
    }
    const params: unknown[] = [ctx.organizationId];
    let projFilter = '';
    const scopedProjectId = projectScopeId(ctx);
    if (scopedProjectId) {
      params.push(scopedProjectId);
      projFilter += ` AND project_id = $${params.length}`;
    }
    if (q.projectId) {
      params.push(q.projectId);
      // Must AND with (not replace) any project-scope filter above, so a
      // project-scoped API key cannot read a sibling project's counts via
      // ?projectId=. If the requested project differs from the key's scope the
      // two clauses intersect to the empty set, which is the intended confinement.
      projFilter += ` AND project_id = $${params.length}`;
    }

    const { rows } = await query<{ status: string; count: string }>(
      `SELECT status, count(*)::text FROM licenses WHERE organization_id=$1${projFilter} GROUP BY status`,
      params,
    );
    const activations = await query<{ count: string }>(
      `SELECT count(*)::text FROM license_activations a
        JOIN licenses l ON l.id=a.license_id
       WHERE a.organization_id=$1 AND a.status='active'
         AND ($2::uuid IS NULL OR l.project_id=$2)
         AND ($3::uuid IS NULL OR l.project_id=$3)`,
      [ctx.organizationId, scopedProjectId, q.projectId ?? null],
    );
    const summary = {
      active: 0,
      expired: 0,
      revoked: 0,
      suspended: 0,
      activations: Number(activations.rows[0]?.count ?? 0),
    };
    for (const r of rows) (summary as Record<string, number>)[r.status] = Number(r.count);
    return { summary };
  });

  app.get('/licenses/:id/workspace', async (req) => {
    let ctx = req.auth!;
    requirePermission(ctx, 'license:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    ctx = await licenseContext(ctx, id);
    return readLicenseWorkspace(id, ctx.organizationId);
  });

  app.get('/licenses/:id', async (req) => {
    let ctx = req.auth!;
    requirePermission(ctx, 'license:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    ctx = await licenseContext(ctx, id);
    const { rows } = await query(
      `SELECT l.*,
              p.name AS project_name,
              (SELECT count(*) FROM license_activations a WHERE a.license_id=l.id AND a.status='active')::int AS active_activations,
              (SELECT count(*) FROM license_validations v WHERE v.license_id=l.id)::int AS total_validations,
              (SELECT count(*) FROM license_security_events e WHERE e.license_id=l.id)::int AS total_security_events
         FROM licenses l
         LEFT JOIN projects p ON p.id = l.project_id
        WHERE l.id = $1 AND l.organization_id = $2
          AND ($3::uuid IS NULL OR l.project_id=$3)`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!rows[0]) throw notFound('License');

    // Fetch associated builds
    const builds = (
      await query(
        `SELECT id, build_number, status, version, created_at
           FROM builds WHERE (license_id=$1 OR id=$2) AND organization_id=$3 AND project_id=$4
          ORDER BY created_at DESC LIMIT 20`,
        [id, rows[0].protected_build_id ?? id, ctx.organizationId, rows[0].project_id],
      )
    ).rows;

    return { license: rows[0], builds };
  });

  app.post('/projects/:id/licenses', async (req, reply) => {
    const ctx = req.auth!;
    // Issuing a license is a PLATFORM-ADMIN-only action. Customer accounts —
    // including org owners/admins — cannot issue or assign licenses; only Bastion
    // platform staff with platform.licenses.create (owner/admin) can. API keys are
    // never platform-wide, so they carry the `user` platform role and are rejected.
    requirePlatformPermission(ctx, 'platform.licenses.create');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const project = await loadProject(ctx, id);
    if (!project) throw notFound('Project');

    const input = LicenseCreateInput.parse(req.body);
    const key = generateLicenseKey();
    const { rows } = await query(
      `INSERT INTO licenses(
         organization_id, project_id, license_key, name, customer_name,
         type, product, tier, expires_at, max_activations, max_devices,
         allowed_versions, server_binding, grace_period_seconds, notes,
         features, metadata, subject_ref, protected_build_id, created_by
       )
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20) RETURNING *`,
      [
        // The license belongs to the org that owns the project, not the
        // platform admin's own org (a platform admin acts across organizations).
        project.organization_id,
        id,
        key,
        input.name ?? null,
        input.customerName ?? null,
        input.type,
        input.product,
        input.tier,
        input.expiresAt,
        input.maxActivations,
        input.maxDevices,
        input.allowedVersions ?? null,
        JSON.stringify(input.serverBinding ?? []),
        input.gracePeriodSeconds ?? 259200,
        input.notes ?? null,
        JSON.stringify(input.features),
        JSON.stringify(input.metadata),
        input.subjectRef ?? null,
        input.protectedBuildId ?? null,
        ctx.userId,
      ],
    );
    await audit(
      { ...ctx, organizationId: project.organization_id },
      'license.created',
      `created ${input.type} license for ${input.product}`,
      {
        type: 'license',
        id: rows[0].id,
      },
    );
    return reply.status(201).send({ license: rows[0] });
  });

  app.patch('/licenses/:id', async (req) => {
    let ctx = req.auth!;
    // License management is platform-admin-only. Customers cannot modify licenses.
    requirePlatformAdmin(ctx);
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    ctx = await licenseContext(ctx, id);
    const input = LicenseUpdateInput.parse(req.body);

    const { rows } = await query(
      `UPDATE licenses SET
         name = COALESCE($1, name),
         customer_name = COALESCE($2, customer_name),
         tier = COALESCE($3, tier),
         expires_at = CASE WHEN $13::boolean THEN $4::timestamptz ELSE expires_at END,
         max_activations = CASE WHEN $14::boolean THEN $5::int ELSE max_activations END,
         allowed_versions = CASE WHEN $16::boolean THEN $6 ELSE allowed_versions END,
         server_binding = COALESCE($7::jsonb, server_binding),
         grace_period_seconds = COALESCE($8, grace_period_seconds),
         notes = COALESCE($9, notes),
         max_devices = CASE WHEN $15::boolean THEN $12::int ELSE max_devices END,
         updated_at = now()
       WHERE id = $10 AND organization_id = $11 RETURNING *`,
      [
        input.name ?? null,
        input.customerName ?? null,
        input.tier ?? null,
        input.expiresAt !== undefined ? input.expiresAt : null,
        input.maxActivations !== undefined ? input.maxActivations : null,
        input.allowedVersions ?? null,
        input.serverBinding ? JSON.stringify(input.serverBinding) : null,
        input.gracePeriodSeconds ?? null,
        input.notes ?? null,
        id,
        ctx.organizationId,
        input.maxDevices !== undefined ? input.maxDevices : null,
        input.expiresAt !== undefined,
        input.maxActivations !== undefined,
        input.maxDevices !== undefined,
        input.allowedVersions !== undefined,
      ],
    );
    if (!rows[0]) throw notFound('License');
    await audit(ctx, 'license.updated', `updated license ${rows[0].license_key}`, {
      type: 'license',
      id,
    });
    return { license: rows[0] };
  });

  app.delete('/licenses/:id', async (req) => {
    let ctx = req.auth!;
    requirePlatformAdmin(ctx);
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    ctx = await licenseContext(ctx, id);
    const { rows } = await query(
      `DELETE FROM licenses WHERE id = $1 AND organization_id = $2 RETURNING id, license_key`,
      [id, ctx.organizationId],
    );
    if (!rows[0]) throw notFound('License');
    await audit(ctx, 'license.deleted', `deleted license ${rows[0].license_key}`, {
      type: 'license',
      id,
    });
    return { ok: true };
  });

  const transition =
    (
      action: 'revoke' | 'suspend' | 'reactivate',
      newStatus: string,
      auditAction: 'license.revoked' | 'license.suspended' | 'license.reactivated',
      permission: 'license:revoke' | 'license:write',
    ) =>
    async (req: import('fastify').FastifyRequest) => {
      let ctx = req.auth!;
      requirePlatformAdmin(ctx);
      void permission;
      const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
      ctx = await licenseContext(ctx, id);
      const { rows } = await query(
        `UPDATE licenses SET status=$1, updated_at=now()
          WHERE id=$2 AND organization_id=$3 RETURNING id, type, license_key`,
        [newStatus, id, ctx.organizationId],
      );
      if (!rows[0]) throw notFound('License');
      await audit(ctx, auditAction, `${action}d license ${rows[0].license_key}`, {
        type: 'license',
        id,
      });
      return { ok: true, status: newStatus };
    };

  app.post(
    '/licenses/:id/revoke',
    transition('revoke', 'revoked', 'license.revoked', 'license:revoke'),
  );
  app.post(
    '/licenses/:id/suspend',
    transition('suspend', 'suspended', 'license.suspended', 'license:write'),
  );
  app.post(
    '/licenses/:id/reactivate',
    transition('reactivate', 'active', 'license.reactivated', 'license:write'),
  );

  // Bulk administrative actions over multiple selected licenses.
  app.post('/licenses/bulk', async (req) => {
    let ctx = req.auth!;
    const input = LicenseBulkInput.parse(req.body);
    // Revoking is a stronger, separately-gated capability.
    requirePlatformAdmin(ctx);
    if (input.projectId) {
      const project = await loadProject(ctx, input.projectId);
      if (!project) throw notFound('Project');
      ctx = { ...ctx, organizationId: project.organization_id };
    }

    let rows: Array<{ id: string; license_key: string }>;
    if (input.action === 'extend') {
      // Push expiry out from the later of the current expiry or now; revive lapsed ones.
      ({ rows } = await query<{ id: string; license_key: string }>(
        `UPDATE licenses SET
           expires_at = GREATEST(COALESCE(expires_at, now()), now()) + make_interval(days => $1::int),
           status = CASE WHEN status = 'expired' THEN 'active' ELSE status END,
           updated_at = now()
         WHERE id = ANY($2::uuid[]) AND organization_id = $3
           AND ($4::uuid IS NULL OR project_id=$4)
         RETURNING id, license_key`,
        [input.extendDays, input.ids, ctx.organizationId, input.projectId ?? null],
      ));
    } else {
      const newStatus =
        input.action === 'revoke' ? 'revoked' : input.action === 'suspend' ? 'suspended' : 'active';
      ({ rows } = await query<{ id: string; license_key: string }>(
        `UPDATE licenses SET status = $1, updated_at = now()
         WHERE id = ANY($2::uuid[]) AND organization_id = $3
           AND ($4::uuid IS NULL OR project_id=$4)
         RETURNING id, license_key`,
        [newStatus, input.ids, ctx.organizationId, input.projectId ?? null],
      ));
    }

    const auditAction =
      input.action === 'revoke'
        ? 'license.revoked'
        : input.action === 'suspend'
          ? 'license.suspended'
          : input.action === 'extend'
            ? 'license.updated'
            : 'license.reactivated';
    const detail =
      input.action === 'extend'
        ? `extended ${rows.length} license(s) by ${input.extendDays} days`
        : `bulk ${input.action} on ${rows.length} license(s)`;
    await audit(ctx, auditAction, detail, { type: 'license', id: rows.map((r) => r.id).join(',') });

    return { ok: true, action: input.action, affected: rows.length, ids: rows.map((r) => r.id) };
  });

  app.get('/licenses/:id/activations', async (req) => {
    let ctx = req.auth!;
    requirePermission(ctx, 'license:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    ctx = await licenseContext(ctx, id);
    const owns = await query(
      `SELECT 1 FROM licenses WHERE id=$1 AND organization_id=$2
        AND ($3::uuid IS NULL OR project_id=$3)`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!owns.rowCount) throw notFound('License');
    const { rows } = await query(
      `SELECT id, device_id, device_name, app_version, ip_prefix, status, activated_at, last_seen_at
         FROM license_activations WHERE license_id=$1 ORDER BY last_seen_at DESC`,
      [id],
    );
    return { activations: rows };
  });

  app.get('/licenses/:id/recovery-installations', async (req) => {
    let ctx = req.auth!;
    requirePermission(ctx, 'license:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    ctx = await licenseContext(ctx, id);
    const owns = await query(
      `SELECT 1 FROM licenses WHERE id=$1 AND organization_id=$2
      AND ($3::uuid IS NULL OR project_id=$3)`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!owns.rowCount) throw notFound('License');
    const { rows } = await query(
      `SELECT installation_id,server_fingerprint,status,created_at,revoked_at
      FROM recovery_installations WHERE license_id=$1 ORDER BY created_at DESC`,
      [id],
    );
    return { installations: rows };
  });

  app.post('/licenses/:id/recovery-installations/:installationId/revoke', async (req) => {
    let ctx = req.auth!;
    requirePlatformAdmin(ctx);
    const { id, installationId } = z
      .object({ id: z.string().uuid(), installationId: z.string().regex(/^[a-f0-9]{64}$/) })
      .parse(req.params);
    ctx = await licenseContext(ctx, id);
    await withTransaction(async (c) => {
      await c.query(`SELECT id FROM organizations WHERE id=$1 FOR UPDATE`, [ctx.organizationId]);
      const changed = await c.query(
        `UPDATE recovery_installations r SET status='revoked',revoked_at=now()
        FROM licenses l WHERE r.license_id=l.id AND l.id=$1 AND r.installation_id=$2
          AND l.organization_id=$3 AND ($4::uuid IS NULL OR l.project_id=$4) RETURNING r.installation_id`,
        [id, installationId, ctx.organizationId, projectScopeId(ctx)],
      );
      if (!changed.rowCount) throw notFound('Recovery installation');
      await c.query(
        `UPDATE tamper_recovery_jobs SET status='failed',error_code='installation_revoked',
        updated_at=now(),finished_at=now() WHERE license_id=$1 AND installation_fingerprint=$2
          AND status IN ('queued','building','ready')`,
        [id, installationId],
      );
    });
    await audit(ctx, 'license.deactivated', 'revoked a recovery installation key', {
      type: 'license',
      id,
    });
    return { ok: true };
  });

  app.post('/licenses/:id/activations/:activationId/deactivate', async (req) => {
    let ctx = req.auth!;
    requirePlatformAdmin(ctx);
    const { id, activationId } = z
      .object({ id: z.string().uuid(), activationId: z.string().uuid() })
      .parse(req.params);
    ctx = await licenseContext(ctx, id);
    const { rows } = await query(
      `UPDATE license_activations a SET status='deactivated'
         FROM licenses l
        WHERE a.id=$1 AND a.license_id=$2 AND l.id=a.license_id AND l.organization_id=$3
        RETURNING a.id`,
      [activationId, id, ctx.organizationId],
    );
    if (!rows[0]) throw notFound('Activation');
    await audit(ctx, 'license.deactivated', `deactivated a device/server`, { type: 'license', id });
    return { ok: true };
  });

  app.get('/licenses/:id/validations', async (req) => {
    let ctx = req.auth!;
    requirePermission(ctx, 'license:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    ctx = await licenseContext(ctx, id);
    const owns = await query(
      `SELECT 1 FROM licenses WHERE id=$1 AND organization_id=$2
        AND ($3::uuid IS NULL OR project_id=$3)`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!owns.rowCount) throw notFound('License');
    const { rows } = await query(
      `SELECT id, server_fingerprint, domain, app_version, ip_prefix, verdict, reason, created_at
         FROM license_validations WHERE license_id=$1 ORDER BY created_at DESC LIMIT 100`,
      [id],
    );
    return { validations: rows };
  });

  app.get('/licenses/:id/security-events', async (req) => {
    let ctx = req.auth!;
    requirePermission(ctx, 'license:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    ctx = await licenseContext(ctx, id);
    const owns = await query(
      `SELECT 1 FROM licenses WHERE id=$1 AND organization_id=$2
        AND ($3::uuid IS NULL OR project_id=$3)`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!owns.rowCount) throw notFound('License');
    const { rows } = await query(
      `SELECT id,event_type,server_fingerprint,app_version,detail,created_at
         FROM license_security_events WHERE license_id=$1 ORDER BY created_at DESC LIMIT 250`,
      [id],
    );
    return { events: rows };
  });

  app.get('/projects/:id/licensing-settings', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const project = await loadProject(ctx, id);
    if (!project) throw notFound('Project');

    const key = (
      await query<{
        key_id: string;
        public_key_raw: string;
        public_key_pem: string;
        created_at: string;
      }>(
        `SELECT key_id, public_key_raw, public_key_pem, created_at FROM signing_keys WHERE project_id=$1 AND active=true ORDER BY created_at DESC LIMIT 1`,
        [id],
      )
    ).rows[0];

    return {
      licensingEnabled: project.licensing_enabled,
      defaultGracePeriodSeconds: project.default_grace_period_seconds,
      signingKey: key ?? null,
    };
  });

  app.patch('/projects/:id/licensing-settings', async (req) => {
    const ctx = req.auth!;
    // Plugin licensing enforcement is a PLATFORM-managed setting: it is enabled by
    // default for every project, and only platform owners/admins may reconfigure
    // it. Ordinary users (including org owners) cannot toggle enforcement.
    requirePlatformAdmin(ctx);
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const project = await loadProject(ctx, id);
    if (!project) throw notFound('Project');

    const body = z
      .object({
        licensingEnabled: z.boolean().optional(),
        defaultGracePeriodSeconds: z.number().int().nonnegative().optional(),
      })
      .parse(req.body);

    // Scope the update by the PROJECT's org (a platform admin acts cross-org),
    // not the admin's own active org.
    const { rows } = await query(
      `UPDATE projects SET
         licensing_enabled = COALESCE($1, licensing_enabled),
         default_grace_period_seconds = COALESCE($2, default_grace_period_seconds),
         updated_at = now()
       WHERE id = $3 AND organization_id = $4 RETURNING licensing_enabled, default_grace_period_seconds`,
      [
        body.licensingEnabled ?? null,
        body.defaultGracePeriodSeconds ?? null,
        id,
        project.organization_id,
      ],
    );
    await audit(ctx, 'project.updated', `updated licensing settings for project ${project.name}`, {
      type: 'project',
      id,
    });
    return { settings: rows[0] };
  });
}
