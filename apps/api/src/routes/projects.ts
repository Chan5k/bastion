import type { RouteRegistrar } from '../lib/route-registrar.js';
import { z } from 'zod';
import {
  AppError,
  canonicalPlanConfig,
  capabilitiesForPlan,
  clampConfigToPlan,
  notFound,
  ProtectionConfig,
  type Plan,
} from '@bastion/shared';
import { generateSigningKeyPair } from '@bastion/licensing';
import { encryptSecret, query, withTransaction } from '@bastion/database';
import { getStorage } from '@bastion/storage';
import {
  assertSameOrg,
  assertUserCapability,
  loadProject,
  projectScopeId,
  requireOrganizationScope,
  requirePermission,
} from '../lib/context.js';
import { assertCanCreateProject } from '../lib/limits.js';
import { loadPlanOverrides } from '../lib/plan.js';
import { audit } from '../lib/audit.js';
import { assertInlineProtectionRules } from '../lib/protection-rules.js';

/** The billing plan for an organization (defaults to free). */
async function orgPlan(orgId: string): Promise<Plan> {
  const r = await query<{ plan: Plan }>(`SELECT plan FROM organizations WHERE id = $1`, [orgId]);
  return (r.rows[0]?.plan ?? 'free') as Plan;
}

/** Postgres unique-constraint violation (e.g. a name collision on restore). */
function isUniqueViolation(err: unknown): boolean {
  return typeof err === 'object' && err !== null && (err as { code?: string }).code === '23505';
}

const CreateProject = z.object({
  name: z.string().min(1).max(120),
  packageName: z.string().max(200).optional(),
});

const UpdateProject = z.object({
  name: z.string().min(1).max(120).optional(),
  packageName: z.string().max(200).optional(),
  applicationId: z.string().max(200).optional(),
  currentVersion: z.string().max(64).optional(),
  defaultProfileId: z.string().uuid().optional(),
});

export async function projectRoutes(app: RouteRegistrar): Promise<void> {
  app.get('/projects', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:read');
    const { status, limit, offset } = z
      .object({
        status: z.enum(['active', 'archived', 'trashed', 'all']).default('active'),
        limit: z.coerce.number().int().min(1).max(100).optional(),
        offset: z.coerce.number().int().min(0).max(100_000).default(0),
      })
      .parse(req.query);
    // active  = live, not archived     archived = archived but not trashed
    // trashed = in the trash           all      = everything except trash
    const filter =
      status === 'trashed'
        ? `p.deleted_at IS NOT NULL`
        : status === 'archived'
          ? `p.deleted_at IS NULL AND p.archived_at IS NOT NULL`
          : status === 'all'
            ? `p.deleted_at IS NULL`
            : `p.deleted_at IS NULL AND p.archived_at IS NULL`;
    const scopedProjectId = projectScopeId(ctx);
    const { rows } = await query(
      `SELECT p.*,
              (SELECT max(build_number) FROM builds b WHERE b.project_id = p.id) AS last_build_number,
              (SELECT status FROM builds b WHERE b.project_id = p.id ORDER BY build_number DESC LIMIT 1) AS last_build_status,
              (SELECT created_at FROM builds b WHERE b.project_id = p.id ORDER BY build_number DESC LIMIT 1) AS last_build_at,
              (SELECT count(*) FROM builds b WHERE b.project_id = p.id) AS build_count,
              (SELECT (security_report->'score'->>'value')::int FROM builds b
                 WHERE b.project_id = p.id AND b.status='succeeded' AND b.security_report IS NOT NULL
                 ORDER BY build_number DESC LIMIT 1) AS last_score
         FROM projects p WHERE p.organization_id=$1 AND ($2::uuid IS NULL OR p.id=$2) AND ${filter}
        ORDER BY p.updated_at DESC,p.id DESC LIMIT $3 OFFSET $4`,
      [ctx.organizationId, scopedProjectId, limit ?? (req.routeOptions.config.customerApi ? 50 : null), offset],
    );
    return { projects: rows };
  });

  app.post('/projects', async (req, reply) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:write');
    requireOrganizationScope(ctx, 'create projects');
    await assertUserCapability(ctx, 'projectCreation');
    const input = CreateProject.parse(req.body);
    const overrides = await loadPlanOverrides();
    const project = await withTransaction(async (c) => {
      const { rows: [org] } = await c.query<{ plan: Plan }>(
        'SELECT plan FROM organizations WHERE id=$1 FOR UPDATE',
        [ctx.organizationId],
      );
      if (!org) throw notFound('Organization');
      const { plan } = org;
      await assertCanCreateProject(ctx.organizationId, plan, c.query.bind(c));
      const defaultConfig = canonicalPlanConfig(plan, 'android', overrides);
      const project = (
        await c.query(
          `INSERT INTO projects(organization_id,name,package_name,application_id,created_by)
           VALUES ($1,$2,$3,$3,$4) RETURNING *`,
          [ctx.organizationId, input.name, input.packageName ?? null, ctx.userId],
        )
      ).rows[0];

      // Seed the default plan-derived profile (name reflects the plan tier).
      const profile = (
        await c.query(
          `INSERT INTO protection_profiles(organization_id,project_id,name,env,config)
           VALUES ($1,$2,$3,'production',$4) RETURNING id`,
          [
            ctx.organizationId,
            project.id,
            `Plan protection (${plan})`,
            JSON.stringify(defaultConfig),
          ],
        )
      ).rows[0];
      await c.query(`UPDATE projects SET default_profile_id=$1 WHERE id=$2`, [
        profile.id,
        project.id,
      ]);

      // Generate a per-project license signing key (private key encrypted at rest).
      const kp = generateSigningKeyPair();
      const key = (
        await c.query(
          `INSERT INTO signing_keys(organization_id,project_id,key_id,public_key_pem,public_key_raw,private_key_enc)
           VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
          [
            ctx.organizationId,
            project.id,
            kp.keyId,
            kp.publicKeyPem,
            kp.publicKeyRaw,
            encryptSecret(kp.privateKeyPem),
          ],
        )
      ).rows[0];
      await c.query(`UPDATE projects SET license_signing_key_id=$1 WHERE id=$2`, [
        key.id,
        project.id,
      ]);

      return { ...project, default_profile_id: profile.id };
    });

    await audit(ctx, 'project.created', `created project ${input.name}`, {
      type: 'project',
      id: project.id,
    });
    return reply.status(201).send({ project });
  });

  app.get('/projects/:id', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const project = await loadProject(ctx, id);
    if (!project) throw notFound('Project');
    // Counts drive the delete-confirmation dialog (§37) and project overview.
    const { rows } = await query(
      `SELECT (SELECT count(*) FROM builds WHERE project_id=$1) AS builds,
              (SELECT count(*) FROM build_artifacts a JOIN builds b ON b.id=a.build_id WHERE b.project_id=$1) AS artifacts,
              (SELECT count(*) FROM builds WHERE project_id=$1 AND security_report IS NOT NULL) AS reports`,
      [id],
    );
    return { project, stats: rows[0] };
  });

  app.patch('/projects/:id', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const input = UpdateProject.parse(req.body);
    const project = await loadProject(ctx, id);
    if (!project) throw notFound('Project');
    if (input.defaultProfileId && !(await query(
      'SELECT 1 FROM protection_profiles WHERE id=$1 AND project_id=$2 AND organization_id=$3',
      [input.defaultProfileId, id, ctx.organizationId],
    )).rowCount) throw notFound('Protection profile');

    const fields: string[] = [];
    const values: unknown[] = [];
    const map: Record<string, unknown> = {
      name: input.name,
      package_name: input.packageName,
      application_id: input.applicationId,
      current_version: input.currentVersion,
      default_profile_id: input.defaultProfileId,
    };
    for (const [col, val] of Object.entries(map)) {
      if (val !== undefined) {
        fields.push(`${col} = $${fields.length + 1}`);
        values.push(val);
      }
    }
    if (fields.length === 0) return { project };
    values.push(id, ctx.organizationId);
    const { rows } = await query(
      `UPDATE projects SET ${fields.join(', ')}, updated_at = now()
        WHERE id = $${values.length - 1} AND organization_id = $${values.length} RETURNING *`,
      values,
    );
    if (!rows[0]) throw notFound('Project');
    await audit(ctx, 'project.updated', `updated project ${rows[0].name}`, { type: 'project', id });
    return { project: rows[0] };
  });

  // Archive: reversible, keeps everything, just hides from the active list and
  // blocks new builds until restored (§43).
  app.post('/projects/:id/archive', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const project = await loadProject(ctx, id);
    if (!project) throw notFound('Project');
    if (project.deleted_at) throw new AppError('conflict', 'Restore the project from trash first.');
    await query(
      `UPDATE projects SET archived_at=now(), updated_at=now() WHERE id=$1 AND organization_id=$2`,
      [id, ctx.organizationId],
    );
    await audit(ctx, 'project.archived', `archived project ${project.name}`, {
      type: 'project',
      id,
    });
    return { ok: true };
  });

  // Restore: clears both archive and trash state (§38, §43). Uniqueness is only
  // enforced on live names, so surface a friendly conflict if the name is taken.
  app.post('/projects/:id/restore', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const project = await loadProject(ctx, id);
    if (!project) throw notFound('Project');
    try {
      await withTransaction(async (c) => {
        const { rows: [org] } = await c.query<{ plan: Plan }>(
          'SELECT plan FROM organizations WHERE id=$1 FOR UPDATE', [ctx.organizationId],
        );
        const { rows: [current] } = await c.query(
          'SELECT deleted_at FROM projects WHERE id=$1 AND organization_id=$2 FOR UPDATE',
          [id, ctx.organizationId],
        );
        if (!org || !current) throw notFound('Project');
        if (current.deleted_at && req.routeOptions.config.customerApi) {
          await assertCanCreateProject(ctx.organizationId, org.plan, c.query.bind(c));
        }
        await c.query(
          `UPDATE projects SET archived_at=NULL, deleted_at=NULL, updated_at=now()
             WHERE id=$1 AND organization_id=$2`,
          [id, ctx.organizationId],
        );
      });
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new AppError(
          'conflict',
          `Another active project is already named "${project.name}".`,
          {
            suggestion: 'Rename or remove the conflicting project, then restore this one.',
          },
        );
      }
      throw err;
    }
    await audit(ctx, 'project.restored', `restored project ${project.name}`, {
      type: 'project',
      id,
    });
    return { ok: true };
  });

  // Soft-delete → Trash (§38). Reversible until purged.
  app.delete('/projects/:id', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:delete');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const project = await loadProject(ctx, id);
    if (!project) throw notFound('Project');
    assertSameOrg(ctx, project.organization_id);
    if (project.deleted_at) return { ok: true }; // already trashed — idempotent
    await query(
      `UPDATE projects SET deleted_at=now(), updated_at=now() WHERE id=$1 AND organization_id=$2`,
      [id, ctx.organizationId],
    );
    await audit(ctx, 'project.deleted', `moved project ${project.name} to trash`, {
      type: 'project',
      id,
    });
    return { ok: true };
  });

  // Permanent delete from Trash (§37/§38). Cascades all DB rows; best-effort
  // cleanup of stored upload + artifact objects first.
  app.post('/projects/:id/purge', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:delete');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const project = await loadProject(ctx, id);
    if (!project) throw notFound('Project');
    assertSameOrg(ctx, project.organization_id);
    if (!project.deleted_at) {
      throw new AppError('conflict', 'Move the project to trash before permanently deleting it.', {
        suggestion: 'Delete the project first, then purge it from the trash.',
      });
    }

    const storage = getStorage();
    const orphaned: string[] = [];
    const objects = await query<{ bucket: 'uploads' | 'artifacts'; storage_key: string }>(
      `SELECT 'uploads'   AS bucket, storage_key FROM uploads         WHERE project_id=$1
        UNION
       SELECT 'uploads' AS bucket, trusted_original_key AS storage_key FROM builds
         WHERE project_id=$1 AND trusted_original_key IS NOT NULL
        UNION ALL
       SELECT 'artifacts' AS bucket, a.storage_key FROM build_artifacts a
         JOIN builds b ON b.id=a.build_id WHERE b.project_id=$1`,
      [id],
    );
    for (const o of objects.rows) {
      await storage
        .delete(o.bucket, o.storage_key)
        .catch(() => orphaned.push(`${o.bucket}/${o.storage_key}`));
    }

    await query(`DELETE FROM projects WHERE id=$1 AND organization_id=$2`, [
      id,
      ctx.organizationId,
    ]);
    await audit(
      ctx,
      'project.purged',
      `permanently deleted project ${project.name}`,
      { type: 'project', id },
      orphaned.length ? { orphanedObjects: orphaned } : undefined,
    );
    return { ok: true, orphanedObjects: orphaned.length };
  });

  // Customer-safe view of the current org's plan and the protection capabilities
  // it grants (with any owner-set runtime overrides applied). Drives which
  // profile toggles the dashboard enables. Read-only; the server still clamps.
  app.get('/me/plan-capabilities', async (req) => {
    const ctx = req.auth!;
    const plan = await orgPlan(ctx.organizationId);
    const overrides = await loadPlanOverrides();
    return { plan, capabilities: capabilitiesForPlan(plan, overrides) };
  });

  // ---- protection profiles (nested under project) --------------------------
  app.get('/projects/:id/profiles', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    if (!(await loadProject(ctx, id))) throw notFound('Project');
    const { rows } = await query(
      `SELECT * FROM protection_profiles WHERE project_id=$1 AND organization_id=$2 ORDER BY created_at`,
      [id, ctx.organizationId],
    );
    return { profiles: rows };
  });

  app.post('/projects/:id/profiles', async (req, reply) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    if (!(await loadProject(ctx, id))) throw notFound('Project');
    const body = z
      .object({
        name: z.string().min(1).max(120),
        env: z.enum(['development', 'staging', 'production']).default('production'),
        config: ProtectionConfig,
      })
      .parse(req.body);
    if (!ctx.isPlatformAdmin) assertInlineProtectionRules(body.config);
    // Customers may tune WITHIN their plan, but never beyond it: the config is
    // clamped to the plan's capabilities (out-of-plan features forced off). The
    // build step clamps again as defense. The plan is the ceiling; grant more by
    // changing the plan (platform-admin only). Platform admins themselves are
    // god-mode and persist the config exactly as set, matching the profile editor.
    const plan = await orgPlan(ctx.organizationId);
    const overrides = await loadPlanOverrides();
    const effectiveConfig = ctx.isPlatformAdmin
      ? body.config
      : clampConfigToPlan(body.config, plan, overrides);
    const { rows } = await query(
      `INSERT INTO protection_profiles(organization_id,project_id,name,env,config)
       VALUES ($1,$2,$3,$4,$5) RETURNING *`,
      [ctx.organizationId, id, body.name, body.env, JSON.stringify(effectiveConfig)],
    );
    await audit(ctx, 'profile.created', `created protection profile ${body.name}`, {
      type: 'profile',
      id: rows[0].id,
    });
    return reply.status(201).send({ profile: rows[0] });
  });

  app.put('/profiles/:profileId', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:write');
    const { profileId } = z.object({ profileId: z.string().uuid() }).parse(req.params);
    const body = z
      .object({ name: z.string().min(1).max(120).optional(), config: ProtectionConfig })
      .parse(req.body);
    if (!ctx.isPlatformAdmin) assertInlineProtectionRules(body.config);
    // Same plan clamping as create: customers tune within the plan, never beyond.
    // Platform admins (Bastion staff) are god-mode and persist the config exactly
    // as set — the UI already unlocks every toggle for them, so the server must
    // not silently strip beyond-plan capabilities back out.
    const plan = await orgPlan(ctx.organizationId);
    const overrides = await loadPlanOverrides();
    const effectiveConfig = ctx.isPlatformAdmin
      ? body.config
      : clampConfigToPlan(body.config, plan, overrides);
    const { rows } = await query(
      `UPDATE protection_profiles
          SET config=$1, name=COALESCE($2,name), version=version+1, updated_at=now()
        WHERE id=$3 AND organization_id=$4
          AND ($5::uuid IS NULL OR project_id=$5) RETURNING *`,
      [
        JSON.stringify(effectiveConfig),
        body.name ?? null,
        profileId,
        ctx.organizationId,
        projectScopeId(ctx),
      ],
    );
    if (!rows[0]) throw notFound('Protection profile');
    await audit(ctx, 'profile.updated', `updated protection profile ${rows[0].name}`, {
      type: 'profile',
      id: profileId,
    });
    return { profile: rows[0] };
  });
}
