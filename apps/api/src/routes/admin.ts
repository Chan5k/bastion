import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import {
  AppError,
  PLANS,
  PLATFORM_ROLES,
  PROTECTION_CAPABILITIES,
  canChangePlatformRole,
  isPlatformOwnerEmail,
  notFound,
  planProtectionSummary,
  platformPermissionsFor,
  type Plan,
  type PlatformRole,
} from '@bastion/shared';
import { query, withTransaction } from '@bastion/database';
import { requirePlatformPermission, type AuthContext } from '../lib/context.js';
import { audit } from '../lib/audit.js';
import { loadPlanOverrides, PLAN_PROTECTION_SETTING } from '../lib/plan.js';
import { recoveryProcessMetrics } from '../lib/recovery-metrics.js';
import { readLicenseWorkspace } from '../lib/license-access.js';

/**
 * PLATFORM administration — cross-organization staff surface.
 *
 * Every route is gated by an EXPLICIT platform permission (requirePlatformPermission),
 * NOT a coarse role check, so support/analyst get exactly their read/limited scope
 * and owner/admin get operational control. Ownership-layer invariants (only owners
 * create/alter owners, the last owner is untouchable) are enforced in code AND
 * surfaced through canChangePlatformRole. High-impact actions are audited via the
 * existing append-only audit_logs — no second audit system.
 *
 * Cryptographic material (Ed25519 private keys, DATA_ENCRYPTION_KEY, password
 * hashes, API secrets, session tokens) is NEVER selected or returned here.
 */

/** Effective platform-owner predicate (platform_role, or legacy is_platform_admin). */
const EFFECTIVE_OWNER_SQL = `(u.platform_role = 'owner' OR (u.platform_role = 'user' AND u.is_platform_admin))`;

function effectiveRole(row: {
  platform_role: string | null;
  is_platform_admin: boolean;
}): PlatformRole {
  if (row.platform_role && row.platform_role !== 'user') return row.platform_role as PlatformRole;
  return row.is_platform_admin ? 'owner' : 'user';
}

const PageQuery = z.object({
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(25),
  search: z.string().max(200).optional(),
});
function pageBounds(p: { page: number; pageSize: number }): { limit: number; offset: number } {
  return { limit: p.pageSize, offset: (p.page - 1) * p.pageSize };
}

async function effectiveOwnerCount(): Promise<number> {
  const { rows } = await query<{ c: string }>(
    `SELECT count(*)::text AS c FROM users u WHERE ${EFFECTIVE_OWNER_SQL}`,
  );
  return Number(rows[0]?.c ?? 0);
}

/** Audit helper that always records the acting platform role + optional reason. */
async function adminAudit(
  ctx: AuthContext,
  action: Parameters<typeof audit>[1],
  summary: string,
  target?: { type: string; id: string },
  extra?: Record<string, unknown>,
): Promise<void> {
  await audit(ctx, action, summary, target, {
    platformRole: ctx.platformRole,
    ...(ctx.supportSession
      ? { supportSessionId: ctx.supportSession.id, realAdmin: ctx.supportSession.adminUserId }
      : {}),
    ...(extra ?? {}),
  });
}

export async function adminRoutes(app: FastifyInstance): Promise<void> {
  // ---------------------------------------------------------------- Overview
  app.get('/admin/overview', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.users.read');
    const { rows } = await query<Record<string, string>>(
      `SELECT
         (SELECT count(*) FROM users)                                      AS users,
         (SELECT count(*) FROM users WHERE status = 'active')              AS active_users,
         (SELECT count(*) FROM users WHERE status = 'suspended')           AS suspended_users,
         (SELECT count(*) FROM users u WHERE ${EFFECTIVE_OWNER_SQL}
                 OR u.platform_role IN ('admin','support','analyst'))      AS platform_staff,
         -- Back-compat aliases for the existing admin dashboard:
         (SELECT count(*) FROM users u WHERE ${EFFECTIVE_OWNER_SQL}
                 OR u.platform_role IN ('admin','support','analyst'))      AS platform_admins,
         (SELECT count(*) FROM licenses)                                  AS licenses,
         (SELECT count(*) FROM builds)                                    AS builds,
         (SELECT count(*) FROM organizations)                             AS organizations,
         (SELECT count(*) FROM projects WHERE deleted_at IS NULL)         AS projects,
         (SELECT count(*) FROM licenses WHERE status = 'active')          AS active_licenses,
         (SELECT count(*) FROM licenses WHERE status = 'revoked')         AS revoked_licenses,
         (SELECT count(*) FROM builds WHERE created_at >= date_trunc('day', now()))   AS builds_today,
         (SELECT count(*) FROM builds WHERE created_at >= date_trunc('month', now())) AS builds_month,
         (SELECT count(*) FROM builds WHERE status = 'failed')            AS failed_builds,
         (SELECT count(*) FROM audit_logs WHERE action = 'auth.login_failed'
                 AND created_at >= now() - interval '24 hours')           AS failed_logins_24h`,
    );
    return { overview: rows[0] };
  });

  // ------------------------------------------------------------------- Users
  app.get('/admin/users', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.users.read');
    const q = PageQuery.extend({
      role: z.enum(PLATFORM_ROLES).optional(),
      status: z.enum(['active', 'suspended']).optional(),
    }).parse(req.query);
    const { limit, offset } = pageBounds(q);

    const params: unknown[] = [];
    const where: string[] = [];
    if (q.search) {
      params.push(`%${q.search}%`);
      const s = `$${params.length}`;
      where.push(`(u.email ILIKE ${s} OR u.name ILIKE ${s} OR u.id::text ILIKE ${s})`);
    }
    if (q.role) {
      params.push(q.role);
      where.push(`u.platform_role = $${params.length}`);
    }
    if (q.status) {
      params.push(q.status);
      where.push(`u.status = $${params.length}`);
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    params.push(limit, offset);

    const { rows } = await query(
      `SELECT u.id, u.email, u.name, u.platform_role, u.is_platform_admin, u.status,
              u.created_at, u.last_login_at, u.suspended_at,
              (SELECT count(*) FROM organization_members m WHERE m.user_id = u.id)::int AS org_count,
              (SELECT count(*) FROM projects p JOIN organization_members m ON m.organization_id = p.organization_id
                 WHERE m.user_id = u.id AND p.deleted_at IS NULL)::int AS project_count,
              (SELECT o.plan FROM organization_members m JOIN organizations o ON o.id = m.organization_id
                 WHERE m.user_id = u.id ORDER BY (m.role='owner') DESC, m.created_at ASC LIMIT 1) AS plan,
              (SELECT m.organization_id FROM organization_members m
                 WHERE m.user_id = u.id ORDER BY (m.role='owner') DESC, m.created_at ASC LIMIT 1) AS primary_org_id
         FROM users u
        ${whereSql}
        ORDER BY u.created_at DESC
        LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params,
    );
    const total = (
      await query<{ c: string }>(
        `SELECT count(*)::text AS c FROM users u ${whereSql}`,
        params.slice(0, params.length - 2),
      )
    ).rows[0]?.c;
    return { users: rows, page: q.page, pageSize: q.pageSize, total: Number(total ?? 0) };
  });

  app.get('/admin/users/:id', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.users.read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { rows } = await query(
      `SELECT u.id, u.email, u.name, u.platform_role, u.is_platform_admin, u.status,
              u.suspended_at, u.suspended_reason, u.builds_disabled, u.api_disabled,
              u.project_creation_disabled, u.mfa_enabled, u.created_at, u.last_login_at,
              (SELECT count(*) FROM organization_members m WHERE m.user_id = u.id)::int AS org_count,
              (SELECT count(*) FROM projects p JOIN organization_members m ON m.organization_id = p.organization_id
                 WHERE m.user_id = u.id AND p.deleted_at IS NULL)::int AS project_count,
              (SELECT count(*) FROM licenses l JOIN organization_members m ON m.organization_id = l.organization_id
                 WHERE m.user_id = u.id)::int AS license_count,
              (SELECT count(*) FROM builds b JOIN organization_members m ON m.organization_id = b.organization_id
                 WHERE m.user_id = u.id)::int AS build_count,
              (SELECT count(*) FROM builds b JOIN organization_members m ON m.organization_id = b.organization_id
                 WHERE m.user_id = u.id AND b.status = 'failed')::int AS failed_builds,
              (SELECT coalesce(sum(o.credit_balance),0) FROM organizations o
                 JOIN organization_members m ON m.organization_id = o.id WHERE m.user_id = u.id) AS credit_balance
         FROM users u WHERE u.id = $1`,
      [id],
    );
    if (!rows[0]) throw notFound('User');
    const flags = (
      await query(`SELECT flag, reason, created_at FROM account_flags WHERE user_id = $1`, [id])
    ).rows;
    // Full plan/org view: every organization this user belongs to, with plan,
    // role, and headline counts — so an admin can manage their plan from here.
    const organizations = (
      await query(
        `SELECT o.id, o.name, o.plan, o.credit_balance, m.role,
                (SELECT count(*) FROM projects p WHERE p.organization_id=o.id AND p.deleted_at IS NULL)::int AS project_count,
                (SELECT count(*) FROM licenses l WHERE l.organization_id=o.id)::int AS license_count
           FROM organization_members m JOIN organizations o ON o.id = m.organization_id
          WHERE m.user_id = $1 ORDER BY (m.role='owner') DESC, m.created_at ASC`,
        [id],
      )
    ).rows;
    return { user: rows[0], flags, organizations };
  });

  app.get('/admin/users/:id/activity', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.users.read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const q = PageQuery.parse(req.query);
    const { limit, offset } = pageBounds(q);
    const { rows } = await query(
      `SELECT id, action, summary, actor_label, actor_user_id, target_type, target_id, metadata, created_at
         FROM audit_logs
        WHERE actor_user_id = $1 OR (target_type = 'user' AND target_id = $1::text)
        ORDER BY created_at DESC LIMIT $2 OFFSET $3`,
      [id, limit, offset],
    );
    return { events: rows, page: q.page, pageSize: q.pageSize };
  });

  app.post('/admin/users/:id/suspend', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.users.suspend');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { reason } = z.object({ reason: z.string().min(3).max(500) }).parse(req.body);
    if (id === ctx.userId) throw new AppError('conflict', 'You cannot suspend your own account.');

    const target = (
      await query<{
        email: string;
        platform_role: string | null;
        is_platform_admin: boolean;
        status: string;
      }>(`SELECT email, platform_role, is_platform_admin, status FROM users WHERE id = $1`, [id])
    ).rows[0];
    if (!target) throw notFound('User');
    if (isPlatformOwnerEmail(target.email)) {
      throw new AppError('conflict', 'A permanent platform owner cannot be suspended.');
    }
    if (effectiveRole(target) === 'owner' && (await effectiveOwnerCount()) <= 1) {
      throw new AppError('conflict', 'The last platform owner cannot be suspended.');
    }

    await query(
      `UPDATE users SET status='suspended', suspended_at=now(), suspended_reason=$2, suspended_by=$3, updated_at=now()
        WHERE id=$1`,
      [id, reason, ctx.userId],
    );
    // Suspension immediately terminates active sessions.
    await query(`DELETE FROM user_sessions WHERE user_id = $1`, [id]);
    await adminAudit(
      ctx,
      'admin.user_suspended',
      `suspended user ${target.email}`,
      { type: 'user', id },
      { reason },
    );
    return { ok: true };
  });

  app.post('/admin/users/:id/restore', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.users.restore');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const target = (await query<{ email: string }>(`SELECT email FROM users WHERE id = $1`, [id]))
      .rows[0];
    if (!target) throw notFound('User');
    await query(
      `UPDATE users SET status='active', suspended_at=NULL, suspended_reason=NULL, suspended_by=NULL, updated_at=now()
        WHERE id=$1`,
      [id],
    );
    await adminAudit(ctx, 'admin.user_restored', `restored user ${target.email}`, {
      type: 'user',
      id,
    });
    return { ok: true };
  });

  app.patch('/admin/users/:id/role', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.admins.manage');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { platformRole } = z.object({ platformRole: z.enum(PLATFORM_ROLES) }).parse(req.body);

    const target = (
      await query<{ email: string; platform_role: string | null; is_platform_admin: boolean }>(
        `SELECT email, platform_role, is_platform_admin FROM users WHERE id = $1`,
        [id],
      )
    ).rows[0];
    if (!target) throw notFound('User');
    const targetCurrentRole = effectiveRole(target);

    const check = canChangePlatformRole({
      actorRole: ctx.platformRole,
      actorUserId: ctx.userId!,
      targetUserId: id,
      targetCurrentRole,
      nextRole: platformRole,
      ownerCount: await effectiveOwnerCount(),
    });
    if (!check.allowed)
      throw new AppError('conflict', check.reason ?? 'Role change not permitted.');
    // Allowlisted permanent owners cannot be demoted through the API.
    if (
      targetCurrentRole === 'owner' &&
      platformRole !== 'owner' &&
      isPlatformOwnerEmail(target.email)
    ) {
      throw new AppError('conflict', 'A permanent platform owner cannot be demoted.');
    }

    // Keep the legacy is_platform_admin flag in sync (owner ⇒ true, others ⇒ false).
    await query(
      `UPDATE users SET platform_role=$2, is_platform_admin=$3, updated_at=now() WHERE id=$1`,
      [id, platformRole, platformRole === 'owner'],
    );
    await adminAudit(
      ctx,
      'admin.user_role_changed',
      `changed platform role of ${target.email} from ${targetCurrentRole} to ${platformRole}`,
      { type: 'user', id },
      { from: targetCurrentRole, to: platformRole },
    );
    return { ok: true, platformRole };
  });

  app.post('/admin/users/:id/access', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.users.update');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const body = z
      .object({
        buildsDisabled: z.boolean().optional(),
        apiDisabled: z.boolean().optional(),
        projectCreationDisabled: z.boolean().optional(),
      })
      .parse(req.body);
    const target = (await query<{ email: string }>(`SELECT email FROM users WHERE id=$1`, [id]))
      .rows[0];
    if (!target) throw notFound('User');
    await query(
      `UPDATE users SET
         builds_disabled = COALESCE($2, builds_disabled),
         api_disabled = COALESCE($3, api_disabled),
         project_creation_disabled = COALESCE($4, project_creation_disabled),
         updated_at = now()
       WHERE id = $1`,
      [
        id,
        body.buildsDisabled ?? null,
        body.apiDisabled ?? null,
        body.projectCreationDisabled ?? null,
      ],
    );
    await adminAudit(
      ctx,
      'admin.user_access_changed',
      `updated account access for ${target.email}`,
      { type: 'user', id },
      body,
    );
    return { ok: true };
  });

  // Change a user's plan directly (from the Users view). Targets the user's
  // primary organization, or a specific one of their orgs via `organizationId`.
  app.patch('/admin/users/:id/plan', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.settings.manage');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { plan, organizationId } = z
      .object({ plan: z.enum(PLANS), organizationId: z.string().uuid().optional() })
      .parse(req.body);

    const target = (await query<{ email: string }>(`SELECT email FROM users WHERE id=$1`, [id]))
      .rows[0];
    if (!target) throw notFound('User');

    // Resolve which org to change: an explicit one the user belongs to, else the
    // user's primary (owned-first) organization.
    const orgRow = (
      await query<{ organization_id: string; name: string; plan: string }>(
        `SELECT o.id AS organization_id, o.name, o.plan
           FROM organization_members m JOIN organizations o ON o.id = m.organization_id
          WHERE m.user_id = $1 ${organizationId ? 'AND o.id = $2' : ''}
          ORDER BY (m.role='owner') DESC, m.created_at ASC LIMIT 1`,
        organizationId ? [id, organizationId] : [id],
      )
    ).rows[0];
    if (!orgRow)
      throw new AppError('conflict', 'This user has no organization to change a plan on.');

    await query(`UPDATE organizations SET plan=$2, updated_at=now() WHERE id=$1`, [
      orgRow.organization_id,
      plan,
    ]);
    await query(`UPDATE subscriptions SET plan=$2, updated_at=now() WHERE organization_id=$1`, [
      orgRow.organization_id,
      plan,
    ]);
    await adminAudit(
      ctx,
      'admin.setting_changed',
      `changed plan for ${target.email} (org ${orgRow.name}) from ${orgRow.plan} to ${plan}`,
      { type: 'user', id },
      { organizationId: orgRow.organization_id, from: orgRow.plan, to: plan as Plan },
    );
    return { ok: true, organizationId: orgRow.organization_id, plan };
  });

  app.post('/admin/users/:id/sessions/revoke', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.users.sessions.revoke');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const target = (await query<{ email: string }>(`SELECT email FROM users WHERE id=$1`, [id]))
      .rows[0];
    if (!target) throw notFound('User');
    const { rowCount } = await query(`DELETE FROM user_sessions WHERE user_id = $1`, [id]);
    await adminAudit(
      ctx,
      'admin.user_sessions_revoked',
      `revoked all sessions for ${target.email}`,
      { type: 'user', id },
      { revoked: rowCount },
    );
    return { ok: true, revoked: rowCount ?? 0 };
  });

  app.get('/admin/users/:id/notes', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.users.read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { rows } = await query(
      `SELECT id, body, author_label, created_at FROM admin_notes
        WHERE subject_type='user' AND subject_id=$1 ORDER BY created_at DESC LIMIT 200`,
      [id],
    );
    return { notes: rows };
  });

  app.post('/admin/users/:id/notes', async (req, reply) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.support.access');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { body } = z.object({ body: z.string().min(1).max(4000) }).parse(req.body);
    if (!(await query(`SELECT 1 FROM users WHERE id=$1`, [id])).rowCount) throw notFound('User');
    const { rows } = await query(
      `INSERT INTO admin_notes(subject_type, subject_id, author_user_id, author_label, body)
       VALUES ('user',$1,$2,$3,$4) RETURNING id, body, author_label, created_at`,
      [id, ctx.userId, ctx.actorLabel, body],
    );
    await adminAudit(ctx, 'admin.user_note_added', `added an internal note`, { type: 'user', id });
    return reply.status(201).send({ note: rows[0] });
  });

  app.post('/admin/users/:id/flags', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.users.update');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { flag, reason } = z
      .object({ flag: z.string().min(1).max(64), reason: z.string().max(500).optional() })
      .parse(req.body);
    if (!(await query(`SELECT 1 FROM users WHERE id=$1`, [id])).rowCount) throw notFound('User');
    await query(
      `INSERT INTO account_flags(user_id, flag, reason, created_by) VALUES ($1,$2,$3,$4)
       ON CONFLICT (user_id, flag) DO UPDATE SET reason = EXCLUDED.reason`,
      [id, flag, reason ?? null, ctx.userId],
    );
    await adminAudit(
      ctx,
      'admin.user_access_changed',
      `flagged user (${flag})`,
      { type: 'user', id },
      { flag, reason },
    );
    return { ok: true };
  });

  app.delete('/admin/users/:id/flags/:flag', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.users.update');
    const { id, flag } = z
      .object({ id: z.string().uuid(), flag: z.string().min(1).max(64) })
      .parse(req.params);
    await query(`DELETE FROM account_flags WHERE user_id=$1 AND flag=$2`, [id, flag]);
    await adminAudit(
      ctx,
      'admin.user_access_changed',
      `removed flag (${flag})`,
      { type: 'user', id },
      { flag },
    );
    return { ok: true };
  });

  // Grant/revoke legacy platform-owner flag kept for compatibility; role change
  // above is the primary path. Requires admins.manage (owner-only effectively).
  app.patch('/admin/users/:id/platform-admin', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.admins.manage');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { isPlatformAdmin } = z.object({ isPlatformAdmin: z.boolean() }).parse(req.body);
    if (ctx.platformRole !== 'owner') {
      throw new AppError(
        'forbidden',
        'Only a platform owner can grant or revoke platform ownership.',
      );
    }
    const target = (
      await query<{ email: string; platform_role: string | null; is_platform_admin: boolean }>(
        `SELECT email, platform_role, is_platform_admin FROM users WHERE id = $1`,
        [id],
      )
    ).rows[0];
    if (!target) throw notFound('User');
    if (!isPlatformAdmin && isPlatformOwnerEmail(target.email)) {
      throw new AppError(
        'conflict',
        'This account is a permanent platform owner and cannot be demoted.',
      );
    }
    if (
      !isPlatformAdmin &&
      effectiveRole(target) === 'owner' &&
      (await effectiveOwnerCount()) <= 1
    ) {
      throw new AppError('conflict', 'The last platform owner cannot be demoted.');
    }
    await query(
      `UPDATE users SET is_platform_admin=$1, platform_role=$3, updated_at=now() WHERE id=$2`,
      [isPlatformAdmin, id, isPlatformAdmin ? 'owner' : 'user'],
    );
    await adminAudit(
      ctx,
      isPlatformAdmin ? 'admin.platform_admin_granted' : 'admin.platform_admin_revoked',
      `${isPlatformAdmin ? 'granted' : 'revoked'} platform owner for ${target.email}`,
      { type: 'user', id },
    );
    return { ok: true };
  });

  app.delete('/admin/users/:id', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.users.delete');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { reason } = z.object({ reason: z.string().max(500).optional() }).parse(req.body ?? {});
    if (id === ctx.userId)
      throw new AppError('conflict', 'You cannot delete your own account here.');
    const target = (
      await query<{ email: string; platform_role: string | null; is_platform_admin: boolean }>(
        `SELECT email, platform_role, is_platform_admin FROM users WHERE id = $1`,
        [id],
      )
    ).rows[0];
    if (!target) throw notFound('User');
    if (isPlatformOwnerEmail(target.email))
      throw new AppError('conflict', 'A permanent platform owner cannot be deleted.');
    if (effectiveRole(target) === 'owner' && (await effectiveOwnerCount()) <= 1) {
      throw new AppError('conflict', 'The last platform owner cannot be deleted.');
    }
    await query(`DELETE FROM users WHERE id = $1`, [id]);
    await adminAudit(
      ctx,
      'admin.user_deleted',
      `deleted user ${target.email}`,
      { type: 'user', id },
      { reason },
    );
    return { ok: true };
  });

  // Bulk suspend/restore with partial-failure reporting.
  app.post('/admin/users/bulk', async (req) => {
    const ctx = req.auth!;
    const input = z
      .object({
        action: z.enum(['suspend', 'restore']),
        ids: z.array(z.string().uuid()).min(1).max(200),
        reason: z.string().min(3).max(500),
      })
      .parse(req.body);
    requirePlatformPermission(
      ctx,
      input.action === 'suspend' ? 'platform.users.suspend' : 'platform.users.restore',
    );

    const results: Array<{ id: string; ok: boolean; error?: string }> = [];
    for (const id of input.ids) {
      try {
        if (input.action === 'suspend') {
          if (id === ctx.userId) throw new Error('cannot suspend self');
          const t = (
            await query<{
              email: string;
              platform_role: string | null;
              is_platform_admin: boolean;
            }>(`SELECT email, platform_role, is_platform_admin FROM users WHERE id=$1`, [id])
          ).rows[0];
          if (!t) throw new Error('not found');
          if (isPlatformOwnerEmail(t.email)) throw new Error('permanent owner');
          if (effectiveRole(t) === 'owner' && (await effectiveOwnerCount()) <= 1)
            throw new Error('last owner');
          await query(
            `UPDATE users SET status='suspended', suspended_at=now(), suspended_reason=$2, suspended_by=$3 WHERE id=$1`,
            [id, input.reason, ctx.userId],
          );
          await query(`DELETE FROM user_sessions WHERE user_id=$1`, [id]);
        } else {
          if (!(await query(`SELECT 1 FROM users WHERE id=$1`, [id])).rowCount)
            throw new Error('not found');
          await query(
            `UPDATE users SET status='active', suspended_at=NULL, suspended_reason=NULL, suspended_by=NULL WHERE id=$1`,
            [id],
          );
        }
        results.push({ id, ok: true });
      } catch (e) {
        results.push({ id, ok: false, error: e instanceof Error ? e.message : 'failed' });
      }
    }
    await adminAudit(
      ctx,
      'admin.bulk_action',
      `bulk ${input.action} on ${results.filter((r) => r.ok).length}/${input.ids.length} user(s)`,
      undefined,
      {
        action: input.action,
        reason: input.reason,
        results,
      },
    );
    return { ok: true, action: input.action, results };
  });

  // ------------------------------------------------------- Platform projects
  app.get('/admin/projects', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.projects.read');
    const q = PageQuery.extend({
      owner: z.string().max(200).optional(),
      status: z.enum(['active', 'archived']).optional(),
    }).parse(req.query);
    const { limit, offset } = pageBounds(q);

    const params: unknown[] = [];
    const where: string[] = [];
    if (q.status === 'archived') where.push(`p.deleted_at IS NOT NULL`);
    else where.push(`p.deleted_at IS NULL`);
    if (q.search) {
      params.push(`%${q.search}%`);
      const s = `$${params.length}`;
      where.push(
        `(p.name ILIKE ${s} OR p.id::text ILIKE ${s} OR EXISTS (SELECT 1 FROM licenses l WHERE l.project_id = p.id AND l.id::text ILIKE ${s}))`,
      );
    }
    if (q.owner) {
      params.push(`%${q.owner}%`);
      const s = `$${params.length}`;
      where.push(`EXISTS (SELECT 1 FROM organization_members m JOIN users u ON u.id=m.user_id
        WHERE m.organization_id = p.organization_id AND m.role='owner' AND (u.email ILIKE ${s} OR u.id::text ILIKE ${s}))`);
    }
    const whereSql = `WHERE ${where.join(' AND ')}`;
    params.push(limit, offset);

    const { rows } = await query(
      `SELECT p.id, p.name, p.organization_id, p.created_at, p.updated_at, p.deleted_at,
              o.name AS organization_name, o.plan,
              (SELECT string_agg(u.email, ', ') FROM organization_members m JOIN users u ON u.id=m.user_id
                 WHERE m.organization_id=p.organization_id AND m.role='owner') AS owners,
              (SELECT count(*) FROM builds b WHERE b.project_id=p.id)::int AS build_count,
              (SELECT count(*) FROM licenses l WHERE l.project_id=p.id AND l.status='active')::int AS active_licenses,
              (SELECT max(b.created_at) FROM builds b WHERE b.project_id=p.id) AS last_build_at
         FROM projects p JOIN organizations o ON o.id = p.organization_id
        ${whereSql}
        ORDER BY p.updated_at DESC
        LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params,
    );
    const total = (
      await query<{ c: string }>(
        `SELECT count(*)::text AS c FROM projects p JOIN organizations o ON o.id=p.organization_id ${whereSql}`,
        params.slice(0, params.length - 2),
      )
    ).rows[0]?.c;
    return { projects: rows, page: q.page, pageSize: q.pageSize, total: Number(total ?? 0) };
  });

  // Controlled project ownership transfer: moves the project (and all of its
  // org-scoped data) to the target user's primary organization, in one
  // transaction. History/builds/licenses/usage/config are preserved.
  app.post('/admin/projects/:id/transfer', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.projects.transfer');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { targetUserId, reason } = z
      .object({ targetUserId: z.string().uuid(), reason: z.string().min(3).max(500) })
      .parse(req.body);

    const project = (
      await query<{ name: string; organization_id: string }>(
        `SELECT name, organization_id FROM projects WHERE id=$1`,
        [id],
      )
    ).rows[0];
    if (!project) throw notFound('Project');
    // Target's primary org = the first org they own, else their first membership.
    const targetOrg = (
      await query<{ organization_id: string }>(
        `SELECT organization_id FROM organization_members
          WHERE user_id=$1 ORDER BY (role='owner') DESC, created_at ASC LIMIT 1`,
        [targetUserId],
      )
    ).rows[0];
    if (!targetOrg)
      throw new AppError('conflict', 'The target user has no organization to receive the project.');
    if (targetOrg.organization_id === project.organization_id) {
      throw new AppError(
        'conflict',
        'The project already belongs to the target user’s organization.',
      );
    }

    await withTransaction(async (c) => {
      // Avoid a UNIQUE(organization_id, name) collision in the destination org.
      const collision = await c.query(
        `SELECT 1 FROM projects WHERE organization_id=$1 AND name=$2 AND id<>$3`,
        [targetOrg.organization_id, project.name, id],
      );
      const newName = collision.rowCount
        ? `${project.name} (transferred ${Date.now()})`
        : project.name;
      const dest = targetOrg.organization_id;
      // Move the project and every org-scoped dependent row so nothing is orphaned.
      await c.query(
        `UPDATE projects SET organization_id=$1, name=$2, updated_at=now() WHERE id=$3`,
        [dest, newName, id],
      );
      await c.query(`UPDATE protection_profiles SET organization_id=$1 WHERE project_id=$2`, [
        dest,
        id,
      ]);
      await c.query(`UPDATE uploads SET organization_id=$1 WHERE project_id=$2`, [dest, id]);
      await c.query(`UPDATE builds SET organization_id=$1 WHERE project_id=$2`, [dest, id]);
      await c.query(
        `UPDATE build_artifacts SET organization_id=$1 WHERE build_id IN (SELECT id FROM builds WHERE project_id=$2)`,
        [dest, id],
      );
      await c.query(`UPDATE signing_keys SET organization_id=$1 WHERE project_id=$2`, [dest, id]);
      await c.query(`UPDATE licenses SET organization_id=$1 WHERE project_id=$2`, [dest, id]);
      await c.query(
        `UPDATE license_activations SET organization_id=$1 WHERE license_id IN (SELECT id FROM licenses WHERE project_id=$2)`,
        [dest, id],
      );
      await c.query(`UPDATE api_keys SET organization_id=$1 WHERE project_id=$2`, [dest, id]);
    });

    await adminAudit(
      ctx,
      'admin.project_transferred',
      `transferred project ${project.name}`,
      { type: 'project', id },
      {
        fromOrg: project.organization_id,
        toOrg: targetOrg.organization_id,
        targetUserId,
        reason,
      },
    );
    return { ok: true, toOrganizationId: targetOrg.organization_id };
  });

  app.post('/admin/projects/:id/archive', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.projects.archive');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const p = (await query<{ name: string }>(`SELECT name FROM projects WHERE id=$1`, [id]))
      .rows[0];
    if (!p) throw notFound('Project');
    await query(
      `UPDATE projects SET deleted_at=now(), updated_at=now() WHERE id=$1 AND deleted_at IS NULL`,
      [id],
    );
    await adminAudit(ctx, 'admin.project_archived', `archived project ${p.name}`, {
      type: 'project',
      id,
    });
    return { ok: true };
  });

  app.post('/admin/projects/:id/restore', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.projects.restore');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const p = (await query<{ name: string }>(`SELECT name FROM projects WHERE id=$1`, [id]))
      .rows[0];
    if (!p) throw notFound('Project');
    await query(`UPDATE projects SET deleted_at=NULL, updated_at=now() WHERE id=$1`, [id]);
    await adminAudit(ctx, 'admin.project_restored', `restored project ${p.name}`, {
      type: 'project',
      id,
    });
    return { ok: true };
  });

  // ------------------------------------------------------ Platform pins
  app.get('/admin/pins', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.projects.read');
    const { rows } = await query(
      `SELECT p.id, p.name, p.organization_id, o.name AS organization_name
         FROM platform_project_pins pp
         JOIN projects p ON p.id = pp.project_id
         JOIN organizations o ON o.id = p.organization_id
        WHERE pp.user_id = $1 ORDER BY pp.created_at DESC LIMIT 50`,
      [ctx.userId],
    );
    return { pins: rows };
  });

  app.post('/admin/pins/:projectId', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.projects.read');
    const { projectId } = z.object({ projectId: z.string().uuid() }).parse(req.params);
    if (!(await query(`SELECT 1 FROM projects WHERE id=$1`, [projectId])).rowCount)
      throw notFound('Project');
    // Bounded: keep at most 50 pins per admin (drop the oldest beyond the cap).
    const count = Number(
      (
        await query<{ c: string }>(
          `SELECT count(*)::text AS c FROM platform_project_pins WHERE user_id=$1`,
          [ctx.userId],
        )
      ).rows[0]?.c ?? 0,
    );
    if (count >= 50) {
      await query(
        `DELETE FROM platform_project_pins WHERE user_id=$1 AND project_id IN (
           SELECT project_id FROM platform_project_pins WHERE user_id=$1 ORDER BY created_at ASC LIMIT 1)`,
        [ctx.userId],
      );
    }
    await query(
      `INSERT INTO platform_project_pins(user_id, project_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`,
      [ctx.userId, projectId],
    );
    return { ok: true };
  });

  app.delete('/admin/pins/:projectId', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.projects.read');
    const { projectId } = z.object({ projectId: z.string().uuid() }).parse(req.params);
    await query(`DELETE FROM platform_project_pins WHERE user_id=$1 AND project_id=$2`, [
      ctx.userId,
      projectId,
    ]);
    return { ok: true };
  });

  // ------------------------------------------------------------- Licenses
  app.get('/admin/licenses', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.licenses.read');
    const q = PageQuery.extend({ status: z.string().max(20).optional() }).parse(req.query);
    const { limit, offset } = pageBounds(q);
    const params: unknown[] = [];
    const where: string[] = [];
    if (q.search) {
      params.push(`%${q.search}%`);
      const s = `$${params.length}`;
      where.push(
        `(l.license_key ILIKE ${s} OR l.id::text ILIKE ${s} OR l.product ILIKE ${s} OR l.subject_ref ILIKE ${s} OR l.customer_name ILIKE ${s} OR l.name ILIKE ${s} OR p.name ILIKE ${s})`,
      );
    }
    if (q.status) {
      params.push(q.status);
      where.push(`l.status = $${params.length}`);
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    params.push(limit, offset);
    const { rows } = await query(
      `SELECT l.*, p.name AS project_name, o.name AS organization_name,
              (SELECT count(*) FROM license_activations a WHERE a.license_id=l.id AND a.status='active')::int AS active_activations,
              (SELECT count(*) FROM license_validations v WHERE v.license_id=l.id)::int AS total_validations,
              (SELECT count(*) FROM license_security_events e WHERE e.license_id=l.id)::int AS total_security_events
         FROM licenses l LEFT JOIN projects p ON p.id=l.project_id LEFT JOIN organizations o ON o.id=l.organization_id
        ${whereSql} ORDER BY l.created_at DESC LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params,
    );
    return { licenses: rows, page: q.page, pageSize: q.pageSize };
  });

  app.get('/admin/licenses/:id/workspace', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.licenses.read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    return readLicenseWorkspace(id);
  });

  app.post('/admin/licenses/:id/:action', async (req) => {
    const ctx = req.auth!;
    const { id, action } = z
      .object({
        id: z.string().uuid(),
        action: z.enum(['revoke', 'reactivate', 'reset_activation']),
      })
      .parse(req.params);
    const permByAction = {
      revoke: 'platform.licenses.revoke',
      reactivate: 'platform.licenses.reactivate',
      reset_activation: 'platform.licenses.reset_activation',
    } as const;
    requirePlatformPermission(ctx, permByAction[action]);
    const lic = (
      await query<{ license_key: string; organization_id: string }>(
        `SELECT license_key, organization_id FROM licenses WHERE id=$1`,
        [id],
      )
    ).rows[0];
    if (!lic) throw notFound('License');
    if (action === 'reset_activation') {
      // Clear enrollment so the same server can activate again. Marking every row
      // deactivated would permanently block those fingerprints at activation.
      await withTransaction(async (client) => {
        await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [id]);
        await client.query(`DELETE FROM license_activations WHERE license_id=$1`, [id]);
      });
    } else {
      await query(`UPDATE licenses SET status=$2, updated_at=now() WHERE id=$1`, [
        id,
        action === 'revoke' ? 'revoked' : 'active',
      ]);
    }
    await adminAudit(
      { ...ctx, organizationId: lic.organization_id },
      'admin.license_action',
      `${action} license ${lic.license_key}`,
      { type: 'license', id },
      { action },
    );
    return { ok: true, action };
  });

  // -------------------------------------------------------------- Builds
  app.get('/admin/recovery/metrics', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.builds.read');
    const row = (
      await query<Record<string, string | null>>(
        `SELECT
        (SELECT count(*)::text FROM tamper_recovery_jobs) AS tamper_events_total,
        (SELECT count(*)::text FROM tamper_recovery_nonces) AS accepted_recovery_requests_total,
        (SELECT count(*)::text FROM tamper_recovery_jobs WHERE status='installed') AS recovery_success_total,
        (SELECT count(*)::text FROM tamper_recovery_jobs WHERE status='failed') AS recovery_failure_total,
        (SELECT count(*)::text FROM builds WHERE recovery_of IS NOT NULL AND status='failed'
           AND (stage='validating' OR error_code ILIKE '%valid%')) AS recovery_validation_failure_total,
        (SELECT count(*)::text FROM builds WHERE recovery_of IS NOT NULL AND duration_ms IS NOT NULL)
          AS recovery_build_duration_samples,
        (SELECT avg(duration_ms)::text FROM builds WHERE recovery_of IS NOT NULL AND duration_ms IS NOT NULL)
          AS recovery_build_duration_avg_ms`,
      )
    ).rows[0]!;
    const processMetrics = recoveryProcessMetrics();
    return {
      tamper_events_total: Number(row.tamper_events_total),
      accepted_recovery_requests_total: Number(row.accepted_recovery_requests_total),
      recovery_requests_total: processMetrics.recovery_requests_total,
      recovery_rate_limited_total: processMetrics.recovery_rate_limited_total,
      recovery_signature_failure_total: processMetrics.recovery_signature_failure_total,
      process_since: processMetrics.since,
      recovery_success_total: Number(row.recovery_success_total),
      recovery_failure_total: Number(row.recovery_failure_total),
      recovery_validation_failure_total: Number(row.recovery_validation_failure_total),
      recovery_build_duration: {
        samples: Number(row.recovery_build_duration_samples),
        avg_ms:
          row.recovery_build_duration_avg_ms == null
            ? null
            : Number(row.recovery_build_duration_avg_ms),
      },
    };
  });

  app.get('/admin/builds', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.builds.read');
    const q = PageQuery.extend({ status: z.string().max(20).optional() }).parse(req.query);
    const { limit, offset } = pageBounds(q);
    const params: unknown[] = [];
    const where: string[] = [];
    if (q.search) {
      params.push(`%${q.search}%`);
      const s = `$${params.length}`;
      where.push(`(b.id::text ILIKE ${s} OR p.name ILIKE ${s})`);
    }
    if (q.status) {
      params.push(q.status);
      where.push(`b.status = $${params.length}`);
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    params.push(limit, offset);
    const { rows } = await query(
      `SELECT b.id, b.build_number, b.status, b.stage, b.version, b.duration_ms, b.error_code,
              b.created_at, b.finished_at, b.project_id, p.name AS project_name, b.organization_id
         FROM builds b LEFT JOIN projects p ON p.id=b.project_id
        ${whereSql} ORDER BY b.created_at DESC LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params,
    );
    return { builds: rows, page: q.page, pageSize: q.pageSize };
  });

  app.post('/admin/builds/:id/cancel', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.builds.cancel');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { rows } = await query(
      `UPDATE builds SET status='cancelled', finished_at=now()
        WHERE id=$1 AND status IN ('queued','running') RETURNING id, build_number`,
      [id],
    );
    if (!rows[0])
      throw new AppError('conflict', 'Build is not cancellable (already finished or not found).');
    await adminAudit(
      ctx,
      'admin.build_action',
      `cancelled build #${rows[0].build_number}`,
      { type: 'build', id },
      { action: 'cancel' },
    );
    return { ok: true };
  });

  // ------------------------------------------------------ Credits / usage
  app.get('/admin/credits', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.credits.read');
    const q = PageQuery.parse(req.query);
    const { limit, offset } = pageBounds(q);
    const params: unknown[] = [];
    let whereSql = '';
    if (q.search) {
      params.push(`%${q.search}%`);
      whereSql = `WHERE o.name ILIKE $1 OR o.id::text ILIKE $1`;
    }
    params.push(limit, offset);
    const { rows } = await query(
      `SELECT o.id, o.name, o.plan, o.credit_balance FROM organizations o
        ${whereSql} ORDER BY o.credit_balance DESC LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params,
    );
    return { organizations: rows, page: q.page, pageSize: q.pageSize };
  });

  app.post('/admin/credits/:orgId/adjust', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.credits.adjust');
    const { orgId } = z.object({ orgId: z.string().uuid() }).parse(req.params);
    const { amount, reason } = z
      .object({ amount: z.number().finite(), reason: z.string().min(3).max(500) })
      .parse(req.body);

    const result = await withTransaction(async (c) => {
      const org = (
        await c.query<{ name: string; credit_balance: string }>(
          `SELECT name, credit_balance FROM organizations WHERE id=$1 FOR UPDATE`,
          [orgId],
        )
      ).rows[0];
      if (!org) throw notFound('Organization');
      const prev = Number(org.credit_balance);
      const next = prev + amount;
      await c.query(`UPDATE organizations SET credit_balance=$2, updated_at=now() WHERE id=$1`, [
        orgId,
        next,
      ]);
      await c.query(
        `INSERT INTO credit_adjustments(organization_id, actor_user_id, actor_label, amount, previous_balance, new_balance, reason)
         VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [orgId, ctx.userId, ctx.actorLabel, amount, prev, next, reason],
      );
      return { name: org.name, prev, next };
    });
    await adminAudit(
      ctx,
      'admin.credits_adjusted',
      `adjusted credits for ${result.name} by ${amount}`,
      { type: 'organization', id: orgId },
      {
        amount,
        previousBalance: result.prev,
        newBalance: result.next,
        reason,
      },
    );
    return { ok: true, previousBalance: result.prev, newBalance: result.next };
  });

  app.get('/admin/credits/:orgId/history', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.credits.read');
    const { orgId } = z.object({ orgId: z.string().uuid() }).parse(req.params);
    const { rows } = await query(
      `SELECT id, actor_label, amount, previous_balance, new_balance, reason, created_at
         FROM credit_adjustments WHERE organization_id=$1 ORDER BY created_at DESC LIMIT 200`,
      [orgId],
    );
    return { adjustments: rows };
  });

  // ------------------------------------------------------------- Audit log
  app.get('/admin/audit', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.audit.read');
    const q = PageQuery.extend({
      action: z.string().max(64).optional(),
      actorUserId: z.string().uuid().optional(),
    }).parse(req.query);
    const { limit, offset } = pageBounds(q);
    const params: unknown[] = [];
    const where: string[] = [];
    if (q.action) {
      params.push(q.action);
      where.push(`action = $${params.length}`);
    }
    if (q.actorUserId) {
      params.push(q.actorUserId);
      where.push(`actor_user_id = $${params.length}`);
    }
    if (q.search) {
      params.push(`%${q.search}%`);
      where.push(`summary ILIKE $${params.length}`);
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    params.push(limit, offset);
    const { rows } = await query(
      `SELECT id, organization_id, actor_user_id, actor_label, action, summary, target_type, target_id, metadata, created_at
         FROM audit_logs ${whereSql} ORDER BY created_at DESC LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params,
    );
    return { events: rows, page: q.page, pageSize: q.pageSize };
  });

  // ------------------------------------------------------------- Security
  app.get('/admin/security', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.security.read');
    const { rows } = await query(
      `SELECT action, count(*)::int AS count, max(created_at) AS last_seen
         FROM audit_logs
        WHERE action IN ('auth.login_failed','admin.user_suspended','license.revoked','admin.user_deleted')
          AND created_at >= now() - interval '30 days'
        GROUP BY action ORDER BY count DESC`,
    );
    return { events: rows };
  });

  // ------------------------------------------------------------ Administrators
  app.get('/admin/administrators', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.admins.read');
    const { rows } = await query(
      `SELECT u.id, u.email, u.name, u.platform_role, u.is_platform_admin, u.status, u.created_at, u.last_login_at
         FROM users u
        WHERE u.platform_role <> 'user' OR u.is_platform_admin
        ORDER BY u.created_at ASC`,
    );
    return { administrators: rows };
  });

  app.get('/admin/administrators/:id/activity', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.admins.read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const q = PageQuery.parse(req.query);
    const { limit, offset } = pageBounds(q);
    const { rows } = await query(
      `SELECT id, action, summary, target_type, target_id, metadata, created_at
         FROM audit_logs WHERE actor_user_id=$1 ORDER BY created_at DESC LIMIT $2 OFFSET $3`,
      [id, limit, offset],
    );
    return { events: rows, page: q.page, pageSize: q.pageSize };
  });

  // ------------------------------------------------------------- Settings
  app.get('/admin/settings', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.settings.read');
    const { rows } = await query(
      `SELECT key, value, updated_at FROM platform_settings ORDER BY key`,
    );
    return { settings: rows };
  });

  app.put('/admin/settings/:key', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.settings.manage');
    const { key } = z.object({ key: z.string().min(1).max(64) }).parse(req.params);
    const { value } = z.object({ value: z.unknown() }).parse(req.body);
    await query(
      `INSERT INTO platform_settings(key, value, updated_by) VALUES ($1,$2,$3)
       ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_by=EXCLUDED.updated_by, updated_at=now()`,
      [key, JSON.stringify(value ?? null), ctx.userId],
    );
    await adminAudit(
      ctx,
      'admin.setting_changed',
      `changed platform setting ${key}`,
      { type: 'setting', id: key },
      { key },
    );
    return { ok: true };
  });

  // -------------------------------------------------- Support access sessions
  app.post('/admin/support/start', async (req, reply) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.support.access');
    const { targetUserId, reason } = z
      .object({ targetUserId: z.string().uuid(), reason: z.string().min(3).max(500) })
      .parse(req.body);
    const target = (
      await query<{ email: string; platform_role: string | null; is_platform_admin: boolean }>(
        `SELECT email, platform_role, is_platform_admin FROM users WHERE id=$1`,
        [targetUserId],
      )
    ).rows[0];
    if (!target) throw notFound('User');
    // Never allow support access to an equal/higher platform tier (no escalation).
    if (effectiveRole(target) !== 'user') {
      throw new AppError(
        'forbidden',
        'Support access is only permitted for ordinary user accounts.',
      );
    }
    const { rows } = await query(
      `INSERT INTO support_sessions(admin_user_id, target_user_id, reason) VALUES ($1,$2,$3) RETURNING id, started_at`,
      [ctx.userId, targetUserId, reason],
    );
    await adminAudit(
      ctx,
      'admin.support_access_started',
      `started support access for ${target.email}`,
      { type: 'user', id: targetUserId },
      {
        reason,
        supportSessionId: rows[0].id,
      },
    );
    return reply.status(201).send({ supportSession: rows[0] });
  });

  app.post('/admin/support/:id/end', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.support.access');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { rows } = await query(
      `UPDATE support_sessions SET ended_at=now() WHERE id=$1 AND admin_user_id=$2 AND ended_at IS NULL
        RETURNING target_user_id`,
      [id, ctx.userId],
    );
    if (!rows[0]) throw notFound('Support session');
    await adminAudit(
      ctx,
      'admin.support_access_ended',
      `ended support access`,
      { type: 'user', id: rows[0].target_user_id },
      { supportSessionId: id },
    );
    return { ok: true };
  });

  // ------------------------------------------------------------- Plans
  // View the plan → protection-capability mapping (effective = defaults merged
  // with any owner-set overrides). Plans are platform-managed; customers cannot
  // change their plan's protection settings.
  app.get('/admin/plans', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.settings.read');
    const overrides = await loadPlanOverrides();
    return {
      plans: PLANS.map((p) => planProtectionSummary(p, overrides)),
      allCapabilities: PROTECTION_CAPABILITIES,
    };
  });

  // Edit the capabilities a plan grants (owner/admin via settings.manage). This
  // replaces the built-in default for that plan and takes effect on new builds.
  app.put('/admin/plans/:plan', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.settings.manage');
    const { plan } = z.object({ plan: z.enum(PLANS) }).parse(req.params);
    const { capabilities } = z
      .object({ capabilities: z.array(z.enum(PROTECTION_CAPABILITIES)) })
      .parse(req.body);
    const overrides = await loadPlanOverrides();
    const next = { ...overrides, [plan]: [...new Set(capabilities)] };
    await query(
      `INSERT INTO platform_settings(key, value, updated_by) VALUES ($1,$2,$3)
       ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_by=EXCLUDED.updated_by, updated_at=now()`,
      [PLAN_PROTECTION_SETTING, JSON.stringify(next), ctx.userId],
    );
    await adminAudit(
      ctx,
      'admin.setting_changed',
      `updated protection capabilities for plan ${plan}`,
      { type: 'plan', id: plan },
      {
        plan,
        capabilities: next[plan],
      },
    );
    return { ok: true, plan, capabilities: next[plan] };
  });

  // Reset a plan back to its built-in default capabilities.
  app.delete('/admin/plans/:plan', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.settings.manage');
    const { plan } = z.object({ plan: z.enum(PLANS) }).parse(req.params);
    const overrides = await loadPlanOverrides();
    delete overrides[plan];
    await query(
      `INSERT INTO platform_settings(key, value, updated_by) VALUES ($1,$2,$3)
       ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_by=EXCLUDED.updated_by, updated_at=now()`,
      [PLAN_PROTECTION_SETTING, JSON.stringify(overrides), ctx.userId],
    );
    await adminAudit(
      ctx,
      'admin.setting_changed',
      `reset protection capabilities for plan ${plan} to default`,
      { type: 'plan', id: plan },
      { plan },
    );
    return { ok: true, plan };
  });

  // Assign an organization to a plan (owners/admins). This is how platform staff
  // "manage plans" for customers; the plan then governs their build protection.
  app.patch('/admin/organizations/:id/plan', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.settings.manage');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { plan } = z.object({ plan: z.enum(PLANS) }).parse(req.body);
    const org = (
      await query<{ name: string; plan: string }>(
        `SELECT name, plan FROM organizations WHERE id=$1`,
        [id],
      )
    ).rows[0];
    if (!org) throw notFound('Organization');
    await query(`UPDATE organizations SET plan=$2, updated_at=now() WHERE id=$1`, [id, plan]);
    // Keep the subscription row (if any) consistent.
    await query(`UPDATE subscriptions SET plan=$2, updated_at=now() WHERE organization_id=$1`, [
      id,
      plan,
    ]);
    await adminAudit(
      ctx,
      'admin.setting_changed',
      `changed plan for ${org.name} from ${org.plan} to ${plan}`,
      { type: 'organization', id },
      {
        from: org.plan,
        to: plan as Plan,
      },
    );
    return { ok: true, plan };
  });

  // -------------------------------------------- Organizations (existing + role)
  app.get('/admin/organizations', async (req) => {
    requirePlatformPermission(req.auth!, 'platform.projects.read');
    const { rows } = await query(
      `SELECT o.id, o.name, o.slug, o.plan, o.credit_balance, o.created_at,
              s.status AS subscription_status,
              (SELECT count(*) FROM organization_members m WHERE m.organization_id=o.id)::int AS member_count,
              (SELECT count(*) FROM projects p WHERE p.organization_id=o.id AND p.deleted_at IS NULL)::int AS project_count,
              (SELECT count(*) FROM licenses l WHERE l.organization_id=o.id)::int AS license_count,
              (SELECT string_agg(u.email, ', ') FROM organization_members m JOIN users u ON u.id=m.user_id
                 WHERE m.organization_id=o.id AND m.role='owner') AS owners
         FROM organizations o
         LEFT JOIN subscriptions s ON s.organization_id = o.id
        ORDER BY o.created_at DESC LIMIT 500`,
    );
    return { organizations: rows };
  });

  app.delete('/admin/organizations/:id', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.projects.delete');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const org = (await query<{ name: string }>(`SELECT name FROM organizations WHERE id=$1`, [id]))
      .rows[0];
    if (!org) throw notFound('Organization');
    await query(`DELETE FROM organizations WHERE id=$1`, [id]);
    await adminAudit(
      ctx,
      'admin.organization_deleted',
      `deleted organization ${org.name}`,
      { type: 'organization', id },
      { organizationName: org.name },
    );
    return { ok: true };
  });

  void platformPermissionsFor; // (exported for the frontend via /auth/me)
}
