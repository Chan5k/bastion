import type { RouteRegistrar } from '../lib/route-registrar.js';
import { z } from 'zod';
import { PLAN_LIMITS, type Plan } from '@bastion/shared';
import { query } from '@bastion/database';
import { projectScopeId, requireOrganizationScope, requirePermission } from '../lib/context.js';

/** Audit log, billing/usage, and org overview. */
export async function miscRoutes(app: RouteRegistrar): Promise<void> {
  app.get('/audit', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'security:read');
    requireOrganizationScope(ctx, 'read organization audit logs');
    const q = z.object({ limit: z.coerce.number().int().min(1).max(200).default(100) }).parse(req.query);
    const { rows } = await query(
      `SELECT action, summary, actor_label, target_type, target_id, created_at
         FROM audit_logs WHERE organization_id=$1 ORDER BY created_at DESC LIMIT $2`,
      [ctx.organizationId, q.limit],
    );
    return { entries: rows };
  });

  app.get('/billing', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'billing:read');
    requireOrganizationScope(ctx, 'read organization billing');
    const sub = (
      await query(
        `SELECT plan, status, current_period_end FROM subscriptions WHERE organization_id=$1`,
        [ctx.organizationId],
      )
    ).rows[0];
    const plan: Plan = sub?.plan ?? 'free';

    // Current-month usage rollups.
    const period = new Date();
    period.setUTCDate(1);
    const monthStart = period.toISOString().slice(0, 10);
    const usage = await query<{ metric: string; total: string }>(
      `SELECT metric, sum(quantity)::text AS total FROM usage_records
        WHERE organization_id=$1 AND period=$2 GROUP BY metric`,
      [ctx.organizationId, monthStart],
    );
    const counts = await query<{ projects: string; members: string }>(
      `SELECT
         (SELECT count(*) FROM projects WHERE organization_id=$1) AS projects,
         (SELECT count(*) FROM organization_members WHERE organization_id=$1) AS members`,
      [ctx.organizationId],
    );
    return {
      plan,
      status: sub?.status ?? 'active',
      currentPeriodEnd: sub?.current_period_end ?? null,
      limits: PLAN_LIMITS[plan],
      usage: Object.fromEntries(usage.rows.map((r) => [r.metric, Number(r.total)])),
      counts: {
        projects: Number(counts.rows[0]?.projects ?? 0),
        members: Number(counts.rows[0]?.members ?? 0),
      },
    };
  });

  app.get('/overview', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:read');
    const scopedProjectId = projectScopeId(ctx);
    const stats = await query<{
      projects: string;
      builds_30d: string;
      active_licenses: string;
      failed_builds_7d: string;
    }>(
      `SELECT
        (SELECT count(*) FROM projects WHERE organization_id=$1 AND ($2::uuid IS NULL OR id=$2)) AS projects,
        (SELECT count(*) FROM builds WHERE organization_id=$1 AND ($2::uuid IS NULL OR project_id=$2) AND created_at > now()-interval '30 days') AS builds_30d,
        (SELECT count(*) FROM licenses WHERE organization_id=$1 AND ($2::uuid IS NULL OR project_id=$2) AND status='active') AS active_licenses,
        (SELECT count(*) FROM builds WHERE organization_id=$1 AND ($2::uuid IS NULL OR project_id=$2) AND status='failed' AND created_at > now()-interval '7 days') AS failed_builds_7d`,
      [ctx.organizationId, scopedProjectId],
    );
    const recentBuilds = await query(
      `SELECT b.id, b.build_number, b.status, b.stage, b.created_at, p.name AS project_name
         FROM builds b JOIN projects p ON p.id=b.project_id
        WHERE b.organization_id=$1 AND ($2::uuid IS NULL OR b.project_id=$2)
        ORDER BY b.created_at DESC LIMIT 8`,
      [ctx.organizationId, scopedProjectId],
    );
    return { stats: stats.rows[0], recentBuilds: recentBuilds.rows };
  });
}
