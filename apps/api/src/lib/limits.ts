import { AppError, PLAN_LIMITS, type Plan } from '@bastion/shared';
import { query } from '@bastion/database';

/** Server-side plan enforcement. Called before creating limited resources. */

async function orgPlan(orgId: string): Promise<Plan> {
  const { rows } = await query<{ plan: Plan }>(`SELECT plan FROM organizations WHERE id = $1`, [
    orgId,
  ]);
  return rows[0]?.plan ?? 'free';
}

export async function assertCanCreateProject(
  orgId: string,
  plan: Plan,
  read: typeof query = query,
): Promise<void> {
  const limits = PLAN_LIMITS[plan];
  // Trashed projects don't consume quota — they can be purged to free the slot.
  const { rows } = await read<{ count: string }>(
    `SELECT count(*)::text FROM projects WHERE organization_id = $1 AND deleted_at IS NULL`,
    [orgId],
  );
  if (Number(rows[0]?.count ?? 0) >= limits.maxProjects) {
    throw new AppError('plan_limit_exceeded', 'Project limit reached for your plan.', {
      suggestion: 'Upgrade your plan or delete an existing project.',
      details: { limit: limits.maxProjects },
    });
  }
}

export async function assertCanAddMember(orgId: string): Promise<void> {
  const limits = PLAN_LIMITS[await orgPlan(orgId)];
  const { rows } = await query<{ count: string }>(
    `SELECT count(*)::text FROM organization_members WHERE organization_id = $1`,
    [orgId],
  );
  if (Number(rows[0]?.count ?? 0) >= limits.maxTeamMembers) {
    throw new AppError('plan_limit_exceeded', 'Team member limit reached for your plan.', {
      suggestion: 'Upgrade your plan to invite more members.',
      details: { limit: limits.maxTeamMembers },
    });
  }
}

export async function assertCanActivate(orgId: string): Promise<void> {
  const limits = PLAN_LIMITS[await orgPlan(orgId)];
  const { rows } = await query<{ count: string }>(
    `SELECT count(*)::text FROM license_activations
      WHERE organization_id = $1 AND status = 'active'`,
    [orgId],
  );
  if (Number(rows[0]?.count ?? 0) >= limits.maxLicenseActivations) {
    throw new AppError('plan_limit_exceeded', 'License activation limit reached for your plan.', {
      suggestion: 'Upgrade your plan to allow more concurrent activations.',
      details: { limit: limits.maxLicenseActivations },
    });
  }
}
