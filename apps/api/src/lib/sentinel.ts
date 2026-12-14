import { query } from '@bastion/database';
import { AppError, roleHas, type Permission } from '@bastion/shared';
import { sentinelConfig, planLimits } from '@bastion/sentinel';
import type { AuthContext } from './context.js';

export async function sentinelAccess(
  ctx: AuthContext,
  permission: Permission = 'sentinel:read',
  allowSuspended = false,
) {
  const config = sentinelConfig();
  if (!config.enabled) throw new AppError('forbidden', 'Sentinel is disabled in this deployment.');
  if (ctx.kind === 'apikey') {
    if (ctx.apiKeyProjectId || !ctx.apiKeyScopes?.includes(permission) ||
        !ctx.apiKeyIssuerRole || !roleHas(ctx.apiKeyIssuerRole, permission))
      throw new AppError('forbidden', 'A Sentinel scope on an organization-wide key is required.');
  } else {
    const membership = (
      await query<{ role: 'owner' | 'admin' | 'developer' | 'viewer' }>(
        'SELECT role FROM organization_members WHERE organization_id=$1 AND user_id=$2',
        [ctx.organizationId, ctx.userId],
      )
    ).rows[0];
    if (!membership || !roleHas(membership.role, permission))
      throw new AppError(
        'forbidden',
        'This organization role cannot perform the Sentinel operation.',
      );
  }
  // Separate enrollment; never reads or spends Protect credit balances.
  await query(
    'INSERT INTO sentinel_entitlements(organization_id) VALUES($1) ON CONFLICT DO NOTHING',
    [ctx.organizationId],
  );
  const entitlement = (
    await query<{
      plan: 'developer' | 'professional' | 'enterprise';
      status: string;
      ai_consent_at: string | null;
    }>('SELECT * FROM sentinel_entitlements WHERE organization_id=$1', [ctx.organizationId])
  ).rows[0]!;
  if (entitlement.status !== 'active' && !allowSuspended)
    throw new AppError('forbidden', 'Sentinel access is suspended.');
  return { config, entitlement, limits: planLimits(entitlement.plan) };
}
