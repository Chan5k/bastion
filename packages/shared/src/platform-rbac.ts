/**
 * PLATFORM-level RBAC — distinct from the per-organization RBAC in rbac.ts.
 *
 * An organization role (owner/admin/developer/viewer) is powerful only INSIDE
 * one organization. A PLATFORM role governs cross-organization Bastion staff
 * administration (the /admin surface). The two never mix: a normal org owner is
 * a platform `user` and has zero platform-admin access.
 *
 * Enforcement is by EXPLICIT permission (platform.<area>.<action>), not by
 * scattering role string comparisons through the code. Routes call
 * requirePlatformPermission(ctx, 'platform.users.suspend'); the role→permission
 * matrix below is the single source of truth.
 */

export const PLATFORM_ROLES = ['owner', 'admin', 'support', 'analyst', 'user'] as const;
export type PlatformRole = (typeof PLATFORM_ROLES)[number];

export const PLATFORM_PERMISSIONS = [
  // Users
  'platform.users.read',
  'platform.users.update',
  'platform.users.suspend',
  'platform.users.restore',
  'platform.users.delete',
  'platform.users.sessions.revoke',
  // Projects
  'platform.projects.read',
  'platform.projects.update',
  'platform.projects.transfer',
  'platform.projects.archive',
  'platform.projects.restore',
  'platform.projects.delete',
  // Licenses (uses the existing licensing implementation)
  'platform.licenses.read',
  'platform.licenses.create',
  'platform.licenses.revoke',
  'platform.licenses.reactivate',
  'platform.licenses.extend',
  'platform.licenses.reset_activation',
  // Builds
  'platform.builds.read',
  'platform.builds.cancel',
  'platform.builds.retry',
  'platform.builds.inspect',
  // Credits / usage
  'platform.credits.read',
  'platform.credits.adjust',
  // Security + audit
  'platform.security.read',
  'platform.audit.read',
  'platform.audit.export',
  // Administrators + settings
  'platform.admins.read',
  'platform.admins.manage',
  'platform.settings.read',
  'platform.settings.manage',
  // Controlled support access (impersonation-lite)
  'platform.support.access',
] as const;
export type PlatformPermission = (typeof PLATFORM_PERMISSIONS)[number];

// ANALYST — strictly read-only across the platform.
const ANALYST: PlatformPermission[] = [
  'platform.users.read',
  'platform.projects.read',
  'platform.licenses.read',
  'platform.builds.read',
  'platform.builds.inspect',
  'platform.credits.read',
  'platform.security.read',
  'platform.audit.read',
  'platform.audit.export',
  'platform.admins.read',
  'platform.settings.read',
];

// SUPPORT — analyst reads plus a small set of NON-destructive support actions.
// Deliberately excludes suspend/delete/revoke/credit-adjust/role-management.
const SUPPORT: PlatformPermission[] = [
  ...ANALYST,
  'platform.support.access',
  'platform.users.sessions.revoke',
  'platform.licenses.reactivate',
  'platform.licenses.reset_activation',
];

// ADMIN — broad operational control, but NOT ownership-layer or platform-security
// controls: no admins.manage (create/change owners/roles) and no settings.manage
// (disabling platform-wide protections). Enforced here AND by owner-protection.
const ADMIN: PlatformPermission[] = [
  ...SUPPORT,
  'platform.users.update',
  'platform.users.suspend',
  'platform.users.restore',
  'platform.users.delete',
  'platform.projects.update',
  'platform.projects.transfer',
  'platform.projects.archive',
  'platform.projects.restore',
  'platform.projects.delete',
  'platform.licenses.create',
  'platform.licenses.revoke',
  'platform.licenses.extend',
  'platform.builds.cancel',
  'platform.builds.retry',
  'platform.credits.adjust',
];

// OWNER — every platform permission.
const OWNER: PlatformPermission[] = [...PLATFORM_PERMISSIONS];

const MATRIX: Record<PlatformRole, ReadonlySet<PlatformPermission>> = {
  owner: new Set(OWNER),
  admin: new Set(ADMIN),
  support: new Set(SUPPORT),
  analyst: new Set(ANALYST),
  user: new Set<PlatformPermission>(), // ordinary users have NO platform-admin access
};

export const platformRoleHas = (role: PlatformRole, permission: PlatformPermission): boolean =>
  MATRIX[role].has(permission);

export const platformPermissionsFor = (role: PlatformRole): PlatformPermission[] => [...MATRIX[role]];

/** Ordering for "can this actor manage that target's platform role". */
export const PLATFORM_ROLE_RANK: Record<PlatformRole, number> = {
  user: 0,
  analyst: 1,
  support: 2,
  admin: 3,
  owner: 4,
};

/** Any non-`user` platform role is platform staff (may reach read admin surfaces). */
export const isPlatformStaff = (role: PlatformRole): boolean => role !== 'user';

/**
 * God-mode tier: owner/admin act as owner of any organization for the existing
 * org-scoped routes (cross-org management). support/analyst do NOT — they use
 * the dedicated, permission-gated /admin read endpoints only.
 */
export const isPlatformSuperuser = (role: PlatformRole): boolean =>
  role === 'owner' || role === 'admin';

export interface PlatformRoleChangeCheck {
  allowed: boolean;
  reason?: string;
}

/**
 * Decide whether `actor` may set `target`'s platform role to `next`, given how
 * many OWNERs currently exist. Encodes the ownership-protection invariants:
 *   - only an OWNER may grant/alter the `owner` role (admins cannot create owners
 *     or promote themselves),
 *   - the LAST remaining owner cannot be demoted (or suspended/deleted elsewhere),
 *   - managing roles at all requires platform.admins.manage.
 */
export function canChangePlatformRole(params: {
  actorRole: PlatformRole;
  actorUserId: string;
  targetUserId: string;
  targetCurrentRole: PlatformRole;
  nextRole: PlatformRole;
  ownerCount: number;
}): PlatformRoleChangeCheck {
  const { actorRole, actorUserId, targetUserId, targetCurrentRole, nextRole, ownerCount } = params;

  if (!platformRoleHas(actorRole, 'platform.admins.manage')) {
    return { allowed: false, reason: 'You do not have permission to manage platform roles.' };
  }
  // Granting or removing OWNER is reserved for existing owners.
  if ((nextRole === 'owner' || targetCurrentRole === 'owner') && actorRole !== 'owner') {
    return { allowed: false, reason: 'Only a platform owner can grant or change the owner role.' };
  }
  // Never demote the final owner.
  if (targetCurrentRole === 'owner' && nextRole !== 'owner' && ownerCount <= 1) {
    return { allowed: false, reason: 'The last platform owner cannot be demoted.' };
  }
  // An actor cannot escalate themselves above their current role.
  if (targetUserId === actorUserId && PLATFORM_ROLE_RANK[nextRole] > PLATFORM_ROLE_RANK[actorRole]) {
    return { allowed: false, reason: 'You cannot elevate your own platform role.' };
  }
  return { allowed: true };
}
