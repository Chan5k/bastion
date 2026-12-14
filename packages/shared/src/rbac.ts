/**
 * Role-based access control. Roles are per-organization membership roles.
 * Permission checks are enforced server-side on every mutating route — the
 * frontend uses the same table only to hide controls, never to gate access.
 *
 * NOTE: the per-org `owner` role only grants power inside a single organization
 * (the workspace a user created for themselves). It is NOT platform-wide. The
 * platform owner / super-admin tier — the ability to reach across every
 * organization and manage all users, projects and licenses — is a separate
 * capability gated by the allowlist below, never by a membership role.
 */
export const ROLES = ['owner', 'admin', 'developer', 'viewer'] as const;
export type Role = (typeof ROLES)[number];

/**
 * Platform owners: the only accounts allowed to do anything, anywhere, to
 * anyone. This is the single source of truth. An account whose email is in this
 * list (case-insensitively) is a platform owner; every other account is confined
 * to the organizations it belongs to.
 *
 * Legacy deployments may supply emails via PLATFORM_OWNER_EMAILS. Public
 * registration never consumes this list; it exists only for explicit bootstrap
 * and migration tooling.
 */
export const PLATFORM_OWNER_EMAILS: readonly string[] = [
  ...(process.env.PLATFORM_OWNER_EMAILS ?? '')
    .split(',')
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean),
];

/** True if the given email belongs to a platform owner (super-admin). */
export const isPlatformOwnerEmail = (email: string | null | undefined): boolean =>
  !!email && PLATFORM_OWNER_EMAILS.includes(email.trim().toLowerCase());

export const PERMISSIONS = [
  'sentinel:read',
  'sentinel:write',
  'sentinel:scan',
  'sentinel:delete',
  'sentinel:billing',
  'project:read',
  'project:write',
  'project:delete',
  'build:read',
  'build:start',
  'license:read',
  'license:write',
  'license:revoke',
  'apikey:read',
  'apikey:write',
  'team:read',
  'team:invite',
  'team:manage',
  'billing:read',
  'billing:manage',
  'security:read',
  'org:manage',
] as const;
export type Permission = (typeof PERMISSIONS)[number];

const VIEWER: Permission[] = ['project:read', 'build:read', 'license:read', 'security:read', 'sentinel:read'];
const DEVELOPER: Permission[] = [
  ...VIEWER,
  'sentinel:write',
  'sentinel:scan',
  'project:write',
  'build:start',
  'license:write',
  'apikey:read',
  'apikey:write',
];
const ADMIN: Permission[] = [
  ...DEVELOPER,
  'sentinel:delete',
  'sentinel:billing',
  'project:delete',
  'license:revoke',
  'team:read',
  'team:invite',
  'billing:read',
];
const OWNER: Permission[] = [...new Set<Permission>([...ADMIN, ...PERMISSIONS])];

const MATRIX: Record<Role, ReadonlySet<Permission>> = {
  viewer: new Set(VIEWER),
  developer: new Set(DEVELOPER),
  admin: new Set(ADMIN),
  owner: new Set(OWNER),
};

export const roleHas = (role: Role, permission: Permission): boolean => MATRIX[role].has(permission);

export const permissionsFor = (role: Role): Permission[] => [...MATRIX[role]];

/** Ordering used to decide whether an actor may manage another member. */
export const ROLE_RANK: Record<Role, number> = { viewer: 0, developer: 1, admin: 2, owner: 3 };

export const canManageRole = (actor: Role, target: Role): boolean =>
  ROLE_RANK[actor] >= ROLE_RANK.admin && ROLE_RANK[actor] > ROLE_RANK[target];
