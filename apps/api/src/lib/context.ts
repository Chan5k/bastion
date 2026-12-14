import type { FastifyReply, FastifyRequest } from 'fastify';
import {
  AppError,
  forbidden,
  type Permission,
  type PlatformPermission,
  type PlatformRole,
  type Role,
  isPlatformSuperuser,
  platformRoleHas,
  roleHas,
} from '@bastion/shared';
import { query } from '@bastion/database';

/**
 * Request auth context. Two auth methods converge here:
 *  - a browser session cookie (interactive dashboard), or
 *  - a bearer API key (CLI/CI/programmatic).
 *
 * Both resolve to (userLabel, organizationId, role) so downstream authorization
 * is uniform. `organizationId` is ALWAYS taken from the authenticated context or
 * an explicit membership check — never trusted from a request body.
 */
export interface AuthContext {
  kind: 'session' | 'apikey';
  userId: string | null;
  actorLabel: string;
  organizationId: string;
  role: Role;
  apiKeyScopes?: string[];
  apiKeyCreatorId?: string | null;
  apiKeyIssuerRole?: Role | null;
  /** Null for organization-wide keys; set for keys restricted to one project. */
  apiKeyProjectId?: string | null;
  /**
   * Platform owner / super-admin (owner or admin platform role). When true this
   * context may act on ANY organization and bypasses per-org role checks — the
   * god-mode tier. support/analyst are platform STAFF but NOT superusers: they
   * reach only the permission-gated /admin read surfaces. Always false for API
   * keys (they are org-scoped and never platform-wide).
   */
  isPlatformAdmin: boolean;
  /** Platform RBAC role. `user` = ordinary account with no platform-admin access. */
  platformRole: PlatformRole;
  /**
   * When this request is running inside a support (impersonation-lite) session,
   * the acting administrator's real identity — preserved separately so support
   * access never escalates to the target's/owner's platform privileges.
   */
  supportSession?: { id: string; adminUserId: string; adminLabel: string };
}

declare module 'fastify' {
  interface FastifyContextConfig {
    customerApi?: true;
  }
  interface FastifyRequest {
    auth?: AuthContext;
  }
}

/** Throws forbidden if the context's role lacks the permission. */
export function requirePermission(ctx: AuthContext, permission: Permission): void {
  // Platform owners can do anything, anywhere. No role or scope gate applies.
  if (ctx.isPlatformAdmin) return;
  if (!roleHas(ctx.role, permission)) throw forbidden(`perform ${permission}`);
  // API keys are further constrained by their own scope list.
  if (ctx.kind === 'apikey' && !ctx.apiKeyScopes?.includes(permission)) {
    throw forbidden(`perform ${permission} with this API key`);
  }
}

/** Return the project restriction carried by a project-scoped API key. */
export function projectScopeId(ctx: AuthContext): string | null {
  return ctx.kind === 'apikey' ? (ctx.apiKeyProjectId ?? null) : null;
}

/** Hide resources outside a project-scoped API key's single allowed project. */
export function assertProjectScope(ctx: AuthContext, projectId: string): void {
  const scopedProjectId = projectScopeId(ctx);
  if (scopedProjectId && scopedProjectId !== projectId) {
    throw new AppError('not_found', 'Resource not found.', {
      suggestion: "Check that the resource belongs to this API key's project.",
    });
  }
}

/** Project-scoped keys must not use organization-wide management endpoints. */
export function requireOrganizationScope(ctx: AuthContext, action: string): void {
  if (projectScopeId(ctx)) throw forbidden(`${action} with a project-scoped API key`);
}

/**
 * Guard for platform SUPERUSER surfaces (owner/admin). Regular org owners — and
 * support/analyst platform staff — are rejected here. Used for the coarse
 * cross-org god-mode routes; fine-grained routes use requirePlatformPermission.
 */
export function requirePlatformAdmin(ctx: AuthContext): void {
  if (!ctx.isPlatformAdmin) throw forbidden('access platform administration');
}

/**
 * Explicit platform-permission gate — the primary authorization primitive for
 * the /admin surface. Enforced server-side on every administrative route; the
 * frontend's role-based hiding is convenience only, never security.
 */
export function requirePlatformPermission(ctx: AuthContext, permission: PlatformPermission): void {
  if (!platformRoleHas(ctx.platformRole, permission)) {
    throw forbidden(`perform ${permission}`);
  }
}

/** True when the context is platform staff acting as a superuser (owner/admin). */
export function isSuperuserContext(ctx: AuthContext): boolean {
  return isPlatformSuperuser(ctx.platformRole);
}

/**
 * Resolve and assert that `resourceOrgId` matches the authenticated org.
 * This is the single choke point for tenant isolation on already-loaded rows.
 */
export function assertSameOrg(ctx: AuthContext, resourceOrgId: string): void {
  // Platform owners are not confined to a single org.
  if (ctx.isPlatformAdmin) return;
  if (resourceOrgId !== ctx.organizationId) {
    // Deliberately 404, not 403 — don't reveal that the resource exists.
    throw new AppError('not_found', 'Resource not found.', {
      suggestion: 'Check that the resource belongs to the selected organization.',
    });
  }
}

/** Load a project by id, scoped to the org. Returns null if not visible.
 *  Platform owners can load any project regardless of organization. */
export async function loadProject(ctx: AuthContext, projectId: string) {
  assertProjectScope(ctx, projectId);
  const { rows } = ctx.isPlatformAdmin
    ? await query(`SELECT * FROM projects WHERE id = $1`, [projectId])
    : await query(`SELECT * FROM projects WHERE id = $1 AND organization_id = $2`, [
        projectId,
        ctx.organizationId,
      ]);
  return rows[0] ?? null;
}

/**
 * Enforce a per-account capability toggle set by a platform administrator
 * (builds / project creation / API access). Suspended accounts never reach here
 * (auth already blocks them), but we double-check defensively.
 */
export async function assertUserCapability(
  ctx: AuthContext,
  capability: 'builds' | 'projectCreation' | 'api',
): Promise<void> {
  const actorId = ctx.userId ?? ctx.apiKeyCreatorId;
  if (!actorId) return;
  const col =
    capability === 'builds'
      ? 'builds_disabled'
      : capability === 'projectCreation'
        ? 'project_creation_disabled'
        : 'api_disabled';
  const { rows } = await query<{ disabled: boolean; status: string }>(
    `SELECT ${col} AS disabled, status FROM users WHERE id = $1`,
    [actorId],
  );
  const u = rows[0];
  if (!u) return;
  if (u.status === 'suspended') throw forbidden('use a suspended account');
  if (u.disabled) {
    const label =
      capability === 'builds'
        ? 'build'
        : capability === 'projectCreation'
          ? 'project creation'
          : 'API';
    throw new AppError(
      'forbidden',
      `Your ${label} access has been disabled by a platform administrator.`,
      {
        suggestion: 'Contact support if you believe this is a mistake.',
      },
    );
  }
}

export function replyError(reply: FastifyReply, err: unknown) {
  if (err instanceof AppError) return reply.status(err.status).send(err.toJSON());
  reply.log.error(err);
  return reply.status(500).send({
    error: { code: 'internal_error', message: 'An unexpected error occurred.' },
  });
}

export type Handler = (req: FastifyRequest, reply: FastifyReply) => Promise<unknown>;
