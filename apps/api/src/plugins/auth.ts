import type { FastifyInstance, FastifyRequest } from 'fastify';
import { AppError, isPlatformSuperuser, roleHas, type PlatformRole } from '@bastion/shared';
import { query, sha256Hex } from '@bastion/database';
import type { Role } from '@bastion/shared';
import type { AuthContext } from '../lib/context.js';
import { CUSTOMER_SCOPES } from '../lib/key-scopes.js';

/**
 * Effective platform role. `platform_role` is authoritative once set; for
 * backward compatibility any account still carrying only the legacy
 * is_platform_admin=true flag resolves to `owner` so existing owners keep god-mode.
 */
function effectivePlatformRole(
  platformRole: string | null,
  isPlatformAdmin: boolean,
): PlatformRole {
  if (platformRole && platformRole !== 'user') return platformRole as PlatformRole;
  return isPlatformAdmin ? 'owner' : 'user';
}

/**
 * Resolves the AuthContext for a request. Order:
 *   1. Authorization: Bearer <api key>   → api-key context
 *   2. session cookie                     → session context
 * The active organization for a session comes from the `X-Org-Id` header
 * (the org switcher), validated against membership. There is no way to act on
 * an org the user is not a member of.
 */
const authCache = new WeakMap<FastifyRequest, Promise<AuthContext | null>>();

export function resolveAuth(req: FastifyRequest, refresh = false): Promise<AuthContext | null> {
  if (refresh) return readAuth(req);
  let pending = authCache.get(req);
  if (!pending) {
    pending = readAuth(req);
    authCache.set(req, pending);
  }
  return pending;
}

async function readAuth(req: FastifyRequest): Promise<AuthContext | null> {
  const header = req.headers.authorization;
  if (header && /^Bearer /i.test(header)) {
    return resolveApiKey(header.slice(7).trim(), req.routeOptions.config.customerApi === true);
  }
  const cookie = (req as FastifyRequest & { cookies?: Record<string, string> }).cookies?.session;
  if (cookie) {
    const reqOrg = (req.headers['x-org-id'] as string | undefined) ?? undefined;
    const validOrg = reqOrg && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(reqOrg)
      ? reqOrg.toLowerCase() : undefined;
    return resolveSession(cookie, validOrg);
  }
  return null;
}

async function resolveApiKey(secret: string, customerApi: boolean): Promise<AuthContext | null> {
  if (!/^bpk_live_[A-Za-z0-9_-]{32,43}$/.test(secret)) return null;
  const { rows } = await query<{
    id: string;
    organization_id: string;
    project_id: string | null;
    name: string;
    scopes: string[];
    created_by: string | null;
    delegated_scopes: boolean;
    issuer_role: Role | null;
  }>(
    `SELECT k.id, k.organization_id, k.project_id, k.name, k.scopes, k.created_by,
            k.delegated_scopes, m.role AS issuer_role
       FROM api_keys k LEFT JOIN users u ON u.id = k.created_by
       LEFT JOIN organization_members m ON m.organization_id=k.organization_id AND m.user_id=k.created_by
       LEFT JOIN projects p ON p.id=k.project_id AND p.organization_id=k.organization_id
      WHERE k.key_hash=$1 AND k.revoked_at IS NULL
        AND (k.expires_at IS NULL OR k.expires_at>now())
        AND u.status IS DISTINCT FROM 'suspended' AND u.api_disabled IS DISTINCT FROM true
        AND (k.project_id IS NULL OR p.id IS NOT NULL)
        AND (NOT k.delegated_scopes OR m.role IS NOT NULL)`,
    [sha256Hex(secret)],
  );
  const key = rows[0];
  if (!key) return null;
  await query(
    `UPDATE api_keys SET last_used_at=now() WHERE id=$1 AND revoked_at IS NULL
      AND (last_used_at IS NULL OR last_used_at < now()-interval '1 minute')`,
    [key.id],
  );
  const scopes = key.delegated_scopes
    ? CUSTOMER_SCOPES.filter((scope) => key.scopes.includes(scope) && roleHas(key.issuer_role!, scope))
    : key.scopes;
  return {
    kind: 'apikey',
    userId: null,
    actorLabel: `api-key: ${key.name} (${key.id})`,
    organizationId: key.organization_id,
    role: customerApi && key.delegated_scopes ? key.issuer_role! : 'developer',
    apiKeyScopes: scopes,
    apiKeyCreatorId: key.created_by,
    apiKeyIssuerRole: key.issuer_role,
    apiKeyProjectId: key.project_id,
    isPlatformAdmin: false,
    platformRole: 'user',
  };
}

async function resolveSession(token: string, requestedOrg?: string): Promise<AuthContext | null> {
  const { rows } = await query<{
    user_id: string;
    name: string;
    expires_at: string;
    is_platform_admin: boolean;
    platform_role: string | null;
    status: string | null;
  }>(
    `SELECT s.user_id, u.name, s.expires_at, u.is_platform_admin, u.platform_role, u.status
       FROM user_sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = $1`,
    [sha256Hex(token)],
  );
  const session = rows[0];
  if (!session || new Date(session.expires_at) < new Date()) return null;
  // Suspended accounts cannot authenticate at all (§4).
  if (session.status === 'suspended') return null;

  const platformRole = effectivePlatformRole(session.platform_role, session.is_platform_admin);
  const superuser = isPlatformSuperuser(platformRole);

  const memberships = await query<{ organization_id: string; role: Role }>(
    `SELECT organization_id, role FROM organization_members WHERE user_id = $1`,
    [session.user_id],
  );

  // Platform superusers (owner/admin) may act on ANY organization with implicit
  // owner power. The active org still comes from X-Org-Id (the org switcher); if
  // none is selected we fall back to their first membership, else the oldest org.
  if (superuser) {
    let orgId: string | undefined;
    if (requestedOrg) {
      const exists = await query(`SELECT 1 FROM organizations WHERE id = $1`, [requestedOrg]);
      if (exists.rowCount) orgId = requestedOrg;
    }
    orgId ??= memberships.rows[0]?.organization_id;
    orgId ??= (
      await query<{ id: string }>(`SELECT id FROM organizations ORDER BY created_at LIMIT 1`)
    ).rows[0]?.id;
    if (!orgId) return null; // no organizations exist yet
    return {
      kind: 'session',
      userId: session.user_id,
      actorLabel: session.name,
      organizationId: orgId,
      role: 'owner',
      isPlatformAdmin: true,
      platformRole,
    };
  }

  // support/analyst are platform STAFF but not superusers: they use the
  // permission-gated /admin read surfaces. They still need an org context (for
  // audit + any org route they legitimately access). Prefer a real membership;
  // otherwise fall back to the oldest org with a read-only viewer org-role.
  const chosenMembership =
    (requestedOrg && memberships.rows.find((m) => m.organization_id === requestedOrg)) ||
    memberships.rows[0];

  if (!chosenMembership) {
    if (platformRole !== 'user') {
      const anyOrg = (
        await query<{ id: string }>(`SELECT id FROM organizations ORDER BY created_at LIMIT 1`)
      ).rows[0]?.id;
      if (!anyOrg) return null;
      return {
        kind: 'session',
        userId: session.user_id,
        actorLabel: session.name,
        organizationId: anyOrg,
        role: 'viewer',
        isPlatformAdmin: false,
        platformRole,
      };
    }
    return null; // ordinary user with no memberships cannot authenticate
  }

  return {
    kind: 'session',
    userId: session.user_id,
    actorLabel: session.name,
    organizationId: chosenMembership.organization_id,
    role: chosenMembership.role,
    isPlatformAdmin: false,
    platformRole,
  };
}

/** Fastify hook factory: require authentication for a route group. */
export function requireAuth(app: FastifyInstance) {
  app.addHook('preHandler', async (req) => {
    const ctx = await resolveAuth(req);
    if (!ctx) {
      throw new AppError('unauthenticated', 'Authentication required.', {
        suggestion: 'Sign in, or provide a valid API key via the Authorization header.',
      });
    }
    req.auth = ctx;
  });
}
