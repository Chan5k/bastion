import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import {
  AppError,
  forbidden,
  notFound,
  PERMISSIONS,
  roleHas,
  type Permission,
} from '@bastion/shared';
import { query, sha256Hex, withTransaction } from '@bastion/database';
import {
  assertUserCapability,
  loadProject,
  requirePermission,
  type AuthContext,
} from '../lib/context.js';
import { CUSTOMER_SCOPES, ORGANIZATION_SCOPES } from '../lib/key-scopes.js';
import { writeAudit } from '../lib/audit.js';
import type { RouteRegistrar } from '../lib/route-registrar.js';

const Id = z.object({ id: z.string().uuid() });
const ExpiresAt = z
  .string()
  .datetime({ offset: true })
  .refine((value) => Date.parse(value) > Date.now(), 'Expiration must be in the future.');
const CreateKey = z.object({
  name: z.string().trim().min(1).max(120),
  description: z.string().trim().max(500).nullish(),
  projectId: z.string().uuid().nullish(),
  scopes: z.array(z.enum(PERMISSIONS)).min(1).max(PERMISSIONS.length),
  expiresAt: ExpiresAt.nullish(),
});
const RotateKey = z.object({ expiresAt: ExpiresAt.nullish() });
const columns =
  'id, name, description, prefix, project_id, scopes, expires_at, last_used_at, revoked_at, created_at';
const customerScopes: ReadonlySet<Permission> = new Set(CUSTOMER_SCOPES);

async function keyManager(ctx: AuthContext, permission: 'apikey:read' | 'apikey:write') {
  if (ctx.kind !== 'session' || !ctx.userId) throw forbidden('manage API keys with an API key');
  requirePermission(ctx, permission);
  if (permission === 'apikey:write') await assertUserCapability(ctx, 'api');
}

function generateKey() {
  const secret = `bpk_live_${randomBytes(32).toString('base64url')}`;
  return { secret, hash: sha256Hex(secret), prefix: secret.slice(0, 16) };
}

export async function apiKeyRoutes(app: RouteRegistrar): Promise<void> {
  app.get('/apikeys', async (req) => {
    const ctx = req.auth!;
    await keyManager(ctx, 'apikey:read');
    const { rows } = await query(
      `SELECT ${columns} FROM api_keys WHERE organization_id=$1 ORDER BY created_at DESC, id DESC`,
      [ctx.organizationId],
    );
    if (!req.routeOptions.config.customerApi) return { apiKeys: rows };
    const {
      rows: [member],
    } = await query<{ role: AuthContext['role'] }>(
      'SELECT role FROM organization_members WHERE organization_id=$1 AND user_id=$2',
      [ctx.organizationId, ctx.userId],
    );
    const availableScopes = member
      ? CUSTOMER_SCOPES.filter((scope) => roleHas(member.role, scope))
      : [];
    return { apiKeys: rows, availableScopes };
  });

  app.post('/apikeys', async (req, reply) => {
    const ctx = req.auth!;
    await keyManager(ctx, 'apikey:write');
    const input = CreateKey.parse(req.body);
    const managed = req.routeOptions.config.customerApi === true;
    const scopes = [...new Set(input.scopes)];
    if (managed) {
      const {
        rows: [member],
      } = await query<{ role: AuthContext['role'] }>(
        'SELECT role FROM organization_members WHERE organization_id=$1 AND user_id=$2',
        [ctx.organizationId, ctx.userId],
      );
      if (
        !member ||
        scopes.some((scope) => !customerScopes.has(scope) || !roleHas(member.role, scope))
      ) {
        throw forbidden('delegate one or more requested scopes');
      }
      if (input.projectId && scopes.some((scope) => ORGANIZATION_SCOPES.has(scope))) {
        throw new AppError(
          'validation_failed',
          'Organization scopes require an organization-wide key.',
        );
      }
    }
    if (input.projectId) {
      const project = await loadProject(ctx, input.projectId);
      if (!project || project.organization_id !== ctx.organizationId) throw notFound('Project');
    }

    const { secret, hash, prefix } = generateKey();
    const apiKey = await withTransaction(async (c) => {
      const {
        rows: [key],
      } = await c.query(
        `INSERT INTO api_keys(organization_id,project_id,name,prefix,key_hash,scopes,created_by,description,expires_at,delegated_scopes)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING ${columns}`,
        [
          ctx.organizationId,
          input.projectId ?? null,
          input.name,
          prefix,
          hash,
          scopes,
          ctx.userId,
          input.description ?? null,
          input.expiresAt ?? null,
          managed,
        ],
      );
      await writeAudit(
        ctx,
        'apikey.created',
        'Created an API key',
        { type: 'apikey', id: key.id },
        { scopes, projectId: input.projectId ?? null },
        c.query.bind(c),
      );
      return key;
    });
    return reply.header('cache-control', 'no-store').status(201).send({ apiKey, secret });
  });

  app.post('/apikeys/:id/rotate', async (req, reply) => {
    const ctx = req.auth!;
    await keyManager(ctx, 'apikey:write');
    const { id } = Id.parse(req.params);
    const { expiresAt } = RotateKey.parse(req.body ?? {});
    const { secret, hash, prefix } = generateKey();
    const apiKey = await withTransaction(async (c) => {
      // Always lock the old key before issuing its replacement. Concurrent
      // attempts can only rotate the same credential once.
      const {
        rows: [oldKey],
      } = await c.query(
        `SELECT * FROM api_keys WHERE id=$1 AND organization_id=$2 AND revoked_at IS NULL FOR UPDATE`,
        [id, ctx.organizationId],
      );
      if (!oldKey || (!roleHas(ctx.role, 'org:manage') && oldKey.created_by !== ctx.userId)) {
        throw notFound('API key');
      }
      const expiry = expiresAt === undefined ? oldKey.expires_at : expiresAt;
      if (expiry && new Date(expiry).getTime() <= Date.now()) {
        throw new AppError(
          'validation_failed',
          'Set a future expiration when rotating an expired key.',
        );
      }
      await c.query('UPDATE api_keys SET revoked_at=now() WHERE id=$1', [id]);
      const {
        rows: [key],
      } = await c.query(
        `INSERT INTO api_keys(organization_id,project_id,name,prefix,key_hash,scopes,created_by,description,expires_at,delegated_scopes)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING ${columns}`,
        [
          ctx.organizationId,
          oldKey.project_id,
          oldKey.name,
          prefix,
          hash,
          oldKey.scopes,
          oldKey.created_by,
          oldKey.description,
          expiry,
          oldKey.delegated_scopes,
        ],
      );
      await writeAudit(
        ctx,
        'apikey.rotated',
        'Rotated an API key',
        { type: 'apikey', id: key.id },
        { previousKeyId: id },
        c.query.bind(c),
      );
      return key;
    });
    return reply.header('cache-control', 'no-store').status(201).send({ apiKey, secret });
  });

  app.post('/apikeys/:id/revoke', async (req) => {
    const ctx = req.auth!;
    // Retain revocation access when an administrator disables key issuance.
    if (ctx.kind !== 'session' || !ctx.userId) throw forbidden('revoke API keys with an API key');
    requirePermission(ctx, 'apikey:write');
    const { id } = Id.parse(req.params);
    await withTransaction(async (c) => {
      const { rowCount } = await c.query(
        `UPDATE api_keys SET revoked_at=now() WHERE id=$1 AND organization_id=$2 AND revoked_at IS NULL
          AND ($3 OR created_by=$4)`,
        [id, ctx.organizationId, roleHas(ctx.role, 'org:manage'), ctx.userId],
      );
      if (!rowCount) throw notFound('API key');
      await writeAudit(
        ctx,
        'apikey.revoked',
        'Revoked an API key',
        { type: 'apikey', id },
        undefined,
        c.query.bind(c),
      );
    });
    return { ok: true };
  });
}
