import { randomBytes } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { AppError, canManageRole, notFound, type Role } from '@bastion/shared';
import { query, sha256Hex } from '@bastion/database';
import { requireOrganizationScope, requirePermission } from '../lib/context.js';
import { assertCanAddMember } from '../lib/limits.js';
import { audit } from '../lib/audit.js';

export async function teamRoutes(app: FastifyInstance): Promise<void> {
  app.get('/team', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'team:read');
    requireOrganizationScope(ctx, 'read organization membership');
    const members = await query(
      `SELECT u.id, u.name, u.email, m.role, m.created_at
         FROM organization_members m JOIN users u ON u.id=m.user_id
        WHERE m.organization_id=$1 ORDER BY m.created_at`,
      [ctx.organizationId],
    );
    const invites = await query(
      `SELECT id, email, role, expires_at, accepted_at, created_at
         FROM org_invitations WHERE organization_id=$1 AND accepted_at IS NULL ORDER BY created_at DESC`,
      [ctx.organizationId],
    );
    return { members: members.rows, invitations: invites.rows };
  });

  app.post('/team/invitations', async (req, reply) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'team:invite');
    requireOrganizationScope(ctx, 'invite organization members');
    const input = z
      .object({ email: z.string().email(), role: z.enum(['admin', 'developer', 'viewer']) })
      .parse(req.body);
    if (!ctx.isPlatformAdmin && !canManageRole(ctx.role, input.role)) {
      throw new AppError('forbidden', 'You cannot invite a member at or above your own role.');
    }
    await assertCanAddMember(ctx.organizationId);

    // In dev we return the token directly; in prod this is emailed, never returned.
    const token = randomBytes(24).toString('base64url');
    const { rows } = await query(
      `INSERT INTO org_invitations(organization_id,email,role,token_hash,invited_by,expires_at)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
      [
        ctx.organizationId,
        input.email,
        input.role,
        sha256Hex(token),
        ctx.userId,
        new Date(Date.now() + 7 * 86_400_000).toISOString(),
      ],
    );
    await audit(ctx, 'org.member_invited', `invited ${input.email} as ${input.role}`, {
      type: 'invitation',
      id: rows[0].id,
    });
    return reply.status(201).send({
      invitationId: rows[0].id,
      ...(process.env.NODE_ENV === 'production' ? {} : { devToken: token }),
    });
  });

  app.delete('/team/invitations/:id', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'team:invite');
    requireOrganizationScope(ctx, 'revoke organization invitations');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    // Only a still-pending invitation for THIS org can be revoked; an already
    // accepted one is a membership now and must be removed via the members API.
    const { rows } = await query<{ email: string }>(
      `DELETE FROM org_invitations
        WHERE id=$1 AND organization_id=$2 AND accepted_at IS NULL RETURNING email`,
      [id, ctx.organizationId],
    );
    if (!rows[0]) throw notFound('Invitation');
    await audit(ctx, 'org.invitation_revoked', `revoked the invitation for ${rows[0].email}`, {
      type: 'invitation',
      id,
    });
    return { ok: true };
  });

  app.patch('/team/members/:userId', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'team:manage');
    requireOrganizationScope(ctx, 'manage organization members');
    const { userId } = z.object({ userId: z.string().uuid() }).parse(req.params);
    const { role } = z.object({ role: z.enum(['admin', 'developer', 'viewer']) }).parse(req.body);

    const target = (
      await query<{ role: Role }>(
        `SELECT role FROM organization_members WHERE organization_id=$1 AND user_id=$2`,
        [ctx.organizationId, userId],
      )
    ).rows[0];
    if (!target) throw notFound('Member');
    if (
      !ctx.isPlatformAdmin &&
      (!canManageRole(ctx.role, target.role) || !canManageRole(ctx.role, role))
    ) {
      throw new AppError('forbidden', 'You cannot manage a member at or above your own role.');
    }
    await query(`UPDATE organization_members SET role=$1 WHERE organization_id=$2 AND user_id=$3`, [
      role,
      ctx.organizationId,
      userId,
    ]);
    await audit(ctx, 'org.member_role_changed', `changed a member's role to ${role}`, {
      type: 'user',
      id: userId,
    });
    return { ok: true };
  });

  app.delete('/team/members/:userId', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'team:manage');
    requireOrganizationScope(ctx, 'manage organization members');
    const { userId } = z.object({ userId: z.string().uuid() }).parse(req.params);
    if (userId === ctx.userId) throw new AppError('conflict', 'You cannot remove yourself.');
    const target = (
      await query<{ role: Role }>(
        `SELECT role FROM organization_members WHERE organization_id=$1 AND user_id=$2`,
        [ctx.organizationId, userId],
      )
    ).rows[0];
    if (!target) throw notFound('Member');
    if (!ctx.isPlatformAdmin) {
      if (target.role === 'owner') throw new AppError('conflict', 'An owner cannot be removed.');
      if (!canManageRole(ctx.role, target.role))
        throw new AppError('forbidden', 'Insufficient role.');
    }
    await query(`DELETE FROM organization_members WHERE organization_id=$1 AND user_id=$2`, [
      ctx.organizationId,
      userId,
    ]);
    await audit(ctx, 'org.member_removed', `removed a member`, { type: 'user', id: userId });
    return { ok: true };
  });
}
