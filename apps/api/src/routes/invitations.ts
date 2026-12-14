import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { AppError, notFound } from '@bastion/shared';
import { query, sha256Hex, withTransaction } from '@bastion/database';
import { assertCanAddMember } from '../lib/limits.js';
import { audit } from '../lib/audit.js';

/**
 * Team-invitation acceptance flow. Invitations are created in team.ts
 * (`POST /team/invitations`), which stores only the SHA-256 hash of a random
 * token; the raw token reaches the invitee out-of-band (email in production, the
 * `devToken` field otherwise). These endpoints let an invitee preview and then
 * accept an invitation, turning it into an organization membership.
 *
 * Split like the licensing surface:
 *   - publicInvitationRoutes: unauthenticated preview (token possession only)
 *   - invitationRoutes:       authenticated accept (a real user joins the org)
 */

const InvitationToken = z.object({ token: z.string().min(1).max(200) });

type InvitationRow = {
  id: string;
  organization_id: string;
  email: string;
  role: 'admin' | 'developer' | 'viewer';
  accepted_at: string | null;
  expires_at: string;
  organization_name: string;
};

async function loadInvitationByToken(token: string): Promise<InvitationRow | null> {
  const { rows } = await query<InvitationRow>(
    `SELECT i.id, i.organization_id, i.email, i.role, i.accepted_at, i.expires_at,
            o.name AS organization_name
       FROM org_invitations i JOIN organizations o ON o.id = i.organization_id
      WHERE i.token_hash = $1`,
    [sha256Hex(token)],
  );
  return rows[0] ?? null;
}

/** Current lifecycle state of an invitation, independent of who is asking. */
function invitationState(inv: InvitationRow): 'accepted' | 'expired' | 'valid' {
  if (inv.accepted_at) return 'accepted';
  if (new Date(inv.expires_at) < new Date()) return 'expired';
  return 'valid';
}

export async function publicInvitationRoutes(app: FastifyInstance): Promise<void> {
  // Preview an invitation before signing in. Token possession is the credential,
  // so this is safe to expose unauthenticated; it returns only what the landing
  // page needs to render "You've been invited to <org> as <role>".
  app.get('/invitations/:token', async (req) => {
    const { token } = z.object({ token: z.string().min(1).max(200) }).parse(req.params);
    const inv = await loadInvitationByToken(token);
    if (!inv) throw notFound('Invitation');
    return {
      invitation: {
        organizationId: inv.organization_id,
        organizationName: inv.organization_name,
        email: inv.email,
        role: inv.role,
        status: invitationState(inv),
        expiresAt: inv.expires_at,
      },
    };
  });
}

export async function invitationRoutes(app: FastifyInstance): Promise<void> {
  // Accept an invitation. The caller must be a signed-in user (not an API key),
  // and their account email must match the address the invitation was sent to —
  // so a leaked token cannot be redeemed onto an unrelated account.
  app.post('/invitations/accept', async (req) => {
    const ctx = requireUser(req);
    const { token } = InvitationToken.parse(req.body);

    const inv = await loadInvitationByToken(token);
    if (!inv) throw notFound('Invitation');

    const state = invitationState(inv);
    if (state === 'accepted') {
      throw new AppError('conflict', 'This invitation has already been used.', {
        suggestion: 'Ask an organization admin to send a new invitation.',
      });
    }
    if (state === 'expired') {
      throw new AppError('conflict', 'This invitation has expired.', {
        suggestion: 'Ask an organization admin to send a new invitation.',
      });
    }

    // The signed-in account must own the invited address. Look it up server-side;
    // never trust an email from the request body.
    const user = (
      await query<{ email: string }>(`SELECT email FROM users WHERE id = $1`, [ctx.userId])
    ).rows[0];
    if (!user) throw new AppError('unauthenticated', 'Session expired.');
    if (user.email.toLowerCase() !== inv.email.toLowerCase()) {
      throw new AppError('forbidden', 'This invitation was sent to a different email address.', {
        suggestion: 'Sign in with the account that received the invitation.',
      });
    }

    // Re-check the plan seat limit at accept time: seats may have filled between
    // invite and acceptance.
    await assertCanAddMember(inv.organization_id);

    // Claim the invitation and create the membership atomically. The conditional
    // UPDATE makes acceptance single-use even if two requests race with the same
    // token — only one observes accepted_at IS NULL and proceeds.
    const joined = await withTransaction(async (c) => {
      const claim = await c.query(
        `UPDATE org_invitations SET accepted_at = now()
          WHERE id = $1 AND accepted_at IS NULL AND expires_at > now()
          RETURNING id`,
        [inv.id],
      );
      if (claim.rowCount === 0) return false;
      // Add the membership. If the user is somehow already a member, keep their
      // existing role rather than silently changing it.
      await c.query(
        `INSERT INTO organization_members(organization_id, user_id, role)
         VALUES ($1, $2, $3)
         ON CONFLICT (organization_id, user_id) DO NOTHING`,
        [inv.organization_id, ctx.userId, inv.role],
      );
      return true;
    });
    if (!joined) {
      throw new AppError('conflict', 'This invitation has already been used.', {
        suggestion: 'Ask an organization admin to send a new invitation.',
      });
    }

    await audit(
      { organizationId: inv.organization_id, userId: ctx.userId, actorLabel: user.email },
      'org.member_joined',
      `${user.email} joined the organization as ${inv.role}`,
      { type: 'user', id: ctx.userId },
      { invitationId: inv.id, role: inv.role },
    );

    return {
      ok: true,
      organizationId: inv.organization_id,
      organizationName: inv.organization_name,
      role: inv.role,
    };
  });
}

/** Require a signed-in browser session (API keys have no user to add to an org). */
function requireUser(req: FastifyRequest): { userId: string } & NonNullable<FastifyRequest['auth']> {
  const ctx = req.auth;
  if (!ctx || ctx.kind !== 'session' || !ctx.userId) {
    throw new AppError('unauthenticated', 'A signed-in browser session is required.', {
      suggestion: 'Sign in with your account, then accept the invitation.',
    });
  }
  return ctx as { userId: string } & NonNullable<FastifyRequest['auth']>;
}
