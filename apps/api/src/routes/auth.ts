import { randomBytes } from 'node:crypto';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import {
  AppError,
  isPlatformSuperuser,
  platformPermissionsFor,
  type PlatformRole,
} from '@bastion/shared';
import {
  decryptSecret,
  encryptSecret,
  hashPassword,
  query,
  sha256Hex,
  verifyPassword,
  withTransaction,
} from '@bastion/database';
import { audit } from '../lib/audit.js';
import {
  createTotpSetup,
  generateRecoveryCodes,
  hashRecoveryCode,
  verifyTotpCode,
} from '../lib/mfa.js';

const SESSION_TTL_DAYS = 14;

// A valid scrypt hash of a random secret, computed once at startup. When a login
// names an address with no account, we still run a full password verification
// against this dummy so the response time does not reveal whether the account
// exists (and never matches a user-supplied password).
let dummyPasswordHash: Promise<string> | null = null;
function dummyHash(): Promise<string> {
  return (dummyPasswordHash ??= hashPassword(randomBytes(32).toString('hex')));
}

const RegisterInput = z.object({
  email: z.string().email(),
  name: z.string().min(1).max(120),
  password: z.string().min(10).max(200),
  organizationName: z.string().min(1).max(120),
});

const LoginInput = z.object({
  email: z.string().email(),
  password: z.string().min(1),
  mfaCode: z.string().min(6).max(64).optional(),
});

const MfaCodeInput = z.object({ code: z.string().min(6).max(64) });

function slugify(s: string): string {
  return (
    s
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '')
      .slice(0, 40) || 'org'
  );
}

/**
 * Record a failed sign-in attempt for a known account. Surfaced by the admin
 * security dashboards (which count `auth.login_failed`). Best-effort: audit_logs
 * requires an organization, so if the user has no membership we skip silently.
 * Never throws — a logging failure must not affect the login response.
 */
async function recordLoginFailure(
  userId: string,
  email: string,
  reason = 'invalid password',
): Promise<void> {
  try {
    const { rows } = await query<{ organization_id: string }>(
      `SELECT organization_id FROM organization_members
        WHERE user_id = $1 ORDER BY (role='owner') DESC, created_at ASC LIMIT 1`,
      [userId],
    );
    const organizationId = rows[0]?.organization_id;
    if (!organizationId) return;
    await audit(
      { organizationId, userId, actorLabel: email },
      'auth.login_failed',
      `failed sign-in for ${email} (${reason})`,
      { type: 'user', id: userId },
    );
  } catch {
    /* logging is best-effort */
  }
}

async function createSession(userId: string, userAgent?: string): Promise<string> {
  const token = randomBytes(32).toString('base64url');
  const expires = new Date(Date.now() + SESSION_TTL_DAYS * 86_400_000);
  await query(
    `INSERT INTO user_sessions(user_id, token_hash, user_agent, expires_at) VALUES ($1,$2,$3,$4)`,
    [userId, sha256Hex(token), userAgent ?? null, expires.toISOString()],
  );
  return token;
}

async function verifyMfaCredential(
  userId: string,
  encryptedSecret: string,
  code: string,
): Promise<boolean> {
  let secret: string;
  try {
    secret = decryptSecret(encryptedSecret);
  } catch {
    return false;
  }
  if (await verifyTotpCode(secret, code)) return true;

  // Atomic conditional update makes recovery credentials single-use even when
  // two login attempts race with the same code.
  const consumed = await query(
    `UPDATE mfa_recovery_codes SET used_at = now()
      WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL
      RETURNING id`,
    [userId, hashRecoveryCode(code)],
  );
  return Boolean(consumed.rowCount);
}

export async function authRoutes(app: FastifyInstance): Promise<void> {
  // Dedicated brute-force throttle for credential endpoints, far stricter than
  // the global per-org budget and keyed purely by client IP so it cannot be
  // widened by an authenticated (or header-spoofing) caller. Disabled under the
  // test switch, mirroring the global limiter, since the suite drives one IP.
  const authRateLimit =
    process.env.BASTION_DISABLE_RATE_LIMIT === '1'
      ? {}
      : {
          config: {
            rateLimit: {
              max: 10,
              timeWindow: '1 minute',
              keyGenerator: (req: FastifyRequest) => `auth:${req.ip}`,
            },
          },
        };

  app.post('/auth/register', authRateLimit, async (req, reply) => {
    const input = RegisterInput.parse(req.body);
    const existing = await query(`SELECT 1 FROM users WHERE email = $1`, [input.email]);
    if (existing.rowCount) {
      throw new AppError('conflict', 'An account with this email already exists.', {
        suggestion: 'Sign in instead, or use a different email.',
      });
    }

    let created: { userId: string; orgId: string };
    try {
      created = await withTransaction(async (c) => {
        // Public registration can never create a platform principal. Platform
        // roles are granted only through the authenticated administration path
        // (or an out-of-band bootstrap), after identity ownership is established.
        const userId = (
          await c.query(
            `INSERT INTO users(email,name,password_hash,is_platform_admin) VALUES ($1,$2,$3,$4) RETURNING id`,
            [input.email, input.name, await hashPassword(input.password), false],
          )
        ).rows[0].id as string;

        // Ensure unique slug.
        let slug = slugify(input.organizationName);
        let n = 0;
        while ((await c.query(`SELECT 1 FROM organizations WHERE slug=$1`, [slug])).rowCount) {
          slug = `${slugify(input.organizationName)}-${++n}`;
        }
        const orgId = (
          await c.query(
            `INSERT INTO organizations(name,slug,plan) VALUES ($1,$2,'free') RETURNING id`,
            [input.organizationName, slug],
          )
        ).rows[0].id as string;
        await c.query(
          `INSERT INTO organization_members(organization_id,user_id,role) VALUES ($1,$2,'owner')`,
          [orgId, userId],
        );
        await c.query(`INSERT INTO subscriptions(organization_id,plan) VALUES ($1,'free')`, [
          orgId,
        ]);
        return { userId, orgId };
      });
    } catch (err) {
      // A concurrent registration for the same address loses the CITEXT UNIQUE
      // race here; surface it as the same clean 409 as the pre-check above rather
      // than a 500. (23505 = unique_violation.)
      if ((err as { code?: string }).code === '23505') {
        throw new AppError('conflict', 'An account with this email already exists.', {
          suggestion: 'Sign in instead, or use a different email.',
        });
      }
      throw err;
    }
    const { userId, orgId } = created;

    await audit(
      { organizationId: orgId, userId, actorLabel: input.name },
      'org.created',
      `created organization ${input.organizationName}`,
      { type: 'organization', id: orgId },
    );

    const token = await createSession(userId, req.headers['user-agent']);
    setSessionCookie(reply, token);
    return reply.status(201).send({ userId, organizationId: orgId });
  });

  app.post('/auth/login', authRateLimit, async (req, reply) => {
    const input = LoginInput.parse(req.body);
    const { rows } = await query<{
      id: string;
      name: string;
      password_hash: string;
      status: string;
      mfa_enabled: boolean;
      mfa_secret: string | null;
    }>(
      `SELECT id, name, password_hash, status, mfa_enabled, mfa_secret FROM users WHERE email = $1`,
      [input.email],
    );
    const user = rows[0];
    // Always run a password verification — against the real hash when the account
    // exists, otherwise against a dummy — so an attacker cannot distinguish
    // "no such account" from "wrong password" by response timing.
    const passwordOk = await verifyPassword(
      input.password,
      user?.password_hash ?? (await dummyHash()),
    );
    if (!user || !passwordOk) {
      if (user) await recordLoginFailure(user.id, input.email);
      throw new AppError('unauthenticated', 'Invalid email or password.', {
        suggestion: 'Check your credentials and try again.',
      });
    }
    if (user.status === 'suspended') {
      await recordLoginFailure(user.id, input.email, 'account suspended');
      throw new AppError('forbidden', 'This account has been suspended.', {
        suggestion: 'Contact support for assistance.',
      });
    }
    if (user.mfa_enabled) {
      // An enabled account must always have an encrypted secret. Treat corrupt
      // state exactly like a bad second factor and never bypass MFA.
      if (!input.mfaCode) return reply.send({ mfaRequired: true });
      const mfaOk = user.mfa_secret
        ? await verifyMfaCredential(user.id, user.mfa_secret, input.mfaCode)
        : false;
      if (!mfaOk) {
        await recordLoginFailure(user.id, input.email, 'invalid MFA code');
        throw new AppError('unauthenticated', 'Invalid MFA code.', {
          suggestion: 'Enter a current authenticator code or an unused recovery code.',
        });
      }
    }
    await query(`UPDATE users SET last_login_at = now() WHERE id = $1`, [user.id]);
    const token = await createSession(user.id, req.headers['user-agent']);
    setSessionCookie(reply, token);
    return { userId: user.id, name: user.name };
  });

  app.post('/auth/logout', async (req, reply) => {
    const cookie = (req as typeof req & { cookies?: Record<string, string> }).cookies?.session;
    if (cookie) await query(`DELETE FROM user_sessions WHERE token_hash = $1`, [sha256Hex(cookie)]);
    reply.clearCookie('session', { path: '/' });
    return { ok: true };
  });

  app.get('/auth/me', async (req) => {
    const cookie = (req as typeof req & { cookies?: Record<string, string> }).cookies?.session;
    if (!cookie) throw new AppError('unauthenticated', 'Not signed in.');
    const { rows } = await query<{
      id: string;
      name: string;
      email: string;
      is_platform_admin: boolean;
      platform_role: string | null;
      status: string;
    }>(
      `SELECT u.id, u.name, u.email, u.is_platform_admin, u.platform_role, u.status
         FROM user_sessions s JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = $1 AND s.expires_at > now()`,
      [sha256Hex(cookie)],
    );
    if (!rows[0]) throw new AppError('unauthenticated', 'Session expired.');
    // A suspended account must not be able to use an outstanding session, mirroring
    // resolveSession (§4). Suspension normally deletes sessions, but this keeps the
    // check consistent across every authenticated surface.
    if (rows[0].status === 'suspended') throw new AppError('unauthenticated', 'Session expired.');
    const {
      is_platform_admin: legacyPlatformAdmin,
      platform_role,
      status: _status,
      ...user
    } = rows[0];
    void _status;
    const platformRole: PlatformRole =
      platform_role && platform_role !== 'user'
        ? (platform_role as PlatformRole)
        : legacyPlatformAdmin
          ? 'owner'
          : 'user';
    // Match resolveSession: platform_role is authoritative, while the legacy
    // boolean remains a fallback for accounts that have not been migrated.
    const isPlatformAdmin = isPlatformSuperuser(platformRole);
    const orgs = await query(
      `SELECT o.id, o.name, o.slug, m.role, o.plan
         FROM organization_members m JOIN organizations o ON o.id = m.organization_id
        WHERE m.user_id = $1 ORDER BY o.created_at`,
      [rows[0].id],
    );
    return {
      user: { ...user, isPlatformAdmin, platformRole },
      organizations: orgs.rows,
      isPlatformAdmin,
      // Platform RBAC surfaced to the dashboard so it can render the admin nav /
      // controls. NOTE: this is convenience only — every /admin route independently
      // enforces the same permissions server-side.
      platformRole,
      platformPermissions: platformPermissionsFor(platformRole),
    };
  });
}

/** Session-only MFA enrollment routes, registered under the authenticated app surface. */
export async function mfaRoutes(app: FastifyInstance): Promise<void> {
  app.post('/auth/mfa/setup', async (req) => {
    const ctx = requireSession(req);
    const { rows } = await query<{ email: string; mfa_enabled: boolean }>(
      `SELECT email, mfa_enabled FROM users WHERE id = $1`,
      [ctx.userId],
    );
    const user = rows[0];
    if (!user) throw new AppError('unauthenticated', 'Session expired.');
    if (user.mfa_enabled) {
      throw new AppError('conflict', 'MFA is already enabled.', {
        suggestion: 'Disable MFA before enrolling a different authenticator.',
      });
    }

    const setup = createTotpSetup(user.email, process.env.PRODUCT_NAME ?? 'Bastion');
    await query(
      `UPDATE users SET mfa_secret = $2, mfa_enabled = false, updated_at = now() WHERE id = $1`,
      [ctx.userId, encryptSecret(setup.secret)],
    );
    return { secret: setup.secret, otpauthUri: setup.uri };
  });

  app.post('/auth/mfa/confirm', async (req) => {
    const ctx = requireSession(req);
    const { code } = MfaCodeInput.parse(req.body);
    const { rows } = await query<{ mfa_secret: string | null; mfa_enabled: boolean }>(
      `SELECT mfa_secret, mfa_enabled FROM users WHERE id = $1`,
      [ctx.userId],
    );
    const user = rows[0];
    if (!user?.mfa_secret) {
      throw new AppError('conflict', 'MFA setup has not been started.', {
        suggestion: 'Start MFA setup before confirming a code.',
      });
    }
    if (user.mfa_enabled) {
      throw new AppError('conflict', 'MFA is already enabled.');
    }

    let valid = false;
    try {
      valid = await verifyTotpCode(decryptSecret(user.mfa_secret), code);
    } catch {
      valid = false;
    }
    if (!valid) {
      throw new AppError('unauthenticated', 'Invalid MFA code.', {
        suggestion: 'Enter the current code from your authenticator app.',
      });
    }

    const recoveryCodes = generateRecoveryCodes();
    await withTransaction(async (client) => {
      await client.query(`DELETE FROM mfa_recovery_codes WHERE user_id = $1`, [ctx.userId]);
      await client.query(
        `INSERT INTO mfa_recovery_codes(user_id, code_hash)
         SELECT $1, unnest($2::text[])`,
        [ctx.userId, recoveryCodes.map(hashRecoveryCode)],
      );
      await client.query(`UPDATE users SET mfa_enabled = true, updated_at = now() WHERE id = $1`, [
        ctx.userId,
      ]);
    });
    await audit(ctx, 'auth.mfa_enabled', 'enabled multi-factor authentication', {
      type: 'user',
      id: ctx.userId,
    });
    return { enabled: true, recoveryCodes };
  });

  app.post('/auth/mfa/disable', async (req) => {
    const ctx = requireSession(req);
    const { code } = MfaCodeInput.parse(req.body);
    const { rows } = await query<{ mfa_secret: string | null; mfa_enabled: boolean }>(
      `SELECT mfa_secret, mfa_enabled FROM users WHERE id = $1`,
      [ctx.userId],
    );
    const user = rows[0];
    if (!user?.mfa_enabled || !user.mfa_secret) {
      throw new AppError('conflict', 'MFA is not enabled.');
    }
    if (!(await verifyMfaCredential(ctx.userId, user.mfa_secret, code))) {
      throw new AppError('unauthenticated', 'Invalid MFA code.', {
        suggestion: 'Enter a current authenticator code or an unused recovery code.',
      });
    }

    await withTransaction(async (client) => {
      await client.query(
        `UPDATE users SET mfa_enabled = false, mfa_secret = NULL, updated_at = now() WHERE id = $1`,
        [ctx.userId],
      );
      await client.query(`DELETE FROM mfa_recovery_codes WHERE user_id = $1`, [ctx.userId]);
    });
    await audit(ctx, 'auth.mfa_disabled', 'disabled multi-factor authentication', {
      type: 'user',
      id: ctx.userId,
    });
    return { enabled: false };
  });
}

function requireSession(req: FastifyRequest) {
  const ctx = req.auth;
  if (!ctx || ctx.kind !== 'session' || !ctx.userId) {
    throw new AppError('unauthenticated', 'A signed-in browser session is required.', {
      suggestion: 'Sign in with your account before managing MFA.',
    });
  }
  return ctx as typeof ctx & { userId: string };
}

function setSessionCookie(reply: import('fastify').FastifyReply, token: string) {
  reply.setCookie('session', token, {
    path: '/',
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: SESSION_TTL_DAYS * 86_400,
  });
}
