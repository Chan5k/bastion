import Fastify, { LogController, type FastifyInstance, type FastifyRequest } from 'fastify';
import { randomUUID } from 'node:crypto';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import { ZodError } from 'zod';
import { AppError, PLAN_LIMITS, type Plan } from '@bastion/shared';
import { query } from '@bastion/database';
import { loadEnv } from './lib/env.js';
import { requireAuth, resolveAuth } from './plugins/auth.js';
import { authRoutes, mfaRoutes } from './routes/auth.js';
import { projectRoutes } from './routes/projects.js';
import { uploadRoutes } from './routes/uploads.js';
import { buildRoutes } from './routes/builds.js';
import { licenseRoutes } from './routes/licenses.js';
import { publicLicensingRoutes } from './routes/licensing-public.js';
import { publicPlanRoutes } from './routes/plans-public.js';
import { recoveryRoutes } from './routes/recovery.js';
import { invitationRoutes, publicInvitationRoutes } from './routes/invitations.js';
import { apiKeyRoutes } from './routes/apikeys.js';
import { teamRoutes } from './routes/team.js';
import { adminRoutes } from './routes/admin.js';
import { miscRoutes } from './routes/misc.js';
import { internalRoutes } from './routes/internal.js';
import { sentinelConfig } from '@bastion/sentinel';
import { sentinelRoutes, sentinelInternalRoutes } from './routes/sentinel.js';
import { sentinelBillingRoutes } from './routes/sentinel-billing.js';
import { customerApiRoutes } from './routes/customer-api.js';
import { CUSTOMER_PREFIX } from './lib/customer-contract.js';

export async function buildApp(): Promise<FastifyInstance> {
  const env = loadEnv();
  const sentinel = sentinelConfig();
  const app = Fastify({
    logger: {
      level: process.env.LOG_LEVEL ?? 'info',
      redact: ['req.headers.authorization', 'req.headers.cookie', 'res.headers["set-cookie"]'],
    },
    logController: new LogController({ disableRequestLogging: true }),
    requestIdHeader: false,
    genReqId: () => randomUUID(),
    trustProxy: env.API_TRUST_PROXY ? env.API_TRUST_PROXY.split(',').map((value) => value.trim()) : false,
    bodyLimit: 5 * 1024 * 1024,
    requestTimeout: 120_000,
  });

  await app.register(helmet, {
    xContentTypeOptions: true,
    frameguard: { action: 'deny' },
    referrerPolicy: { policy: 'no-referrer' },
    hsts: env.NODE_ENV === 'production' ? { maxAge: 31_536_000, includeSubDomains: true } : false,
    // This service serves JSON, not executable documents, so no browser resource
    // type needs to load from any origin.
    contentSecurityPolicy: { directives: { defaultSrc: ["'none'"] } },
  });
  await app.register(cookie, { secret: env.SESSION_SECRET });
  await app.register(cors, {
    origin: env.CORS_ORIGINS.split(',').map((s) => s.trim()),
    credentials: true,
    exposedHeaders: ['x-request-id', 'x-correlation-id', 'retry-after', 'x-ratelimit-remaining'],
  });
  app.addHook('onResponse', async (req, reply) => {
    req.log.info({
      method: req.method, route: req.routeOptions.url ?? '<unmatched>',
      statusCode: reply.statusCode, durationMs: reply.elapsedTime,
    }, 'HTTP request');
  });

  // Per-org rate limiting driven by plan. Falls back to IP for anon requests.
  //
  // The bucket key is derived from the SERVER-RESOLVED auth context, never from a
  // client-supplied header. A previous version keyed on the raw `X-Org-Id`
  // header, which let an attacker mint a fresh rate-limit bucket per request
  // (rotating the header) and completely bypass the limit — including on the
  // unauthenticated login endpoint. `resolveAuth` is memoized per request so the
  // key generator and the max() resolver share a single lookup.
  const cachedAuth = (req: FastifyRequest) => resolveAuth(req).catch(() => null);
  const sentinelRequest = (req: FastifyRequest) =>
    /^\/(?:api\/v1\/)?sentinel\//.test(req.routeOptions.url ?? req.url);
  await app.register(rateLimit, {
    global: true,
    // Trusted worker polling (/internal/*) is authenticated by the worker token
    // and runs continuously — it must not consume the public per-IP budget.
    // BASTION_DISABLE_RATE_LIMIT is a test-only switch (default off): the
    // integration suite drives everything through one IP via app.inject, which
    // would otherwise share a single per-IP bucket that real per-org clients don't.
    allowList: (req) =>
      req.url.startsWith('/internal/') ||
      (env.NODE_ENV !== 'production' && process.env.BASTION_DISABLE_RATE_LIMIT === '1'),
    max: async (req) => {
      const ctx = await cachedAuth(req);
      if (!ctx) return env.API_ANONYMOUS_RPM;
      if (sentinelRequest(req)) return sentinel.apiRpm;
      const plan = (
        await query<{ plan: Plan }>(`SELECT plan FROM organizations WHERE id=$1`, [
          ctx.organizationId,
        ])
      ).rows[0]?.plan;
      return PLAN_LIMITS[plan ?? 'free'].apiRequestsPerMinute;
    },
    timeWindow: '1 minute',
    keyGenerator: async (req) => {
      const ctx = await cachedAuth(req);
      return ctx
        ? `${sentinelRequest(req) ? 'sentinel:' : ''}org:${ctx.organizationId}`
        : `ip:${req.ip}`;
    },
  });

  // Uniform error shape: AppError → its JSON; Zod → validation_failed.
  app.setErrorHandler((err, _req, reply) => {
    if (err instanceof AppError) return reply.status(err.status).send(err.toJSON());
    if (err instanceof ZodError) {
      return reply.status(422).send({
        error: {
          code: 'validation_failed',
          message: 'Request validation failed.',
          details: err.flatten().fieldErrors,
        },
      });
    }
    if ((err as { statusCode?: number }).statusCode === 429) {
      return reply.status(429).send({
        error: {
          code: 'rate_limited',
          message: 'Too many requests.',
          suggestion: 'Slow down and retry shortly.',
        },
      });
    }
    reply.log.error(err);
    // Unexpected errors: keep internals out of production responses, but never
    // leave a developer staring at a blank "unexpected error" locally.
    const expose = env.NODE_ENV !== 'production';
    const e = err as Error;
    return reply.status(500).send({
      error: {
        code: 'internal_error',
        message: expose ? `Unexpected server error: ${e.message}` : 'An unexpected error occurred.',
        suggestion: expose
          ? 'See the API server logs for the full stack trace.'
          : 'If this persists, contact support with the request id.',
        ...(expose ? { details: { stack: e.stack?.split('\n').slice(0, 5) } } : {}),
      },
    });
  });

  app.get('/health', async () => ({
    status: 'ok',
    product: env.PRODUCT_NAME,
    sentinel: { enabled: sentinel.enabled, aiEnabled: sentinel.aiEnabled },
  }));

  // Public (no session): auth + device-facing licensing.
  await app.register(async (r) => {
    await authRoutes(r);
    await publicLicensingRoutes(r);
    await publicPlanRoutes(r);
    await recoveryRoutes(r);
    await publicInvitationRoutes(r);
  });

  // Internal worker surface (worker token auth).
  await app.register(internalRoutes);
  await app.register(sentinelInternalRoutes);
  await app.register(sentinelBillingRoutes);
  await app.register(customerApiRoutes, { prefix: CUSTOMER_PREFIX });

  // Authenticated app surface.
  await app.register(async (r) => {
    requireAuth(r);
    await mfaRoutes(r);
    await invitationRoutes(r);
    await projectRoutes(r);
    await uploadRoutes(r);
    await buildRoutes(r);
    await licenseRoutes(r);
    await apiKeyRoutes(r);
    await teamRoutes(r);
    await adminRoutes(r);
    await miscRoutes(r);
    await r.register(async (sentinelApi) => { await sentinelRoutes(sentinelApi); });
  });

  return app;
}
