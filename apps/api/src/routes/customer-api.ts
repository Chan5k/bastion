import type {
  FastifyInstance,
  FastifyRequest,
  RouteHandlerMethod,
  RouteShorthandOptions,
} from 'fastify';
import { ZodError } from 'zod';
import { AppError, forbidden } from '@bastion/shared';
import { requirePermission } from '../lib/context.js';
import { loadEnv } from '../lib/env.js';
import { customerOpenApi, customerOperations } from '../lib/customer-contract.js';
import type { RouteRegistrar } from '../lib/route-registrar.js';
import { resolveAuth } from '../plugins/auth.js';
import { apiKeyRoutes } from './apikeys.js';
import { buildRoutes } from './builds.js';
import { customerResources } from './customer-resources.js';
import { licenseRoutes } from './licenses.js';
import { miscRoutes } from './misc.js';
import { projectRoutes } from './projects.js';
import { sentinelRoutes } from './sentinel.js';
import { uploadRoutes } from './uploads.js';

function correlationId(req: FastifyRequest): string {
  const value = req.headers['x-correlation-id'];
  return typeof value === 'string' && /^[a-zA-Z0-9._-]{1,80}$/.test(value) ? value : req.id;
}

/** Register only contract-listed handlers, with the customer interface's authentication. */
export async function customerApiRoutes(app: FastifyInstance) {
  const origins = new Set(
    loadEnv()
      .CORS_ORIGINS.split(',')
      .map((value) => value.trim()),
  );
  const openApi = customerOpenApi();
  const remaining = new Map(
    customerOperations.map((route) => [`${route.method} ${route.source}`, route]),
  );
  const mount =
    (method: (typeof customerOperations)[number]['method']) =>
    (
      source: string,
      opts: RouteShorthandOptions | RouteHandlerMethod,
      handler?: RouteHandlerMethod,
    ) => {
      const key = `${method} ${source}`;
      const operation = remaining.get(key);
      if (!operation) return;
      remaining.delete(key);
      const options = typeof opts === 'function' ? {} : opts;
      const action = typeof opts === 'function' ? opts : handler!;
      app.route({
        ...options,
        config: { ...options.config, customerApi: true },
        method,
        url: operation.path,
        handler: async (req, reply) => action.call(app, req, reply),
        onRequest: [
          async (req) => {
            if (operation.access === 'public') return;
            const ctx = await resolveAuth(req);
            const kind = operation.access === 'session' ? 'session' : 'apikey';
            if (!ctx) throw new AppError('unauthenticated', 'Authentication required.');
            if (ctx.kind !== kind) {
              throw forbidden(
                kind === 'session'
                  ? 'use this operation without a dashboard session'
                  : 'use this API without a bearer key',
              );
            }
            if (kind === 'session' && req.headers.origin && !origins.has(req.headers.origin)) {
              throw forbidden('use this session operation from this origin');
            }
            const selectedOrg = req.headers['x-org-id'];
            if (
              kind === 'session' &&
              selectedOrg &&
              String(selectedOrg).toLowerCase() !== ctx.organizationId
            ) {
              throw forbidden('use this session operation in the selected organization');
            }
            if (operation.access !== 'session' && operation.access !== 'bearer') {
              requirePermission(ctx, operation.access);
            }
            req.auth = ctx;
          },
          ...[options.onRequest ?? []].flat(),
        ],
      });
    };
  // The shared handlers use Fastify's ordinary shorthand overloads. The adapter
  // handles both the two-argument and three-argument forms at this boundary.
  const routes = {
    get: mount('GET'),
    post: mount('POST'),
    patch: mount('PATCH'),
    put: mount('PUT'),
    delete: mount('DELETE'),
  } as unknown as RouteRegistrar;

  app.addHook('onSend', async (req, reply, payload) => {
    reply.header('x-request-id', req.id).header('x-correlation-id', correlationId(req));
    if (!reply.hasHeader('cache-control')) reply.header('cache-control', 'no-store');
    return payload;
  });
  app.addHook('preSerialization', async (req, _reply, payload) => {
    if (
      payload &&
      typeof payload === 'object' &&
      'error' in payload &&
      payload.error &&
      typeof payload.error === 'object'
    ) {
      return {
        ...payload,
        error: { ...payload.error, requestId: req.id, correlationId: correlationId(req) },
      };
    }
    return payload;
  });
  app.setNotFoundHandler((_req, reply) =>
    reply.code(404).send({ error: { code: 'not_found', message: 'API endpoint not found.' } }),
  );
  app.setErrorHandler((err, req, reply) => {
    if (err instanceof AppError) return reply.code(err.status).send(err.toJSON());
    if (err instanceof ZodError) {
      const { fieldErrors, formErrors } = err.flatten();
      return reply.code(422).send({
        error: {
          code: 'validation_failed',
          message: 'Request validation failed.',
          details: { fields: fieldErrors, form: formErrors },
        },
      });
    }
    const status = (err as { statusCode?: number }).statusCode;
    const clientErrors: Record<number, { code: string; message: string }> = {
      400: { code: 'malformed_request', message: 'Request body or headers are malformed.' },
      413: { code: 'request_too_large', message: 'Request body exceeds the endpoint limit.' },
      415: { code: 'unsupported_media_type', message: 'Request content type is unsupported.' },
      429: { code: 'rate_limited', message: 'Too many requests.' },
    };
    if (status && clientErrors[status])
      return reply.code(status).send({ error: clientErrors[status] });
    if ((err as { code?: string }).code === '23505') {
      return reply
        .code(409)
        .send({
          error: { code: 'conflict', message: 'A resource with these values already exists.' },
        });
    }
    req.log.error(
      { errorCode: (err as { code?: string }).code, route: req.routeOptions.url },
      'Customer API request failed',
    );
    return reply.code(500).send({
      error: {
        code: 'internal_error',
        message: 'An unexpected error occurred.',
      },
    });
  });
  routes.get('/openapi.json', async () => openApi);
  await customerResources(routes);
  await apiKeyRoutes(routes);
  await projectRoutes(routes);
  await uploadRoutes(routes);
  await buildRoutes(routes);
  await sentinelRoutes(app, routes);
  await licenseRoutes(routes);
  await miscRoutes(routes);
  if (remaining.size)
    throw new Error(`Missing customer API handlers: ${[...remaining.keys()].join(', ')}`);
}
