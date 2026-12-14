import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { buildApp } from './app.js';
import { CUSTOMER_PREFIX, customerOpenApi, customerOperations } from './lib/customer-contract.js';

describe('customer API contract', () => {
  let app: FastifyInstance;
  beforeAll(async () => {
    vi.stubEnv('LOG_LEVEL', 'silent');
    vi.stubEnv('BASTION_DISABLE_RATE_LIMIT', '1');
    app = await buildApp();
    await app.ready();
  });
  afterAll(async () => {
    await app?.close();
    vi.unstubAllEnvs();
  });

  it('registers the whole documented customer surface and no privileged endpoints', async () => {
    const res = await app.inject('/api/v1/openapi.json');
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual(customerOpenApi());
    for (const op of customerOperations) {
      expect(app.hasRoute({ method: op.method, url: CUSTOMER_PREFIX + op.path })).toBe(true);
    }
    for (const path of [
      '/admin/users',
      '/internal/builds/claim',
      '/projects/:id/purge',
      '/sentinel/ai-consent',
      '/sentinel/billing/webhook',
      '/projects/:id/licenses',
    ]) {
      for (const method of ['POST', 'GET', 'PUT', 'PATCH', 'DELETE'] as const) {
        expect(app.hasRoute({ method, url: CUSTOMER_PREFIX + path })).toBe(false);
      }
    }
  });

  it('denies each authenticated operation without credentials before reading a request body', async () => {
    for (const op of customerOperations.filter((operation) => operation.access !== 'public')) {
      const url =
        CUSTOMER_PREFIX + op.path.replace(/:\w+/g, '7803813d-637b-4c86-8f05-513f650dcf13');
      const res = await app.inject({ method: op.method, url });
      expect(res.statusCode, `${op.method} ${url}`).toBe(401);
      expect(res.json().error.code).toBe('unauthenticated');
    }
  });

  it('returns server-generated request IDs and bounded caller correlation IDs', async () => {
    const res = await app.inject({
      url: '/api/v1/projects',
      headers: { 'x-correlation-id': 'pipeline-001', 'request-id': 'forged' },
    });
    expect(res.statusCode).toBe(401);
    expect(res.headers['x-request-id']).toMatch(/^[a-f0-9-]{36}$/);
    expect(res.json().error).toMatchObject({
      requestId: res.headers['x-request-id'],
      correlationId: 'pipeline-001',
    });
    expect(res.headers['cache-control']).toBe('no-store');
    const unknown = await app.inject('/api/v1/internal/builds/claim');
    expect(unknown.statusCode).toBe(404);
    expect(unknown.json().error).toMatchObject({ code: 'not_found' });
  });
});
