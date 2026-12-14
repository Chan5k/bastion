import { afterEach, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { buildApp } from './app.js';

describe('HTTP security headers', () => {
  let app: FastifyInstance | undefined;

  afterEach(async () => {
    await app?.close();
  });

  it('sets nosniff on the health response', async () => {
    process.env.BASTION_DISABLE_RATE_LIMIT = '1';
    process.env.LOG_LEVEL = 'silent';
    app = await buildApp();

    const response = await app.inject({ method: 'GET', url: '/health' });
    expect(response.statusCode).toBe(200);
    expect(response.headers['x-content-type-options']).toBe('nosniff');
  });
});
