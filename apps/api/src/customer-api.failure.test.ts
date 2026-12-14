import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { buildApp } from './app.js';

const { query, checkBuckets } = vi.hoisted(() => ({ query: vi.fn(), checkBuckets: vi.fn() }));
vi.mock('@bastion/database', async (original) => ({
  ...(await original<typeof import('@bastion/database')>()),
  getPool: () => ({ query }),
  query,
}));
vi.mock('@bastion/storage', async (original) => ({
  ...(await original<typeof import('@bastion/storage')>()),
  getStorage: () => ({ checkBuckets }),
}));

describe('customer API failure responses', () => {
  let app: FastifyInstance;
  beforeEach(async () => {
    vi.stubEnv('LOG_LEVEL', 'silent');
    vi.stubEnv('BASTION_DISABLE_RATE_LIMIT', '1');
    vi.stubEnv('SENTINEL_ENABLED', 'false');
    query.mockReset().mockResolvedValue({ rows: [{}] });
    checkBuckets.mockReset().mockResolvedValue(undefined);
    app = await buildApp();
  });
  afterEach(async () => {
    await app.close();
    vi.unstubAllEnvs();
  });

  it('separates liveness from database and bucket readiness without disclosing dependency details', async () => {
    query.mockRejectedValueOnce(new Error('database connection contains private data'));
    const databaseOutage = await app.inject('/api/v1/ready');
    expect(databaseOutage.statusCode).toBe(503);
    expect(databaseOutage.json().error).toMatchObject({ code: 'service_unavailable' });
    expect(databaseOutage.body).not.toContain('private data');
    expect((await app.inject('/api/v1/health')).statusCode).toBe(200);
    checkBuckets.mockRejectedValueOnce(new Error('private store endpoint'));
    const storageOutage = await app.inject('/api/v1/ready');
    expect(storageOutage.statusCode).toBe(503);
    expect(storageOutage.body).not.toContain('private store endpoint');
  });

  it('fails closed during key lookup outages', async () => {
    query.mockRejectedValueOnce(new Error('sensitive connection string'));
    const response = await app.inject({
      url: '/api/v1/projects',
      headers: { authorization: `Bearer bpk_live_${'x'.repeat(43)}` },
    });
    expect(response.statusCode).toBe(500);
    expect(response.json().error).toMatchObject({ code: 'internal_error' });
    expect(response.body).not.toContain('sensitive connection string');
  });
});
