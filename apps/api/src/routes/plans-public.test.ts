import Fastify from 'fastify';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { PLAN_LIMITS, PLANS, capabilitiesForPlan } from '@bastion/shared';

const state = vi.hoisted(() => ({ load: vi.fn() }));
vi.mock('../lib/plan.js', () => ({ loadPlanOverrides: state.load }));
import { publicPlanRoutes } from './plans-public.js';

const app = Fastify();
afterAll(async () => {
  await app.close();
});
beforeEach(() => {
  state.load.mockReset();
  state.load.mockResolvedValue({});
});
afterEach(() => {
  vi.clearAllMocks();
});
await app.register(publicPlanRoutes);

describe('public plan catalog', () => {
  it('publishes every tier in rank order with all configured quotas and benefits without authentication', async () => {
    const response = await app.inject({ method: 'GET', url: '/public/plans' });
    expect(response.statusCode).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    const plans = response.json().plans;
    expect(plans.map((plan: { id: string }) => plan.id)).toEqual(PLANS);
    for (const [index, id] of PLANS.entries()) {
      expect(plans[index]).toEqual({
        id,
        limits: PLAN_LIMITS[id],
        capabilities: capabilitiesForPlan(id),
      });
    }
    expect(plans.at(-1).limits).toMatchObject({
      maxProjects: Number.MAX_SAFE_INTEGER,
      maxArtifactBytes: 64 * 1024 ** 3,
      apiRequestsPerMinute: 20_000,
      auditLogRetentionDays: 1_095,
    });
  });
  it('reflects complete owner overrides without inheriting or advertising disabled benefits', async () => {
    state.load.mockResolvedValue({
      pro: ['stringEncryption'],
      team: [],
      bastion_max: ['nativeAot', 'resistanceBenchmark'],
    });
    const plans = (await app.inject({ method: 'GET', url: '/public/plans' })).json().plans;
    expect(plans.find((plan: { id: string }) => plan.id === 'pro').capabilities).toEqual([
      'stringEncryption',
    ]);
    expect(plans.find((plan: { id: string }) => plan.id === 'team').capabilities).toEqual([]);
    expect(plans.find((plan: { id: string }) => plan.id === 'bastion_max').capabilities).toEqual([
      'nativeAot',
    ]);
    expect(plans[0].capabilities).toEqual(capabilitiesForPlan('free'));
  });
  it('does not silently return defaults when current entitlements cannot be read', async () => {
    state.load.mockRejectedValue(new Error('Database unavailable'));
    expect((await app.inject({ method: 'GET', url: '/public/plans' })).statusCode).toBe(500);
  });
});
