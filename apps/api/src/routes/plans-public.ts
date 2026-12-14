import type { FastifyInstance } from 'fastify';
import { publicPlanCatalog } from '@bastion/shared';
import { loadPlanOverrides } from '../lib/plan.js';

export async function publicPlanRoutes(app: FastifyInstance): Promise<void> {
  app.get('/public/plans', async (_req, reply) => {
    // Owner changes should be reflected immediately; no session or private settings are exposed.
    reply.header('Cache-Control', 'no-store');
    return { plans: publicPlanCatalog(await loadPlanOverrides()) };
  });
}
