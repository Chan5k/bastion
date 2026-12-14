import { z } from 'zod';
import { getPool, query } from '@bastion/database';
import { getSentinelStorage, getStorage } from '@bastion/storage';
import {
  AppError,
  BUILD_STAGES,
  BUILD_STATUSES,
  MINECRAFT_PRESETS,
  MinecraftPlatform,
  PRESETS,
} from '@bastion/shared';
import { sentinelConfig } from '@bastion/sentinel';
import { projectScopeId, requireOrganizationScope, requirePermission } from '../lib/context.js';
import type { RouteRegistrar } from '../lib/route-registrar.js';
import { loadEnv } from '../lib/env.js';
import { CUSTOMER_SCOPES } from '../lib/key-scopes.js';
import { streamJob } from '../lib/job-events.js';
import { sentinelAccess } from '../lib/sentinel.js';
import { sentinelCheckout } from './sentinel-billing.js';
import { resolveAuth } from '../plugins/auth.js';

export async function customerResources(app: RouteRegistrar) {
  const env = loadEnv();
  const sentinel = sentinelConfig();
  app.post('/sentinel/billing/checkout', sentinelCheckout);

  app.get('/builds/:id/events', async (req, reply) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'build:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    return streamJob(reply, async () => {
      const current = await resolveAuth(req, true);
      if (!current) return undefined;
      requirePermission(current, 'build:read');
      const {
        rows: [build],
      } = await query<{ status: string }>(
        `SELECT id,status,stage,error_code,started_at,finished_at FROM builds
          WHERE id=$1 AND organization_id=$2 AND ($3::uuid IS NULL OR project_id=$3)
            AND (report->'toolVersions'->>'mode') IS DISTINCT FROM 'simulation'`,
        [id, ctx.organizationId, projectScopeId(ctx)],
      );
      return build;
    });
  });
  app.get('/sentinel/scans/:id/events', async (req, reply) => {
    const ctx = req.auth!;
    await sentinelAccess(ctx);
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    return streamJob(reply, async () => {
      const current = await resolveAuth(req, true);
      if (!current) return undefined;
      await sentinelAccess(current);
      const {
        rows: [scan],
      } = await query<{ status: string }>(
        `SELECT id,status,stage,stages,error_code,started_at,finished_at FROM sentinel_scans
          WHERE id=$1 AND organization_id=$2 AND status NOT IN ('deleting','deleted')`,
        [id, ctx.organizationId],
      );
      return scan;
    });
  });

  app.get('/health', async () => ({ status: 'ok', version: 'v1' }));
  app.get('/ready', async (_req, reply) => {
    const signal = AbortSignal.timeout(2_000);
    const checkDatabase = async () => {
      const statement = {
        text: "SELECT 1 FROM schema_migrations WHERE name='0024_customer_build_retries.sql'",
        query_timeout: 2_000,
      };
      const { rows } = await getPool().query(statement);
      if (!rows.length) throw new Error('Customer API migration is missing');
    };
    const checks = await Promise.allSettled([
      checkDatabase(),
      getStorage().checkBuckets(signal),
      ...(sentinel.enabled ? [getSentinelStorage().checkBuckets(signal)] : []),
    ]);
    if (checks.some((check) => check.status === 'rejected')) {
      return reply.code(503).send({
        error: {
          code: 'service_unavailable',
          message: 'A required API dependency is unavailable.',
        },
      });
    }
    return { status: 'ready' };
  });
  app.get('/capabilities', async () => ({
    version: 'v1',
    scopes: CUSTOMER_SCOPES,
    protect: {
      uploadKinds: ['jar', 'aar', 'zip', 'apk', 'aab'],
      buildInputKinds: ['jar', 'aar', 'zip'],
      maxUploadBytes: env.UPLOAD_MAX_BYTES,
      buildStages: BUILD_STAGES,
      buildStatuses: BUILD_STATUSES,
      minecraftPlatforms: MinecraftPlatform.options,
    },
    sentinel: {
      enabled: sentinel.enabled,
      aiEnabled: sentinel.aiEnabled,
      maxInputBytes: sentinel.maxInputBytes,
      reportFormats: ['json', 'sarif'],
    },
  }));
  app.get('/protect/presets', async (req) => {
    requirePermission(req.auth!, 'project:read');
    return { presets: PRESETS, minecraftPresets: MINECRAFT_PRESETS };
  });
  app.get('/credits/balance', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'billing:read');
    requireOrganizationScope(ctx, 'read organization credits');
    const {
      rows: [org],
    } = await query<{ credit_balance: string }>(
      'SELECT credit_balance::text FROM organizations WHERE id=$1',
      [ctx.organizationId],
    );
    if (!org) throw new AppError('not_found', 'Organization not found.');
    return { balance: org.credit_balance };
  });

  app.get('/usage/history', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'billing:read');
    requireOrganizationScope(ctx, 'read organization usage history');
    const q = z
      .object({
        from: z.string().date().optional(),
        to: z.string().date().optional(),
        limit: z.coerce.number().int().min(1).max(100).default(50),
        offset: z.coerce.number().int().min(0).max(100_000).default(0),
      })
      .refine((value) => !value.from || !value.to || value.from <= value.to, {
        message: 'from must be on or before to.',
      })
      .parse(req.query);
    const { rows } = await query(
      `SELECT id::text,metric,quantity::text,period::text,recorded_at FROM usage_records
        WHERE organization_id=$1 AND ($2::date IS NULL OR period >= $2)
          AND ($3::date IS NULL OR period <= $3)
        ORDER BY recorded_at DESC,id DESC LIMIT $4 OFFSET $5`,
      [ctx.organizationId, q.from ?? null, q.to ?? null, q.limit, q.offset],
    );
    return { usage: rows };
  });
  app.get('/credits/transactions', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'billing:read');
    requireOrganizationScope(ctx, 'read organization credit history');
    const page = z
      .object({
        limit: z.coerce.number().int().min(1).max(100).default(50),
        offset: z.coerce.number().int().min(0).max(100_000).default(0),
      })
      .parse(req.query);
    const { rows } = await query(
      `SELECT id,amount,previous_balance,new_balance,created_at FROM credit_adjustments
        WHERE organization_id=$1 ORDER BY created_at DESC,id DESC LIMIT $2 OFFSET $3`,
      [ctx.organizationId, page.limit, page.offset],
    );
    return { transactions: rows };
  });
  app.get('/builds/:id/artifacts', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'build:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const {
      rows: [result],
    } = await query(
      `SELECT COALESCE(
          (SELECT json_agg(a ORDER BY a.created_at,a.id) FROM
            (SELECT id,kind,filename,size_bytes::text,sha256,sensitive,created_at
               FROM build_artifacts WHERE build_id=b.id AND organization_id=b.organization_id AND b.status='succeeded') a),
          '[]'::json) artifacts FROM builds b
        WHERE b.id=$1 AND b.organization_id=$2 AND ($3::uuid IS NULL OR b.project_id=$3)
          AND (b.report->'toolVersions'->>'mode') IS DISTINCT FROM 'simulation'`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!result) throw new AppError('not_found', 'Build not found.');
    return result;
  });
}
