import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { query, withTransaction } from '@bastion/database';
import { AppError, notFound } from '@bastion/shared';
import { getSentinelStorage as getStorage, getStorage as getProtectStorage } from '@bastion/storage';
import {
  InputKind,
  ScanPolicy,
  Plan,
  encryptArtifact,
  sentinelConfig,
  Report,
  toSarif,
  planLimits,
} from '@bastion/sentinel';
import { sentinelAccess } from '../lib/sentinel.js';
import { resolveAuth } from '../plugins/auth.js';
import { audit } from '../lib/audit.js';
import { requirePermission, requirePlatformPermission, type AuthContext } from '../lib/context.js';
import type { RouteRegistrar } from '../lib/route-registrar.js';

const Id = z.object({ id: z.string().uuid() });
const FindingStatus = z.enum(['open', 'accepted', 'resolved', 'false_positive']);
const ProtectSource = z.union([
  z.object({ uploadId: z.string().uuid() }).strict(),
  z.object({ buildId: z.string().uuid(), artifactId: z.string().uuid() }).strict(),
]);
const summaryColumns =
  'id,project_id,filename,input_kind,sha256,size_bytes,status,stage,stages,error_code,created_at,started_at,finished_at,expires_at';
async function scan(org: string, id: string) {
  const row = (
    await query(
      "SELECT * FROM sentinel_scans WHERE organization_id=$1 AND id=$2 AND status NOT IN ('deleted','deleting')",
      [org, id],
    )
  ).rows[0];
  if (!row) throw notFound('Sentinel scan');
  return row;
}

function publicFinding(finding: { data: { id: string }; id: string; status: string }) {
  return { ...finding.data, id: finding.id, findingKey: finding.data.id, status: finding.status };
}

async function protectSource(ctx: AuthContext, source: z.infer<typeof ProtectSource>, maxBytes: number) {
  const isUpload = 'uploadId' in source;
  requirePermission(ctx, isUpload ? 'project:read' : 'build:read');
  const { rows: [artifact] } = isUpload
    ? await query(
        `SELECT storage_key,filename,sha256,size_bytes FROM uploads
          WHERE organization_id=$1 AND id=$2 AND kind='jar' AND status='completed'`,
        [ctx.organizationId, source.uploadId],
      )
    : await query(
        `SELECT a.storage_key,a.filename,a.sha256,a.size_bytes FROM build_artifacts a
          JOIN builds b ON b.id=a.build_id AND b.organization_id=a.organization_id
          WHERE b.organization_id=$1 AND b.id=$2 AND a.id=$3
            AND b.status='succeeded' AND a.kind='protected_jar'
            AND (b.report->'toolVersions'->>'mode') IS DISTINCT FROM 'simulation'`,
        [ctx.organizationId, source.buildId, source.artifactId],
      );
  if (!artifact || !/\.jar$/i.test(artifact.filename)) throw notFound('Protect JAR');
  if (Number(artifact.size_bytes) > maxBytes) {
    throw new AppError('upload_rejected', 'Artifact size is outside the Sentinel limit.');
  }
  const bytes = await getProtectStorage()
    .getObject(isUpload ? 'uploads' : 'artifacts', artifact.storage_key, maxBytes, AbortSignal.timeout(30_000))
    .catch((cause: { code?: string }) => {
      if (cause.code === 'object_too_large') {
        throw new AppError('upload_rejected', 'Artifact size is outside the Sentinel limit.');
      }
      throw new AppError('storage_error', 'Could not read the Protect JAR.', { cause });
    });
  if (createHash('sha256').update(bytes).digest('hex') !== artifact.sha256) {
    throw new AppError('upload_rejected', 'The Protect JAR no longer matches its recorded checksum.');
  }
  const filename = artifact.filename.replace(/[^\w. ()-]/g, '_');
  return { bytes, filename: filename.length > 200 ? `${filename.slice(0, 196)}.jar` : filename };
}

export async function sentinelRoutes(app: FastifyInstance, routes: RouteRegistrar = app) {
  app.addContentTypeParser('application/octet-stream', { parseAs: 'buffer' }, (_req, body, done) =>
    done(null, body),
  );
  routes.get('/sentinel/status', async (req) => ({
    enabled: sentinelConfig().enabled,
    product: 'sentinel',
    aiEnabled: sentinelConfig().aiEnabled,
  }));
  routes.get('/sentinel/projects', async (req) => {
    await sentinelAccess(req.auth!);
    return {
      projects: (
        await query(
          'SELECT * FROM sentinel_projects WHERE organization_id=$1 ORDER BY created_at DESC',
          [req.auth!.organizationId],
        )
      ).rows,
    };
  });
  routes.post('/sentinel/projects', async (req, reply) => {
    const ctx = req.auth!;
    const { limits } = await sentinelAccess(ctx, 'sentinel:write');
    const input = z.object({ name: z.string().trim().min(1).max(120) }).parse(req.body);
    const project = await withTransaction(async (c) => {
      const grant = (
        await c.query('SELECT * FROM sentinel_entitlements WHERE organization_id=$1 FOR UPDATE', [
          ctx.organizationId,
        ])
      ).rows[0];
      if (grant.status !== 'active')
        throw new AppError('forbidden', 'Sentinel access is suspended.');
      const count = Number(
        (
          await c.query('SELECT count(*) FROM sentinel_projects WHERE organization_id=$1', [
            ctx.organizationId,
          ])
        ).rows[0].count,
      );
      if (count >= planLimits(grant.plan).projects)
        throw new AppError('plan_limit_exceeded', 'Sentinel project limit reached.');
      try {
        return (
          await c.query(
            'INSERT INTO sentinel_projects(organization_id,name,created_by) VALUES($1,$2,$3) RETURNING *',
            [ctx.organizationId, input.name, ctx.userId],
          )
        ).rows[0];
      } catch (error) {
        if ((error as { code?: string }).code === '23505')
          throw new AppError('conflict', 'A Sentinel project with this name already exists.');
        throw error;
      }
    });
    await audit(ctx, 'sentinel.project_created', 'created Sentinel project', {
      type: 'sentinel_project',
      id: project.id,
    });
    return reply.status(201).send({ project });
  });
  routes.post(
    '/sentinel/projects/:id/scans',
    {
      bodyLimit: sentinelConfig().maxInputBytes,
      onRequest: async (req) => {
        const ctx = await resolveAuth(req);
        if (!ctx) throw new AppError('unauthenticated', 'Authentication required.');
        await sentinelAccess(ctx, 'sentinel:scan');
      },
    },
    async (req, reply) => {
      const ctx = req.auth!;
      const { config, limits, entitlement } = await sentinelAccess(ctx, 'sentinel:scan');
      const { id: projectId } = Id.parse(req.params);
      const project = (
        await query('SELECT id FROM sentinel_projects WHERE organization_id=$1 AND id=$2', [
          ctx.organizationId,
          projectId,
        ])
      ).rows[0];
      if (!project) throw notFound('Sentinel project');
      const customerApi = req.routeOptions.config.customerApi;
      const maxBytes = Math.min(limits.artifactBytes, config.maxInputBytes);
      const source = customerApi && req.headers['content-type']?.split(';')[0] === 'application/json'
        ? await protectSource(ctx, ProtectSource.parse(req.body), maxBytes)
        : null;
      const input = source?.bytes ?? (Buffer.isBuffer(req.body) ? req.body : null);
      if (
        !input ||
        input.length < 4 ||
        input.length > maxBytes
      )
        throw new AppError('upload_rejected', 'Artifact size is outside the Sentinel limit.');
      if (input.readUInt16LE(0) !== 0x4b50)
        throw new AppError('upload_rejected', 'Upload a Java source ZIP or JAR archive.');
      const kind = InputKind.parse(req.headers['x-sentinel-kind'] ?? 'jar');
      const filename = z
        .string()
        .min(1)
        .max(200)
        .regex(/^[\w. ()-]+\.(jar|zip)$/i)
        .parse(source?.filename ?? req.headers['x-sentinel-filename']);
      if (customerApi && (kind === 'source' ? !/\.zip$/i.test(filename) : !/\.jar$/i.test(filename))) {
        throw new AppError('validation_failed', 'The filename extension must match the Sentinel input kind.');
      }
      const policy = ScanPolicy.parse({
        dependencyLookup: req.headers['x-sentinel-dependencies'] !== 'false',
        aiRequested: req.headers['x-sentinel-ai'] === 'true',
        aiPublicTestConfirmed: req.headers['x-sentinel-ai-public-test'] === 'true',
      });
      if (
        policy.aiRequested &&
        (!config.aiEnabled || !entitlement.ai_consent_at || limits.aiPerMonth === 0)
      )
        throw new AppError(
          'forbidden',
          'AI requires a supporting Sentinel plan, organization consent and an enabled processing policy.',
        );
      if (policy.aiRequested && config.aiPublicTestOnly && !policy.aiPublicTestConfirmed)
        throw new AppError(
          'forbidden',
          'This development Gemini key requires explicit confirmation that the artifact is public/test code without confidential, personal or customer data.',
        );
      const id = randomUUID(),
        sha256 = createHash('sha256').update(input).digest('hex');
      const idempotency = z.string().uuid().optional().parse(
        (customerApi ? req.headers['idempotency-key'] : undefined) ?? req.headers['x-idempotency-key'],
      );
      const key = `org/${ctx.organizationId}/sentinel/${id}/input.enc`;
      const admitted = await withTransaction(async (c) => {
        const grant = (
          await c.query('SELECT * FROM sentinel_entitlements WHERE organization_id=$1 FOR UPDATE', [
            ctx.organizationId,
          ])
        ).rows[0];
        const currentLimits = planLimits(grant.plan);
        if (grant.status !== 'active')
          throw new AppError('forbidden', 'Sentinel access is suspended.');
        if (input.length > currentLimits.artifactBytes)
          throw new AppError('plan_limit_exceeded', 'Sentinel artifact limit reached.');
        if (policy.aiRequested && (!grant.ai_consent_at || currentLimits.aiPerMonth === 0))
          throw new AppError('forbidden', 'AI consent or entitlement changed before admission.');
        if (idempotency) {
          const existing = (
            await c.query(
              'SELECT id,sha256,input_kind,project_id,status,filename,policy FROM sentinel_scans WHERE organization_id=$1 AND idempotency_key=$2',
              [ctx.organizationId, idempotency],
            )
          ).rows[0];
          if (existing) {
            if (
              existing.sha256 !== sha256 ||
              existing.input_kind !== kind ||
              existing.project_id !== projectId ||
              (customerApi && (existing.filename !== filename ||
                JSON.stringify(ScanPolicy.parse(existing.policy)) !== JSON.stringify(policy)))
            )
              throw new AppError(
                'conflict',
                'Idempotency key was already used for a different scan.',
              );
            return existing;
          }
        }
        const used = Number(
          (
            await c.query(
              "SELECT coalesce(sum(quantity),0) total FROM sentinel_usage WHERE organization_id=$1 AND metric='scan' AND period=date_trunc('month',now())::date",
              [ctx.organizationId],
            )
          ).rows[0].total,
        );
        if (used >= currentLimits.scansPerMonth)
          throw new AppError('plan_limit_exceeded', 'Sentinel monthly scan limit reached.');
        await c.query(
          `INSERT INTO sentinel_scans(id,organization_id,project_id,filename,input_kind,sha256,size_bytes,storage_key,policy,expires_at,created_by)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,now()+$10*interval '1 day',$11)`,
          [
            id,
            ctx.organizationId,
            projectId,
            filename,
            kind,
            sha256,
            input.length,
            key,
            JSON.stringify(policy),
            config.retentionDays,
            ctx.userId,
          ],
        );
        if (idempotency)
          await c.query('UPDATE sentinel_scans SET idempotency_key=$2 WHERE id=$1', [
            id,
            idempotency,
          ]);
        await c.query(
          "INSERT INTO sentinel_usage(organization_id,scan_id,metric,quantity) VALUES($1,$2,'scan',1),($1,$2,'bytes',$3)",
          [ctx.organizationId, id, input.length],
        );
        return null;
      });
      if (admitted)
        return reply
          .status(202)
          .send({ scanId: admitted.id, sha256, status: admitted.status, reused: true });
      try {
        const encrypted = encryptArtifact(
          input,
          config.encryptionKey,
          `${ctx.organizationId}/${id}`,
        );
        await getStorage().putObject('uploads', key, encrypted, 'application/octet-stream');
        await withTransaction(async (c) => {
          const current = (
            await c.query(
              "SELECT id FROM sentinel_scans WHERE id=$1 AND status='uploading' FOR UPDATE",
              [id],
            )
          ).rows[0];
          if (!current) throw new AppError('conflict', 'Scan ingestion was cancelled.');
          await c.query(
            "INSERT INTO sentinel_scan_artifacts(organization_id,scan_id,kind,storage_key,sha256) VALUES($1,$2,'input',$3,$4)",
            [ctx.organizationId, id, key, sha256],
          );
          await c.query(
            "UPDATE sentinel_scans SET status='queued',stage='queued' WHERE id=$1 AND status='uploading'",
            [id],
          );
        });
      } catch {
        await query(
          "UPDATE sentinel_scans SET status='failed',error_code='storage_failed',finished_at=now() WHERE id=$1 AND status='uploading'",
          [id],
        );
        await getStorage()
          .delete('uploads', key)
          .catch(() => {});
        throw new AppError('storage_error', 'Artifact storage failed or ingestion was cancelled.');
      }
      await audit(ctx, 'sentinel.scan_created', 'queued Sentinel scan', {
        type: 'sentinel_scan',
        id,
      });
      return reply.status(202).send({ scanId: id, sha256, status: 'queued' });
    },
  );
  routes.get('/sentinel/scans', async (req) => {
    await sentinelAccess(req.auth!);
    const q = z
      .object({
        projectId: z.string().uuid().optional(),
        limit: z.coerce.number().int().min(1).max(100).default(50),
        offset: z.coerce.number().int().min(0).max(100_000).default(0),
      })
      .parse(req.query);
    return {
      scans: (
        await query(
          `SELECT ${summaryColumns} FROM sentinel_scans WHERE organization_id=$1 AND ($2::uuid IS NULL OR project_id=$2) AND status NOT IN ('deleted','deleting') ORDER BY created_at DESC,id DESC LIMIT $3 OFFSET $4`,
          [req.auth!.organizationId, q.projectId ?? null, q.limit, q.offset],
        )
      ).rows,
    };
  });
  routes.get('/sentinel/scans/:id', async (req) => {
    await sentinelAccess(req.auth!);
    const { id } = Id.parse(req.params);
    const row = await scan(req.auth!.organizationId, id);
    const investigation =
      (
        await query(
          'SELECT status,error_code,next_attempt_at FROM sentinel_ai_investigations WHERE organization_id=$1 AND scan_id=$2',
          [req.auth!.organizationId, id],
        )
      ).rows[0] ?? null;
    const { storage_key, lease_token, worker_id, created_by, ...safe } = row;
    if (req.routeOptions.config.customerApi) {
      const { heartbeat_at, idempotency_key, report, ...status } = safe;
      const counts = report
        ? (await query<{ severity: string; cwe: string; count: number }>(
            `SELECT severity,cwe,count(*)::int AS count FROM sentinel_findings
              WHERE organization_id=$1 AND scan_id=$2 GROUP BY severity,cwe ORDER BY severity,cwe`,
            [req.auth!.organizationId, id],
          )).rows
        : null;
      const summary = report ? { coverage: report.coverage, counts, aiStatus: report.ai.status } : null;
      return { scan: status, summary, investigation };
    }
    const findings = (
      await query(
        'SELECT id,status,data FROM sentinel_findings WHERE organization_id=$1 AND scan_id=$2 ORDER BY created_at,id',
        [req.auth!.organizationId, id],
      )
    ).rows.map(publicFinding);
    return { scan: safe, findings, investigation };
  });
  routes.get('/sentinel/scans/:id/findings', async (req) => {
    const ctx = req.auth!;
    await sentinelAccess(ctx);
    const { id } = Id.parse(req.params);
    const q = z.object({
      severity: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
      status: FindingStatus.optional(),
      cwe: z.string().max(40).optional(),
      limit: z.coerce.number().int().min(1).max(100).default(50),
      offset: z.coerce.number().int().min(0).max(100_000).default(0),
    }).parse(req.query);
    await scan(ctx.organizationId, id);
    const { rows } = await query(
      `SELECT id,status,data FROM sentinel_findings WHERE organization_id=$1 AND scan_id=$2
        AND ($3::text IS NULL OR severity=$3) AND ($4::text IS NULL OR status=$4)
        AND ($5::text IS NULL OR cwe=$5) ORDER BY created_at,id LIMIT $6 OFFSET $7`,
      [ctx.organizationId, id, q.severity ?? null, q.status ?? null, q.cwe ?? null, q.limit, q.offset],
    );
    return { findings: rows.map(publicFinding) };
  });
  routes.get('/sentinel/scans/:id/export', async (req, reply) => {
    const ctx = req.auth!;
    await sentinelAccess(ctx);
    const { id } = Id.parse(req.params);
    const format = z
      .object({ format: z.enum(['json', 'sarif']).default('json') })
      .parse(req.query).format;
    const row = await scan(ctx.organizationId, id);
    if (!row.report) throw new AppError('conflict', 'This scan has no report yet.');
    const report = Report.parse(row.report);
    const statuses = (
      await query(
        'SELECT finding_key,status FROM sentinel_findings WHERE organization_id=$1 AND scan_id=$2',
        [ctx.organizationId, id],
      )
    ).rows;
    for (const finding of report.findings)
      finding.status = statuses.find((f) => f.finding_key === finding.id)?.status ?? finding.status;
    await audit(ctx, 'sentinel.report_exported', 'exported Sentinel report', {
      type: 'sentinel_scan',
      id,
    });
    return reply
      .header(
        'content-disposition',
        `attachment; filename="sentinel-${id}.${format === 'sarif' ? 'sarif' : 'json'}"`,
      )
      .header('cache-control', 'no-store')
      .send(format === 'sarif' ? toSarif(report) : report);
  });
  routes.post('/sentinel/scans/:id/cancel', async (req) => {
    const ctx = req.auth!;
    await sentinelAccess(ctx, 'sentinel:scan');
    const { id } = Id.parse(req.params);
    await scan(ctx.organizationId, id);
    const changed = await query(
      "UPDATE sentinel_scans SET status='cancelled',stage='cancelled',finished_at=now(),lease_token=NULL WHERE organization_id=$1 AND id=$2 AND status IN ('queued','running','uploading') RETURNING id",
      [ctx.organizationId, id],
    );
    if (!changed.rowCount) throw new AppError('conflict', 'Only an active scan can be cancelled.');
    await query(
      "UPDATE sentinel_ai_investigations SET status='cancelled' WHERE organization_id=$1 AND scan_id=$2 AND status IN ('pending','running')",
      [ctx.organizationId, id],
    );
    await audit(ctx, 'sentinel.scan_cancelled', 'cancelled Sentinel scan', {
      type: 'sentinel_scan',
      id,
    });
    return { ok: true };
  });
  routes.delete('/sentinel/scans/:id', async (req) => {
    const ctx = req.auth!;
    await sentinelAccess(ctx, 'sentinel:delete');
    const { id } = Id.parse(req.params);
    await scan(ctx.organizationId, id);
    await query(
      "UPDATE sentinel_scans SET status='deleting',lease_token=NULL,stage='deleting' WHERE organization_id=$1 AND id=$2",
      [ctx.organizationId, id],
    );
    await query(
      "UPDATE sentinel_ai_investigations SET status='cancelled' WHERE organization_id=$1 AND scan_id=$2",
      [ctx.organizationId, id],
    );
    await audit(ctx, 'sentinel.scan_deleted', 'scheduled Sentinel artifact and report deletion', {
      type: 'sentinel_scan',
      id,
    });
    return { status: 'deleting' };
  });
  routes.patch('/sentinel/findings/:id', async (req) => {
    const ctx = req.auth!;
    await sentinelAccess(ctx, 'sentinel:write');
    const { id } = Id.parse(req.params);
    const input = z
      .object({ status: FindingStatus })
      .parse(req.body);
    const row = await query(
      `UPDATE sentinel_findings f SET status=$3 WHERE f.organization_id=$1 AND f.id=$2 AND EXISTS(SELECT 1 FROM sentinel_scans s WHERE s.id=f.scan_id AND s.status IN ('succeeded','partial')) RETURNING f.id`,
      [ctx.organizationId, id, input.status],
    );
    if (!row.rowCount) throw notFound('Sentinel finding');
    await audit(ctx, 'sentinel.finding_updated', 'updated Sentinel finding status', {
      type: 'sentinel_finding',
      id,
    });
    return { ok: true };
  });
  routes.get('/sentinel/overview', async (req) => {
    const ctx = req.auth!;
    await sentinelAccess(ctx);
    const counts = (
      await query(
        `SELECT (SELECT count(*) FROM sentinel_projects WHERE organization_id=$1) projects,(SELECT count(*) FROM sentinel_scans WHERE organization_id=$1 AND status NOT IN ('deleted','deleting')) scans,(SELECT count(*) FROM sentinel_findings WHERE organization_id=$1 AND status='open') open_findings`,
        [ctx.organizationId],
      )
    ).rows[0];
    const severity = (
      await query(
        "SELECT severity,count(*) count FROM sentinel_findings WHERE organization_id=$1 AND status='open' GROUP BY severity",
        [ctx.organizationId],
      )
    ).rows;
    const trends = (
      await query(
        "SELECT date_trunc('day',created_at)::date day,count(*) scans FROM sentinel_scans WHERE organization_id=$1 AND created_at>now()-interval '30 days' AND status NOT IN ('deleted','deleting') GROUP BY 1 ORDER BY 1",
        [ctx.organizationId],
      )
    ).rows;
    return { counts, severity, trends };
  });
  routes.get('/sentinel/billing', async (req) => {
    const ctx = req.auth!;
    const { limits, entitlement, config } = await sentinelAccess(ctx, 'sentinel:read', true);
    const usage = (
      await query(
        "SELECT metric,sum(quantity) quantity FROM sentinel_usage WHERE organization_id=$1 AND period=date_trunc('month',now())::date GROUP BY metric",
        [ctx.organizationId],
      )
    ).rows;
    return {
      entitlement: {
        plan: entitlement.plan,
        status: entitlement.status,
        ai_consent_at: entitlement.ai_consent_at,
      },
      limits,
      usage,
      aiEnabled: config.aiEnabled,
      aiPublicTestOnly: config.aiPublicTestOnly,
      plans: ['developer', 'professional', 'enterprise'],
      checkoutEnabled:
        !!process.env.STRIPE_SECRET_KEY &&
        !!(
          process.env.SENTINEL_STRIPE_PRICE_PROFESSIONAL ||
          process.env.SENTINEL_STRIPE_PRICE_ENTERPRISE
        ),
      checkoutPlans: process.env.STRIPE_SECRET_KEY
        ? ['professional', 'enterprise'].filter(
            (plan) => !!process.env[`SENTINEL_STRIPE_PRICE_${plan.toUpperCase()}`],
          )
        : [],
      processingDisclosure: config.aiPublicTestOnly
        ? 'Local development uses the Gemini free tier for public/test code only. Minimized finding and bytecode context is sent to Google. Do not submit confidential, personal or customer data. Provider data use depends on the applicable terms and region. Organization consent and a separate confirmation for each scan are required. This mode is unavailable in production.'
        : 'Optional Gemini investigations send minimized, redacted finding and bytecode context to Google. Organization consent and approved paid processing terms are required.',
    };
  });
  routes.put('/sentinel/ai-consent', async (req) => {
    const ctx = req.auth!;
    await sentinelAccess(ctx, 'sentinel:billing', true);
    if (ctx.kind !== 'session')
      throw new AppError('forbidden', 'Organization AI consent requires an interactive account.');
    const { consent } = z.object({ consent: z.boolean() }).parse(req.body);
    await query(
      'UPDATE sentinel_entitlements SET ai_consent_at=CASE WHEN $2 THEN now() ELSE NULL END,ai_consent_user_id=$3,updated_at=now() WHERE organization_id=$1',
      [ctx.organizationId, consent, ctx.userId],
    );
    if (!consent)
      await query(
        "UPDATE sentinel_ai_investigations SET status='cancelled' WHERE organization_id=$1 AND status IN ('pending','running')",
        [ctx.organizationId],
      );
    await audit(
      ctx,
      'sentinel.ai_consent_changed',
      consent ? 'authorized external Gemini processing' : 'revoked external Gemini processing',
    );
    return { ok: true };
  });
  routes.put('/admin/sentinel/entitlements/:id', async (req) => {
    const ctx = req.auth!;
    requirePlatformPermission(ctx, 'platform.credits.adjust');
    const { id } = Id.parse(req.params);
    const input = z.object({ plan: Plan, status: z.enum(['active', 'suspended']) }).parse(req.body);
    if (!(await query('SELECT id FROM organizations WHERE id=$1', [id])).rowCount)
      throw notFound('Organization');
    await query(
      'INSERT INTO sentinel_entitlements(organization_id,plan,status) VALUES($1,$2,$3) ON CONFLICT(organization_id) DO UPDATE SET plan=$2,status=$3,updated_at=now()',
      [id, input.plan, input.status],
    );
    await audit(
      ctx,
      'sentinel.entitlement_changed',
      'changed Sentinel entitlement',
      { type: 'organization', id },
      { plan: input.plan, status: input.status },
    );
    return { ok: true };
  });
}

export async function sentinelInternalRoutes(app: FastifyInstance) {
  app.addHook('onRequest', async (req) => {
    const expected = process.env.SENTINEL_WORKER_API_TOKEN ?? '';
    const supplied = req.headers.authorization?.replace(/^Bearer /, '') ?? '';
    const a = Buffer.from(expected),
      b = Buffer.from(supplied);
    if (expected.length < 24 || a.length !== b.length || !timingSafeEqual(a, b))
      throw new AppError('unauthenticated', 'Invalid Sentinel worker token.');
  });
  app.post('/internal/sentinel/claim', async (req) => {
    const { workerId } = z.object({ workerId: z.string().min(1).max(120) }).parse(req.body);
    const token = randomUUID();
    const row = await withTransaction(async (c) => {
      await c.query(
        `UPDATE sentinel_scans SET status=CASE WHEN attempts>=3 THEN 'failed' ELSE 'queued' END,error_code=CASE WHEN attempts>=3 THEN 'worker_lease_exhausted' ELSE NULL END,lease_token=NULL WHERE status='running' AND heartbeat_at<now()-interval '180 seconds'`,
      );
      const result = await c.query(
        `UPDATE sentinel_scans SET status='running',stage='archive-validation',worker_id=$1,lease_token=$2,attempts=attempts+1,heartbeat_at=now(),started_at=coalesce(started_at,now()) WHERE id=(SELECT s.id FROM sentinel_scans s JOIN sentinel_entitlements e USING(organization_id) WHERE s.status='queued' AND e.status='active' AND s.expires_at>now() ORDER BY s.created_at FOR UPDATE OF s SKIP LOCKED LIMIT 1) RETURNING *`,
        [workerId, token],
      );
      return result.rows[0];
    });
    if (!row) return { scan: null };
    return {
      scan: {
        id: row.id,
        organizationId: row.organization_id,
        inputKind: row.input_kind,
        sha256: row.sha256,
        storageKey: row.storage_key,
        policy: row.policy,
        leaseToken: token,
      },
    };
  });
  app.post('/internal/sentinel/scans/:id/heartbeat', async (req) => {
    const { id } = Id.parse(req.params);
    const input = z
      .object({
        leaseToken: z.string().uuid(),
        stage: z.string().max(80),
        stages: z.array(z.unknown()).max(30).optional(),
      })
      .parse(req.body);
    const row = await query(
      "UPDATE sentinel_scans SET heartbeat_at=now(),stage=$3,stages=coalesce($4::jsonb,stages) WHERE id=$1 AND lease_token=$2 AND status='running' RETURNING id",
      [id, input.leaseToken, input.stage, input.stages ? JSON.stringify(input.stages) : null],
    );
    return { active: !!row.rowCount };
  });
  app.post('/internal/sentinel/scans/:id/result', { bodyLimit: 48 * 1024 ** 2 }, async (req) => {
    const { id } = Id.parse(req.params);
    const input = z
      .object({
        leaseToken: z.string().uuid(),
        report: Report.optional(),
        errorCode: z
          .string()
          .regex(/^[a-z0-9_]{1,100}$/)
          .optional(),
      })
      .parse(req.body);
    await withTransaction(async (c) => {
      const row = (
        await c.query(
          "SELECT * FROM sentinel_scans WHERE id=$1 AND lease_token=$2 AND status='running' FOR UPDATE",
          [id, input.leaseToken],
        )
      ).rows[0];
      if (!row) throw new AppError('conflict', 'The Sentinel scan lease is no longer active.');
      if (!input.report) {
        await c.query(
          "UPDATE sentinel_scans SET status='failed',stage='failed',error_code=$2,finished_at=now(),lease_token=NULL WHERE id=$1",
          [id, input.errorCode ?? 'analysis_failed'],
        );
        return;
      }
      if (input.report.sha256 !== row.sha256)
        throw new AppError('validation_failed', 'Scan report digest does not match the input.');
      const entitlement = (
        await c.query('SELECT * FROM sentinel_entitlements WHERE organization_id=$1', [
          row.organization_id,
        ])
      ).rows[0];
      const aiAllowed =
        row.policy.aiRequested &&
        sentinelConfig().aiEnabled &&
        (!sentinelConfig().aiPublicTestOnly || row.policy.aiPublicTestConfirmed === true) &&
        entitlement?.ai_consent_at &&
        entitlement.status === 'active';
      input.report.ai.status = aiAllowed
        ? 'pending'
        : row.policy.aiRequested
          ? 'not_authorized'
          : 'disabled';
      for (const finding of input.report.findings) {
        const found = (
          await c.query(
            'INSERT INTO sentinel_findings(organization_id,scan_id,finding_key,severity,cwe,data) VALUES($1,$2,$3,$4,$5,$6) RETURNING id',
            [
              row.organization_id,
              id,
              finding.id,
              finding.severity,
              finding.cwe,
              JSON.stringify(finding),
            ],
          )
        ).rows[0];
        for (const evidence of finding.evidence)
          await c.query(
            'INSERT INTO sentinel_evidence(organization_id,finding_id,data) VALUES($1,$2,$3)',
            [row.organization_id, found.id, JSON.stringify(evidence)],
          );
      }
      for (const dep of input.report.dependencies)
        await c.query(
          'INSERT INTO sentinel_dependencies(organization_id,scan_id,data) VALUES($1,$2,$3)',
          [row.organization_id, id, JSON.stringify(dep)],
        );
      if (aiAllowed)
        await c.query(
          'INSERT INTO sentinel_ai_investigations(organization_id,scan_id) VALUES($1,$2) ON CONFLICT DO NOTHING',
          [row.organization_id, id],
        );
      const partial =
        input.report.coverage.failedFiles > 0 ||
        input.report.stages.some((s) => s.status === 'partial');
      await c.query(
        "UPDATE sentinel_scans SET status=$2,stage='complete',report=$3,stages=$4,finished_at=now(),lease_token=NULL WHERE id=$1",
        [
          id,
          partial ? 'partial' : 'succeeded',
          JSON.stringify(input.report),
          JSON.stringify(input.report.stages),
        ],
      );
    });
    return { ok: true };
  });
}
