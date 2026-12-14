import { beforeAll, afterAll, describe, it, expect, vi } from 'vitest';
import { randomUUID, createHmac } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { query, migrateUp, closePool } from '@bastion/database';
import {
  analyzeArtifact,
  decryptArtifact,
  sentinelConfig,
  ProviderFailure,
} from '@bastion/sentinel';
import { fixtureZip } from '../../../../packages/sentinel/src/test-zip.js';
import { reserveAI, processAI } from '../../../../workers/sentinel-worker/src/ai.js';
import { processScan } from '../../../../workers/sentinel-worker/src/process.js';
import { cleanupSentinel } from '../../../../workers/sentinel-worker/src/cleanup.js';
import { verifyStripeSignature } from './sentinel-billing.js';
const objects = vi.hoisted(() => new Map<string, Buffer>());
vi.mock('@bastion/storage', () => ({
  getSentinelStorage: () => ({
    putObject: async (_bucket: string, key: string, data: Buffer) => {
      objects.set(key, data);
    },
    delete: async (_bucket: string, key: string) => {
      objects.delete(key);
    },
  }),
  getStorage: () => ({
    putObject: async (_bucket: string, key: string, data: Buffer) => {
      objects.set(key, data);
    },
    delete: async (_bucket: string, key: string) => {
      objects.delete(key);
    },
  }),
}));
// Explicit opt-in protects the active database: the suite refuses a non-test database name.
const enabled =
  process.env.SENTINEL_TEST_DATABASE === 'true' &&
  /bastion_sentinel_test_/.test(process.env.DATABASE_URL ?? '');
const suite = enabled ? describe : describe.skip;
suite('Sentinel tenant, queue, billing and quota integration', () => {
  let app: FastifyInstance,
    a: string,
    b: string,
    orgA: string,
    orgB: string,
    userA: string,
    project: string,
    scanId: string;
  const prefix = randomUUID();
  const worker = 'sentinel-test-worker-token-0123456789012345';
  const key = Buffer.alloc(32, 5).toString('base64');
  const source = fixtureZip([
    {
      name: 'App.java',
      body: 'import java.security.MessageDigest; class App { public void f() throws Exception { MessageDigest.getInstance("MD5"); } }',
    },
  ]);
  beforeAll(async () => {
    process.env.SENTINEL_ENABLED = 'true';
    process.env.SENTINEL_ARTIFACT_ENCRYPTION_KEY = key;
    process.env.SENTINEL_WORKER_API_TOKEN = worker;
    process.env.SENTINEL_AI_ENABLED = 'false';
    process.env.BASTION_DISABLE_RATE_LIMIT = '1';
    process.env.LOG_LEVEL = 'silent';
    await migrateUp();
    const { buildApp } = await import('../app.js');
    app = await buildApp();
    async function register(label: string) {
      const r = await app.inject({
        method: 'POST',
        url: '/auth/register',
        payload: {
          name: label,
          email: `${prefix}-${label}@example.test`,
          password: 'a-secure-test-password',
          organizationName: prefix + label,
        },
      });
      expect(r.statusCode).toBe(201);
      return { cookie: r.headers['set-cookie']!.toString().split(';')[0]!, ...r.json() };
    }
    const aa = await register('a'),
      bb = await register('b');
    a = aa.cookie;
    b = bb.cookie;
    orgA = aa.organizationId;
    orgB = bb.organizationId;
    userA = aa.userId;
  });
  afterAll(async () => {
    await app?.close();
    await closePool();
  });
  it('legacy sessions retain Protect access and Sentinel project enrollment is separate', async () => {
    const before = (
      await query('SELECT credit_balance,plan FROM organizations WHERE id=$1', [orgA])
    ).rows[0];
    expect((await app.inject({ url: '/projects', headers: { cookie: a } })).statusCode).toBe(200);
    const r = await app.inject({
      method: 'POST',
      url: '/sentinel/projects',
      headers: { cookie: a },
      payload: { name: 'Java app' },
    });
    expect(r.statusCode).toBe(201);
    project = r.json().project.id;
    expect(
      (await app.inject({ url: '/sentinel/projects', headers: { cookie: b } })).json().projects,
    ).toEqual([]);
    expect(
      (await query('SELECT credit_balance,plan FROM organizations WHERE id=$1', [orgA])).rows[0],
    ).toEqual(before);
    expect((await query('SELECT id FROM projects WHERE organization_id=$1', [orgA])).rowCount).toBe(
      0,
    );
  });
  it('encrypts original upload and deduplicates concurrent admission', async () => {
    const headers = {
      cookie: a,
      'content-type': 'application/octet-stream',
      'x-sentinel-kind': 'source',
      'x-sentinel-filename': 'source.zip',
      'x-idempotency-key': randomUUID(),
    };
    const responses = await Promise.all(
      [1, 2].map(() =>
        app.inject({
          method: 'POST',
          url: `/sentinel/projects/${project}/scans`,
          headers,
          payload: source,
        }),
      ),
    );
    expect(responses.map((r) => r.statusCode)).toEqual([202, 202]);
    expect(responses[0]!.json().scanId).toBe(responses[1]!.json().scanId);
    scanId = responses[0]!.json().scanId;
    const encrypted = [...objects.values()][0]!;
    expect(encrypted.includes(Buffer.from('MessageDigest'))).toBe(false);
    expect(decryptArtifact(encrypted, key, `${orgA}/${scanId}`)).toEqual(source);
    expect(
      Number(
        (
          await query(
            "SELECT sum(quantity) total FROM sentinel_usage WHERE organization_id=$1 AND metric='scan'",
            [orgA],
          )
        ).rows[0].total,
      ),
    ).toBe(1);
  });
  it('hides every cross-tenant scan, export and mutation', async () => {
    for (const [method, url, payload] of [
      ['GET', `/sentinel/scans/${scanId}`, undefined],
      ['GET', `/sentinel/scans/${scanId}/export`, undefined],
      ['POST', `/sentinel/scans/${scanId}/cancel`, undefined],
      ['DELETE', `/sentinel/scans/${scanId}`, undefined],
    ] as const) {
      const r = await app.inject({
        method,
        url,
        headers: { cookie: b },
        ...(payload ? { payload } : {}),
      });
      expect(r.statusCode).toBe(404);
    }
    const upload = await app.inject({
      method: 'POST',
      url: `/sentinel/projects/${project}/scans`,
      headers: {
        cookie: b,
        'content-type': 'application/octet-stream',
        'x-sentinel-kind': 'source',
        'x-sentinel-filename': 'source.zip',
      },
      payload: source,
    });
    expect(upload.statusCode).toBe(404);
    expect(
      (await app.inject({ url: '/sentinel/scans', headers: { cookie: b } })).json().scans,
    ).toEqual([]);
  });
  it('claims once, stores real findings and exports authenticated JSON/SARIF', async () => {
    const claims = await Promise.all(
      [1, 2].map(() =>
        app.inject({
          method: 'POST',
          url: '/internal/sentinel/claim',
          headers: { authorization: `Bearer ${worker}` },
          payload: { workerId: 'test' },
        }),
      ),
    );
    const claimed = claims.map((r) => r.json().scan).filter(Boolean);
    expect(claimed).toHaveLength(1);
    const result = await processScan(
      { ...claimed[0], policy: { dependencyLookup: false } },
      {
        api: async (path, body) => {
          const r = await app.inject({
            method: 'POST',
            url: path,
            headers: { authorization: `Bearer ${worker}` },
            payload: body as any,
          });
          if (r.statusCode !== 200) throw new Error('API ' + r.statusCode);
          return r.json();
        },
        storage: { getObject: async (_bucket, key) => objects.get(key)! },
        config: sentinelConfig(),
        controller: new AbortController(),
      },
    );
    expect(result.status).toBe('succeeded');
    const detail = (
      await app.inject({ url: `/sentinel/scans/${scanId}`, headers: { cookie: a } })
    ).json();
    expect(detail.scan.status).toBe('succeeded');
    expect(detail.findings).toHaveLength(1);
    expect(detail.scan.storage_key).toBeUndefined();
    expect(detail.scan.lease_token).toBeUndefined();
    for (const format of ['json', 'sarif']) {
      const r = await app.inject({
        url: `/sentinel/scans/${scanId}/export?format=${format}`,
        headers: { cookie: a },
      });
      expect(r.statusCode).toBe(200);
      expect(r.headers['cache-control']).toBe('no-store');
    }
    const finding = detail.findings[0].id;
    expect(
      (
        await app.inject({
          method: 'PATCH',
          url: `/sentinel/findings/${finding}`,
          headers: { cookie: b },
          payload: { status: 'resolved' },
        })
      ).statusCode,
    ).toBe(404);
    expect(
      (
        await app.inject({
          method: 'PATCH',
          url: `/sentinel/findings/${finding}`,
          headers: { cookie: a },
          payload: { status: 'accepted' },
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (await app.inject({ url: `/sentinel/scans/${scanId}/export`, headers: { cookie: a } })).json()
        .findings[0].status,
    ).toBe('accepted');
  }, 30000);
  it('legacy API scopes and viewer role cannot start Sentinel work', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/apikeys',
      headers: { cookie: a },
      payload: { name: 'legacy', scopes: ['project:read'] },
    });
    expect(created.statusCode).toBe(201);
    expect(
      (
        await app.inject({
          url: '/sentinel/projects',
          headers: { authorization: `Bearer ${created.json().secret}` },
        })
      ).statusCode,
    ).toBe(403);
    await query(
      "UPDATE organization_members SET role='viewer' WHERE organization_id=$1 AND user_id=$2",
      [orgA, userA],
    );
    expect(
      (
        await app.inject({
          method: 'POST',
          url: '/sentinel/projects',
          headers: { cookie: a },
          payload: { name: 'denied' },
        })
      ).statusCode,
    ).toBe(403);
    expect((await app.inject({ url: '/sentinel/scans', headers: { cookie: a } })).statusCode).toBe(
      200,
    );
    await query(
      "UPDATE organization_members SET role='owner' WHERE organization_id=$1 AND user_id=$2",
      [orgA, userA],
    );
  });
  it('cancellation rejects stale results and lease crashes are bounded', async () => {
    const start = await app.inject({
      method: 'POST',
      url: `/sentinel/projects/${project}/scans`,
      headers: {
        cookie: a,
        'content-type': 'application/octet-stream',
        'x-sentinel-kind': 'source',
        'x-sentinel-filename': 'source.zip',
      },
      payload: source,
    });
    const id = start.json().scanId;
    const claim = (
      await app.inject({
        method: 'POST',
        url: '/internal/sentinel/claim',
        headers: { authorization: `Bearer ${worker}` },
        payload: { workerId: 'test' },
      })
    ).json().scan;
    expect(
      (
        await app.inject({
          method: 'POST',
          url: `/sentinel/scans/${id}/cancel`,
          headers: { cookie: a },
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (
        await app.inject({
          method: 'POST',
          url: `/internal/sentinel/scans/${id}/result`,
          headers: { authorization: `Bearer ${worker}` },
          payload: { leaseToken: claim.leaseToken, errorCode: 'test_error' },
        })
      ).statusCode,
    ).toBe(409);
    await query(
      "UPDATE sentinel_scans SET status='running',attempts=3,heartbeat_at=now()-interval '10 minutes' WHERE id=$1",
      [id],
    );
    await app.inject({
      method: 'POST',
      url: '/internal/sentinel/claim',
      headers: { authorization: `Bearer ${worker}` },
      payload: { workerId: 'test' },
    });
    expect(
      (await query('SELECT status,error_code FROM sentinel_scans WHERE id=$1', [id])).rows[0],
    ).toMatchObject({ status: 'failed', error_code: 'worker_lease_exhausted' });
  });
  it('serializes persistent account-wide AI quotas and preserves charges on failure', async () => {
    process.env.GEMINI_API_KEY = 'unit-test-provider-key-' + prefix;
    process.env.SENTINEL_AI_ACCOUNT_ID = 'test-' + prefix;
    process.env.SENTINEL_AI_REQUESTS_PER_MINUTE = '1';
    process.env.SENTINEL_AI_TOKENS_PER_MINUTE = '16000';
    await query(
      "UPDATE sentinel_entitlements SET plan='professional',ai_consent_at=now() WHERE organization_id=$1",
      [orgA],
    );
    const job = (
      await query(
        'INSERT INTO sentinel_ai_investigations(organization_id,scan_id) VALUES($1,$2) RETURNING id',
        [orgA, scanId],
      )
    ).rows[0];
    const results = await Promise.allSettled([
      reserveAI(job.id, orgA, 1000),
      reserveAI(job.id, orgA, 1000),
    ]);
    expect(
      results.filter((r) => r.status === 'fulfilled'),
      results.map((r) => (r.status === 'rejected' ? r.reason.message : 'reserved')).join(', '),
    ).toHaveLength(1);
    expect(results.filter((r) => r.status === 'rejected')).toHaveLength(1);
    expect(
      Number(
        (
          await query(
            "SELECT sum(quantity) total FROM sentinel_usage WHERE organization_id=$1 AND metric='ai'",
            [orgA],
          )
        ).rows[0].total,
      ),
    ).toBe(1);
    await query("UPDATE sentinel_ai_requests SET status='failed' WHERE organization_id=$1", [orgA]);
    await expect(reserveAI(job.id, orgA, 1000)).rejects.toMatchObject({ code: 'minute_ai_quota' });
  });
  it('requires per-scan public/test authorization at admission and quota reservation in free-tier development mode', async () => {
    const old = {
      enabled: process.env.SENTINEL_AI_ENABLED,
      mode: process.env.SENTINEL_AI_PUBLIC_TEST_ONLY,
      paid: process.env.SENTINEL_AI_PAID_PROCESSING_APPROVED,
    };
    process.env.SENTINEL_AI_ENABLED = 'true';
    process.env.SENTINEL_AI_PUBLIC_TEST_ONLY = 'true';
    process.env.SENTINEL_AI_PAID_PROCESSING_APPROVED = 'false';
    try {
      const headers = {
        cookie: a,
        'content-type': 'application/octet-stream',
        'x-sentinel-kind': 'source',
        'x-sentinel-filename': 'PublicTest.zip',
        'x-sentinel-ai': 'true',
      };
      const rejected = await app.inject({
        method: 'POST',
        url: `/sentinel/projects/${project}/scans`,
        headers,
        payload: source,
      });
      expect(rejected.statusCode).toBe(403);
      expect(rejected.json().error.message).toContain('public/test code');
      const legacyJob = (
        await query('SELECT id FROM sentinel_ai_investigations WHERE scan_id=$1', [scanId])
      ).rows[0];
      await expect(reserveAI(legacyJob.id, orgA, 1000)).rejects.toMatchObject({
        code: 'public_test_confirmation_required',
      });
      const accepted = await app.inject({
        method: 'POST',
        url: `/sentinel/projects/${project}/scans`,
        headers: { ...headers, 'x-sentinel-ai-public-test': 'true' },
        payload: source,
      });
      expect(accepted.statusCode).toBe(202);
      const publicId = accepted.json().scanId;
      expect(
        (await query('SELECT policy FROM sentinel_scans WHERE id=$1', [publicId])).rows[0].policy
          .aiPublicTestConfirmed,
      ).toBe(true);
      expect(
        (await app.inject({ url: '/sentinel/billing', headers: { cookie: a } })).json(),
      ).toMatchObject({ aiEnabled: true, aiPublicTestOnly: true });
      await app.inject({
        method: 'POST',
        url: `/sentinel/scans/${publicId}/cancel`,
        headers: { cookie: a },
      });
    } finally {
      for (const [key, value] of Object.entries({
        SENTINEL_AI_ENABLED: old.enabled,
        SENTINEL_AI_PUBLIC_TEST_ONLY: old.mode,
        SENTINEL_AI_PAID_PROCESSING_APPROVED: old.paid,
      })) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });
  it('keeps transient AI failures pending and clears stale errors after a validated successful retry', async () => {
    const savedEnv = { ...process.env };
    process.env.SENTINEL_AI_ENABLED = 'true';
    process.env.SENTINEL_AI_PUBLIC_TEST_ONLY = 'false';
    process.env.SENTINEL_AI_PAID_PROCESSING_APPROVED = 'true';
    process.env.SENTINEL_AI_ACCOUNT_ID = 'retry-' + prefix;
    process.env.SENTINEL_AI_REQUESTS_PER_MINUTE = '5';
    try {
      const fail = vi.fn(async () => {
        throw new ProviderFailure('provider_temporarily_unavailable', true, 1, 503);
      });
      expect(await processAI({ investigate: fail })).toBe(true);
      expect(fail).toHaveBeenCalledTimes(1);
      const failed = (
        await query(
          'SELECT a.status,a.error_code,s.report FROM sentinel_ai_investigations a JOIN sentinel_scans s ON s.id=a.scan_id WHERE s.id=$1',
          [scanId],
        )
      ).rows[0];
      expect(failed).toMatchObject({
        status: 'pending',
        error_code: 'provider_temporarily_unavailable',
      });
      expect(failed.report.ai).toMatchObject({ status: 'pending' });
      expect(failed.report.ai.detail).toContain('retry automatically');
      await query('UPDATE sentinel_ai_investigations SET next_attempt_at=now() WHERE scan_id=$1', [
        scanId,
      ]);
      const finding = failed.report.findings[0],
        evidence = finding.evidence[0];
      const success = vi.fn(async () => ({
        data: {
          investigations: [
            {
              findingId: finding.id,
              cwe: finding.cwe,
              description: 'Review the observed algorithm.',
              file: evidence.file,
              method: evidence.method ?? null,
              evidenceIds: [evidence.id],
              impact: 'Context dependent.',
              preconditions: [],
              confidence: 'medium',
              verificationStatus: 'ai_assisted_review',
              remediation: 'Use a suitable secure algorithm.',
              validationTests: [],
            },
          ],
        },
        tokens: 500,
      }));
      expect(await processAI({ investigate: success })).toBe(true);
      expect(success).toHaveBeenCalledTimes(1);
      const complete = (
        await query(
          'SELECT a.status,a.error_code,s.report FROM sentinel_ai_investigations a JOIN sentinel_scans s ON s.id=a.scan_id WHERE s.id=$1',
          [scanId],
        )
      ).rows[0];
      expect(complete).toMatchObject({ status: 'complete', error_code: null });
      expect(complete.report.ai.status).toBe('complete');
      expect(complete.report.ai.investigations).toHaveLength(1);
    } finally {
      process.env = savedEnv;
    }
  });
  it('verifies Stripe raw payload signatures, replay expiry and product isolation', () => {
    const secret = 'test-webhook-key',
      body = Buffer.from('{"type":"test"}'),
      t = Math.floor(Date.now() / 1000);
    const signature = `t=${t},v1=${createHmac('sha256', secret)
      .update(t + '.')
      .update(body)
      .digest('hex')}`;
    expect(verifyStripeSignature(body, signature, secret, t)).toBe(true);
    expect(verifyStripeSignature(Buffer.from('tampered'), signature, secret, t)).toBe(false);
    expect(verifyStripeSignature(body, signature, secret, t + 301)).toBe(false);
  });
  it('deletes encrypted inputs and derived evidence while retaining usage and audit history', async () => {
    const response = await app.inject({
      method: 'DELETE',
      url: `/sentinel/scans/${scanId}`,
      headers: { cookie: a },
    });
    expect(response.statusCode).toBe(200);
    await cleanupSentinel();
    expect(
      (await query('SELECT status,report FROM sentinel_scans WHERE id=$1', [scanId])).rows[0],
    ).toMatchObject({ status: 'deleted', report: null });
    expect(
      (await query('SELECT id FROM sentinel_findings WHERE scan_id=$1', [scanId])).rowCount,
    ).toBe(0);
    expect(
      (await query('SELECT id FROM sentinel_usage WHERE scan_id=$1', [scanId])).rowCount,
    ).toBeGreaterThan(0);
    expect(
      (await app.inject({ url: `/sentinel/scans/${scanId}`, headers: { cookie: a } })).statusCode,
    ).toBe(404);
  });
  it('starts versioned checkout for an authorized session without changing entitlements', async () => {
    vi.stubEnv('STRIPE_SECRET_KEY', 'sk_test_checkout_fixture');
    vi.stubEnv('SENTINEL_STRIPE_PRICE_PROFESSIONAL', 'price_test_checkout_fixture');
    vi.stubEnv('PUBLIC_APP_URL', 'https://dashboard.example.test');
    const provider = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(Response.json({ url: 'https://checkout.stripe.com/c/pay/fixture' }));
    try {
      const before = (
        await query('SELECT plan,status FROM sentinel_entitlements WHERE organization_id=$1', [
          orgA,
        ])
      ).rows[0];
      const idempotency = randomUUID();
      const response = await app.inject({
        method: 'POST',
        url: '/api/v1/sentinel/billing/checkout',
        headers: { cookie: a, 'idempotency-key': idempotency },
        payload: { plan: 'professional' },
      });
      expect(response.statusCode, response.body).toBe(200);
      expect(response.json()).toEqual({ url: 'https://checkout.stripe.com/c/pay/fixture' });
      expect(provider).toHaveBeenCalledWith(
        'https://api.stripe.com/v1/checkout/sessions',
        expect.objectContaining({
          headers: expect.objectContaining({
            'idempotency-key': `sentinel:${orgA}:${idempotency}`,
          }),
        }),
      );
      const body = provider.mock.calls[0]?.[1]?.body as URLSearchParams;
      expect(body.get('line_items[0][price]')).toBe('price_test_checkout_fixture');
      expect(
        (
          await query('SELECT plan,status FROM sentinel_entitlements WHERE organization_id=$1', [
            orgA,
          ])
        ).rows[0],
      ).toEqual(before);
    } finally {
      provider.mockRestore();
      vi.unstubAllEnvs();
    }
  });
  it('applies only signed configured Sentinel subscription prices and deduplicates webhook delivery', async () => {
    process.env.STRIPE_WEBHOOK_SECRET = 'sentinel-test-signature-secret';
    process.env.SENTINEL_STRIPE_PRICE_PROFESSIONAL = 'price_test_sentinel_professional';
    const before = (
      await query('SELECT plan,credit_balance FROM organizations WHERE id=$1', [orgB])
    ).rows[0];
    const now = Math.floor(Date.now() / 1000),
      event = {
        id: 'evt_' + prefix,
        type: 'customer.subscription.created',
        created: now,
        livemode: false,
        data: {
          object: {
            id: 'sub_' + prefix,
            status: 'active',
            metadata: { organization_id: orgB, product: 'sentinel', plan: 'professional' },
            items: { data: [{ price: { id: 'price_test_sentinel_professional' } }] },
          },
        },
      };
    async function send(value: unknown) {
      const raw = JSON.stringify(value);
      const signature = `t=${now},v1=${createHmac('sha256', process.env.STRIPE_WEBHOOK_SECRET!)
        .update(now + '.')
        .update(raw)
        .digest('hex')}`;
      return app.inject({
        method: 'POST',
        url: '/webhooks/sentinel/stripe',
        headers: { 'content-type': 'application/json', 'stripe-signature': signature },
        payload: raw,
      });
    }
    vi.stubEnv('STRIPE_SECRET_KEY', 'sk_test_webhook_fixture');
    try {
      const wrongMode = await send({ ...event, id: event.id + '-live', livemode: true });
      expect(wrongMode.json().ignored).toBe(true);
      const delivered = await send(event);
      expect(delivered.statusCode, delivered.body).toBe(200);
      expect((await send(event)).statusCode).toBe(200);
    } finally {
      vi.unstubAllEnvs();
    }
    expect(
      (await query('SELECT plan FROM sentinel_entitlements WHERE organization_id=$1', [orgB]))
        .rows[0].plan,
    ).toBe('professional');
    expect(
      (await query('SELECT id FROM sentinel_billing_events WHERE id=$1', [event.id])).rowCount,
    ).toBe(1);
    expect(
      (await query('SELECT plan,credit_balance FROM organizations WHERE id=$1', [orgB])).rows[0],
    ).toEqual(before);
    const unrelated = {
      ...event,
      id: event.id + '-protect',
      data: {
        object: {
          ...event.data.object,
          metadata: { ...event.data.object.metadata, product: 'protect' },
        },
      },
    };
    expect((await send(unrelated)).json().ignored).toBe(true);
  });
});
