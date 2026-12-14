import { createHmac, timingSafeEqual } from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { query, withTransaction } from '@bastion/database';
import { AppError } from '@bastion/shared';
import { boundedText } from '@bastion/sentinel';
import { resolveAuth } from '../plugins/auth.js';
import { sentinelAccess } from '../lib/sentinel.js';
import { audit } from '../lib/audit.js';

export function verifyStripeSignature(
  body: Buffer,
  signature: string,
  secret: string,
  nowSeconds = Math.floor(Date.now() / 1000),
) {
  const parts = signature.split(',').map((x) => x.split('='));
  const timestamp = parts.find((p) => p[0] === 't')?.[1];
  if (
    !secret ||
    !timestamp ||
    !/^\d+$/.test(timestamp) ||
    Math.abs(nowSeconds - Number(timestamp)) > 300
  )
    return false;
  const expected = createHmac('sha256', secret)
    .update(timestamp + '.')
    .update(body)
    .digest();
  return parts
    .filter((p) => p[0] === 'v1')
    .some((p) => {
      if (!/^[a-f0-9]{64}$/.test(p[1] ?? '')) return false;
      const provided = Buffer.from(p[1]!, 'hex');
      return provided.length === expected.length && timingSafeEqual(provided, expected);
    });
}

export async function sentinelCheckout(req: FastifyRequest, reply: FastifyReply) {
  const ctx = req.auth ?? (await resolveAuth(req));
  if (!ctx) throw new AppError('unauthenticated', 'Sign in to manage Sentinel billing.');
  if (ctx.kind !== 'session')
    throw new AppError('forbidden', 'Sentinel checkout requires an account session.');
  await sentinelAccess(ctx, 'sentinel:billing', true);
  let payload = req.body;
  if (Buffer.isBuffer(payload)) {
    try {
      payload = JSON.parse(payload.toString('utf8'));
    } catch {
      throw new AppError('validation_failed', 'Malformed checkout request.');
    }
  }
  const { plan } = z.object({ plan: z.enum(['professional', 'enterprise']) }).parse(payload);
  const price = process.env[`SENTINEL_STRIPE_PRICE_${plan.toUpperCase()}`];
  const key = process.env.STRIPE_SECRET_KEY;
  if (!price || !key)
    throw new AppError(
      'conflict',
      'Sentinel checkout is not configured. Contact your account administrator.',
    );
  const origin = new URL(process.env.PUBLIC_APP_URL ?? 'http://localhost:3000').origin;
  if (process.env.NODE_ENV === 'production' && !origin.startsWith('https://'))
    throw new AppError('conflict', 'Production billing return origin must use HTTPS.');
  const body = new URLSearchParams({
    mode: 'subscription',
    'line_items[0][price]': price,
    'line_items[0][quantity]': '1',
    success_url: origin + '/sentinel/billing?checkout=complete',
    cancel_url: origin + '/sentinel/billing?checkout=cancelled',
    'metadata[organization_id]': ctx.organizationId,
    'metadata[product]': 'sentinel',
    'metadata[plan]': plan,
    'subscription_data[metadata][organization_id]': ctx.organizationId,
    'subscription_data[metadata][product]': 'sentinel',
    'subscription_data[metadata][plan]': plan,
    client_reference_id: ctx.organizationId,
  });
  const idempotencyKey = z.string().uuid().optional().parse(req.headers['idempotency-key']);
  const response = await fetch('https://api.stripe.com/v1/checkout/sessions', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${key}`,
      'content-type': 'application/x-www-form-urlencoded',
      ...(idempotencyKey
        ? { 'idempotency-key': `sentinel:${ctx.organizationId}:${idempotencyKey}` }
        : {}),
    },
    body,
    signal: AbortSignal.timeout(15000),
  }).catch(() => {
    throw new AppError('storage_error', 'The billing provider is unavailable.');
  });
  if (!response.ok)
    throw new AppError('storage_error', 'The billing provider could not create checkout.');
  const result = z
    .object({ url: z.string().url() })
    .parse(JSON.parse(await boundedText(response, 128000)));
  const destination = new URL(result.url);
  if (destination.protocol !== 'https:' || destination.host !== 'checkout.stripe.com')
    throw new AppError('validation_failed', 'Unexpected checkout destination.');
  await audit(ctx, 'sentinel.entitlement_changed', 'created Sentinel subscription checkout');
  return reply.send({ url: result.url });
}

export async function sentinelBillingRoutes(app: FastifyInstance) {
  app.removeContentTypeParser('application/json');
  app.addContentTypeParser('application/json', { parseAs: 'buffer' }, (_req, body, done) =>
    done(null, body),
  );
  app.post('/sentinel/billing/checkout', sentinelCheckout);
  app.post(
    '/webhooks/sentinel/stripe',
    { bodyLimit: 256000, config: { rateLimit: { max: 120, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const body = req.body as Buffer;
      const signature = String(req.headers['stripe-signature'] ?? '');
      if (
        !Buffer.isBuffer(body) ||
        !verifyStripeSignature(body, signature, process.env.STRIPE_WEBHOOK_SECRET ?? '')
      )
        throw new AppError('unauthenticated', 'Invalid webhook signature.');
      const event = z
        .object({
          id: z.string().max(200),
          type: z.string().max(200),
          created: z.number().int().nonnegative(),
          livemode: z.boolean().optional(),
          data: z.object({ object: z.record(z.unknown()) }),
        })
        .parse(JSON.parse(body.toString('utf8')));
      const stripeKey = process.env.STRIPE_SECRET_KEY ?? '';
      const mode = /^(?:sk|rk)_(test|live)_/.exec(stripeKey)?.[1];
      if (mode && event.livemode !== (mode === 'live')) {
        return reply.send({ received: true, ignored: true });
      }
      const object = event.data.object;
      const metadata = z
        .object({
          organization_id: z.string().uuid(),
          product: z.literal('sentinel'),
          plan: z.enum(['professional', 'enterprise']),
        })
        .safeParse(object.metadata);
      if (!metadata.success) return reply.send({ received: true, ignored: true });
      const org = metadata.data.organization_id;
      const price = process.env[`SENTINEL_STRIPE_PRICE_${metadata.data.plan.toUpperCase()}`];
      const items = object.items as { data?: { price?: { id?: string } }[] } | undefined;
      const subscriptionId =
        event.type === 'checkout.session.completed' ? object.subscription : object.id;
      if (typeof subscriptionId !== 'string' || !subscriptionId.startsWith('sub_'))
        return reply.send({ received: true, ignored: true });
      let plan: string | undefined,
        status = 'active';
      // Entitlements come from subscription events with a verified configured price,
      // never from checkout metadata alone.
      if (
        ['customer.subscription.created', 'customer.subscription.updated'].includes(event.type) &&
        price &&
        items?.data?.some((x) => x.price?.id === price)
      ) {
        plan = metadata.data.plan;
        status = ['active', 'trialing'].includes(String(object.status)) ? 'active' : 'suspended';
      }
      if (event.type === 'customer.subscription.deleted') {
        plan = 'developer';
      }
      if (!plan) return reply.send({ received: true, ignored: true });
      await withTransaction(async (c) => {
        if (!(await c.query('SELECT id FROM organizations WHERE id=$1', [org])).rowCount) return;
        const current = (
          await c.query(
            'SELECT stripe_subscription_id FROM sentinel_entitlements WHERE organization_id=$1 FOR UPDATE',
            [org],
          )
        ).rows[0];
        if (
          current?.stripe_subscription_id &&
          current.stripe_subscription_id !== subscriptionId &&
          event.type !== 'customer.subscription.created'
        )
          return;
        const inserted = await c.query(
          'INSERT INTO sentinel_billing_events(id,organization_id) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING id',
          [event.id, org],
        );
        if (!inserted.rowCount) return;
        // Ignore out-of-order subscription events using the provider timestamp.
        const changed = await c.query(
          `INSERT INTO sentinel_entitlements(organization_id,plan,status,stripe_subscription_id,billing_event_at) VALUES($1,$2,$3,$4,to_timestamp($5))
        ON CONFLICT(organization_id) DO UPDATE SET plan=$2,status=$3,stripe_subscription_id=$4,billing_event_at=to_timestamp($5),updated_at=now()
        WHERE sentinel_entitlements.billing_event_at IS NULL OR sentinel_entitlements.billing_event_at<=to_timestamp($5)
        RETURNING organization_id`,
          [org, plan, status, plan === 'developer' ? null : subscriptionId, event.created],
        );
        if (!changed.rowCount) return;
        await c.query(
          "INSERT INTO audit_logs(organization_id,actor_label,action,summary,target_type,target_id) VALUES($1,'stripe','sentinel.entitlement_changed','applied signed Sentinel subscription event','organization',$2)",
          [org, org],
        );
      });
      return { received: true };
    },
  );
}
