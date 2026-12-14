import { Readable } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import type { FastifyReply } from 'fastify';
import { AppError, notFound } from '@bastion/shared';

const terminal = new Set(['succeeded', 'partial', 'failed', 'cancelled', 'deleting', 'deleted']);
let active = 0;

export async function streamJob(
  reply: FastifyReply,
  load: () => Promise<{ status: string } | undefined>,
) {
  const initial = await load();
  if (!initial) throw notFound('Job');
  if (active >= 64) {
    reply.header('retry-after', '5');
    throw new AppError('rate_limited', 'Too many open job streams.');
  }

  const disconnected = new AbortController();
  const signal = AbortSignal.any([disconnected.signal, AbortSignal.timeout(30_000)]);
  const onClose = () => disconnected.abort();
  reply.raw.once('close', onClose);
  active++;

  async function* frames() {
    let snapshot: Awaited<ReturnType<typeof load>> = initial;
    let previous = '';
    let heartbeatAt = Date.now();
    try {
      while (snapshot && !signal.aborted) {
        const json = JSON.stringify(snapshot);
        if (json !== previous) {
          yield `event: status\ndata: ${json}\n\n`;
          previous = json;
          heartbeatAt = Date.now();
        }
        if (terminal.has(snapshot.status)) break;
        if (Date.now() - heartbeatAt >= 10_000) {
          yield ': heartbeat\n\n';
          heartbeatAt = Date.now();
        }
        await delay(2_000, undefined, { signal });
        snapshot = await load();
      }
    } catch {
      if (!signal.aborted) yield 'event: unavailable\ndata: {"code":"service_unavailable"}\n\n';
    }
  }

  const stream = Readable.from(frames());
  stream.once('close', () => {
    active--;
    reply.raw.removeListener('close', onClose);
    disconnected.abort();
  });
  return reply
    .header('content-type', 'text/event-stream; charset=utf-8')
    .header('cache-control', 'no-store, no-transform')
    .header('x-accel-buffering', 'no')
    .send(stream);
}
