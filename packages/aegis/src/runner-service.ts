import { createServer, type Server } from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import { encryptArtifact, decryptArtifact, Report, type SentinelReport } from '@bastion/sentinel';
import type { JobIdentity } from './docker-runner.js';
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
export interface IsolatedExecutor {
  run(
    input: Buffer,
    kind: 'source' | 'jar' | 'minecraft',
    identity: JobIdentity,
    signal?: AbortSignal,
  ): Promise<SentinelReport>;
}
export function createRunnerServer(
  executor: IsolatedExecutor,
  token: string,
  options: { deadlineMs?: number; maxInputBytes?: number } = {},
): Server {
  if (token.length < 32) throw new Error('runner_transport_token_required');
  const key = createHash('sha256').update(token).digest('base64'),
    expected = Buffer.from(token),
    max = options.maxInputBytes ?? 32 * 1024 ** 2,
    deadline = options.deadlineMs ?? 120000;
  if (
    !Number.isSafeInteger(max) ||
    max < 1 ||
    max > 256 * 1024 ** 2 ||
    !Number.isSafeInteger(deadline) ||
    deadline < 1000 ||
    deadline > 900000
  )
    throw new Error('invalid_runner_server_budget');
  let busy = false;
  const controllers = new Set<AbortController>(),
    seen = new Map<string, number>();
  const server = createServer(async (req, res) => {
    if (req.url === '/health' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify({ status: 'ok', busy }));
      return;
    }
    const auth = Buffer.from(req.headers.authorization?.replace(/^Bearer /, '') ?? '');
    if (
      req.url !== '/analyze' ||
      req.method !== 'POST' ||
      auth.length !== expected.length ||
      !timingSafeEqual(auth, expected)
    ) {
      res.writeHead(401);
      res.end();
      return;
    }
    const identity = {
        tenantId: String(req.headers['x-aegis-tenant'] ?? ''),
        scanId: String(req.headers['x-aegis-scan'] ?? ''),
        requestId: String(req.headers['x-aegis-request'] ?? ''),
      },
      kind = String(req.headers['x-aegis-kind'] ?? '');
    if (
      !Object.values(identity).every((x) => uuid.test(x)) ||
      !['source', 'jar', 'minecraft'].includes(kind)
    ) {
      res.writeHead(422);
      res.end();
      return;
    }
    for (const [id, expires] of seen) if (expires < Date.now()) seen.delete(id);
    if (seen.has(identity.requestId)) {
      res.writeHead(409);
      res.end();
      return;
    }
    if (busy) {
      res.writeHead(429, { 'retry-after': '2' });
      res.end();
      return;
    }
    if (Number(req.headers['content-length'] ?? 0) > max + 64) {
      res.writeHead(413);
      res.end();
      return;
    }
    if (seen.size >= 10000) {
      res.writeHead(429);
      res.end();
      return;
    }
    busy = true;
    const controller = new AbortController();
    controllers.add(controller);
    const timer = setTimeout(() => controller.abort(), deadline);
    const terminateUpload = () => {
      if (!req.complete) req.destroy();
    };
    controller.signal.addEventListener('abort', terminateUpload, { once: true });
    const disconnect = () => {
      if (!res.writableEnded) controller.abort();
    };
    res.on('close', disconnect);
    req.on('aborted', () => controller.abort());
    const aad = [identity.tenantId, identity.scanId, identity.requestId].join('/');
    try {
      const chunks: Buffer[] = [];
      let count = 0;
      for await (const chunk of req) {
        controller.signal.throwIfAborted();
        const b = Buffer.from(chunk);
        count += b.length;
        if (count > max + 64) throw new Error('input_budget');
        chunks.push(b);
      }
      const bytes = decryptArtifact(Buffer.concat(chunks), key, aad);
      if (bytes.length > max) throw new Error('input_budget');
      seen.set(identity.requestId, Date.now() + 900000);
      const report = Report.parse(
        await executor.run(
          bytes,
          kind as 'source' | 'jar' | 'minecraft',
          identity,
          controller.signal,
        ),
      );
      if (report.sha256 !== createHash('sha256').update(bytes).digest('hex'))
        throw new Error('artifact_mismatch');
      const body = encryptArtifact(Buffer.from(JSON.stringify(report)), key, aad);
      if (body.length > 48 * 1024 ** 2) throw new Error('response_budget');
      if (!res.destroyed) {
        res.writeHead(200, {
          'content-type': 'application/octet-stream',
          'cache-control': 'no-store',
        });
        res.end(body);
      }
    } catch {
      if (!res.destroyed) {
        res.writeHead(422, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        res.end(
          JSON.stringify({
            error: controller.signal.aborted
              ? 'scan_cancelled_or_deadline'
              : 'isolated_scan_failed',
          }),
        );
      }
    } finally {
      clearTimeout(timer);
      controller.signal.removeEventListener('abort', terminateUpload);
      controllers.delete(controller);
      res.off('close', disconnect);
      busy = false;
    }
  });
  server.headersTimeout = 10000;
  server.requestTimeout = deadline;
  server.maxRequestsPerSocket = 100;
  server.on('close', () => {
    for (const c of controllers) c.abort();
  });
  const close = server.close.bind(server);
  server.close = ((callback?: (error?: Error) => void) => {
    for (const c of controllers) c.abort();
    return close(callback);
  }) as typeof server.close;
  return server;
}
