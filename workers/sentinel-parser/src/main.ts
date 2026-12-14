import { createServer } from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import {
  analyzeArtifact,
  decryptArtifact,
  encryptArtifact,
  sentinelConfig,
} from '@bastion/sentinel';

// This container intentionally receives NO database, object-storage or AI credentials.
if (
  [
    'DATABASE_URL',
    'GEMINI_API_KEY',
    'S3_SECRET_ACCESS_KEY',
    'WORKER_API_TOKEN',
    'SENTINEL_WORKER_API_TOKEN',
  ].some((name) => process.env[name])
)
  throw new Error('Parser service must not receive application credentials.');
const token = process.env.SENTINEL_PARSER_TOKEN ?? '';
if (token.length < 32)
  throw new Error('Parser transport token must contain at least 32 random characters.');
const transportKey = createHash('sha256').update(token).digest('base64');
process.env.SENTINEL_ARTIFACT_ENCRYPTION_KEY = transportKey;
process.env.SENTINEL_PARSER_SERVICE = 'true';
process.env.SENTINEL_ANALYZER_SANDBOX = 'container';
const config = sentinelConfig();
let busy = false;
const server = createServer(async (req, res) => {
  if (req.url === '/health' && req.method === 'GET') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', busy }));
    return;
  }
  const provided = Buffer.from(req.headers.authorization?.replace(/^Bearer /, '') ?? ''),
    expected = Buffer.from(token);
  if (
    req.method !== 'POST' ||
    req.url !== '/analyze' ||
    provided.length !== expected.length ||
    !timingSafeEqual(provided, expected)
  ) {
    res.writeHead(401);
    res.end();
    return;
  }
  if (busy) {
    res.writeHead(429, { 'retry-after': '2' });
    res.end();
    return;
  }
  const identity = String(req.headers['x-sentinel-request'] ?? ''),
    kind = String(req.headers['x-sentinel-kind'] ?? '');
  if (!/^[a-f0-9-]{36}$/.test(identity) || !['source', 'jar', 'minecraft'].includes(kind)) {
    res.writeHead(422);
    res.end();
    return;
  }
  busy = true;
  const controller = new AbortController();
  req.on('aborted', () => controller.abort());
  const timer = setTimeout(() => controller.abort(), config.timeoutMs);
  try {
    const chunks: Buffer[] = [];
    let bytes = 0;
    for await (const chunk of req) {
      bytes += chunk.length;
      if (bytes > config.maxInputBytes + 64) throw new Error('request_size_limit');
      chunks.push(Buffer.from(chunk));
    }
    const input = decryptArtifact(Buffer.concat(chunks), transportKey, identity);
    const report = await analyzeArtifact(input, kind as 'source' | 'jar' | 'minecraft', {
      config,
      signal: controller.signal,
      dependencyLookup: false,
    });
    const output = encryptArtifact(Buffer.from(JSON.stringify(report)), transportKey, identity);
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'cache-control': 'no-store' });
    res.end(output);
  } catch (error) {
    res.writeHead(422, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        error: error instanceof Error && 'code' in error ? String(error.code) : 'parser_failed',
      }),
    );
  } finally {
    clearTimeout(timer);
    busy = false;
  }
});
server.requestTimeout = config.timeoutMs + 5000;
server.headersTimeout = 10000;
server.listen(Number(process.env.SENTINEL_PARSER_PORT ?? 4200), '0.0.0.0', () =>
  console.log(JSON.stringify({ event: 'sentinel_parser_ready' })),
);
process.on('SIGTERM', () => server.close());
process.on('SIGINT', () => server.close());
