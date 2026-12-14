import { loadDotEnv } from '@bastion/shared/load-env';
loadDotEnv();
const {
  sentinelConfig,
  analyzeArtifact,
  remoteAnalyze,
  lookupDependencies,
  decryptArtifact,
  ScanInputError,
  GeminiProvider,
} = await import('@bastion/sentinel');
const { getSentinelStorage:getStorage } = await import('@bastion/storage');
const { query, closePool } = await import('@bastion/database');
const { processAI } = await import('./ai.js');
const { cleanupSentinel } = await import('./cleanup.js');
const { processScan } = await import('./process.js');
const { createHash } = await import('node:crypto');
const { writeFile, rm } = await import('node:fs/promises');
const { join } = await import('node:path');
const { tmpdir } = await import('node:os');

const config = sentinelConfig();
const token = process.env.SENTINEL_WORKER_API_TOKEN ?? '';
const apiUrl =
  process.env.INTERNAL_API_URL ?? process.env.PUBLIC_API_URL ?? 'http://localhost:4000';
if (!config.enabled) throw new Error('SENTINEL_ENABLED must be true to start the worker.');
if (token.length < 24)
  throw new Error('SENTINEL_WORKER_API_TOKEN must contain at least 24 characters.');
if (process.env.NODE_ENV === 'production' && process.env.SENTINEL_SANDBOX_CONFIRMED !== 'true')
  throw new Error('Production Sentinel requires the documented isolated deployment.');
if (
  process.env.NODE_ENV === 'production' &&
  !apiUrl.startsWith('https://') &&
  !apiUrl.startsWith('http://api:')
)
  throw new Error('Production internal API must use TLS or the private Compose API.');
let aiModelReady = !config.aiEnabled;
if (config.aiEnabled) {
  try {
    await new GeminiProvider(config.geminiKey, config.aiModel).verifyModel();
    aiModelReady = true;
  } catch {
    console.error(
      JSON.stringify({ event: 'sentinel_ai_model_unavailable', model: config.aiModel }),
    );
  }
}
const workerId = process.env.SENTINEL_WORKER_ID ?? `sentinel-${process.pid}`;
const health = join(tmpdir(), 'bastion-sentinel-health.json');
const healthTimer = setInterval(
  () =>
    void writeFile(health, JSON.stringify({ workerId, at: Date.now() }), { mode: 0o600 }).catch(
      () => {},
    ),
  15000,
);
let running = true;
let active: AbortController | undefined;
process.on('SIGINT', () => {
  running = false;
  active?.abort();
});
process.on('SIGTERM', () => {
  running = false;
  active?.abort();
});
async function api(path: string, body: unknown) {
  const response = await fetch(apiUrl + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(20000),
  });
  if (!response.ok) throw new Error('internal_api_' + response.status);
  return response.json() as Promise<any>;
}
let lastCleanup = 0;
try {
  while (running) {
    try {
      await writeFile(health, JSON.stringify({ workerId, at: Date.now() }), { mode: 0o600 });
      if (Date.now() - lastCleanup > 60000) {
        await cleanupSentinel();
        lastCleanup = Date.now();
      }
      const { scan } = await api('/internal/sentinel/claim', { workerId });
      if (scan) {
        active = new AbortController();
        const result = await processScan(scan, {
          api,
          storage: getStorage(),
          config,
          controller: active,
          cache: {
            readCache: async (key) =>
              (
                await query(
                  "SELECT data FROM sentinel_osv_cache WHERE cache_key=$1 AND checked_at>now()-interval '12 hours'",
                  [key],
                )
              ).rows[0]?.data ?? null,
            writeCache: async (key, data) => {
              await query(
                'INSERT INTO sentinel_osv_cache(cache_key,data) VALUES($1,$2) ON CONFLICT(cache_key) DO UPDATE SET data=$2,checked_at=now()',
                [key, JSON.stringify(data)],
              );
            },
          },
        });
        console.log(
          JSON.stringify({ event: 'sentinel_scan_' + result.status, scanId: scan.id, ...result }),
        );
        active = undefined;
      }
      // AI does not block or replace static results. Deferred jobs remain persisted.
      if (aiModelReady) await processAI();
      if (!scan) await new Promise((resolve) => setTimeout(resolve, 2000));
    } catch {
      console.error(JSON.stringify({ event: 'sentinel_worker_retry' }));
      await new Promise((resolve) => setTimeout(resolve, 3000));
    }
  }
} finally {
  clearInterval(healthTimer);
  await closePool();
  await rm(health, { force: true });
}
