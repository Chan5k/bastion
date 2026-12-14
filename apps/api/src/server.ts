import { loadDotEnv } from '@bastion/shared/load-env';

// Must run before anything reads process.env.
const envFile = loadDotEnv();

const { buildApp } = await import('./app.js');
const { loadEnv } = await import('./lib/env.js');
const { retireStaleRecoveryJobs } = await import('./lib/recovery-maintenance.js');
const { closePool } = await import('@bastion/database');

async function main() {
  const env = loadEnv();
  if (envFile) console.log(`[api] loaded environment from ${envFile}`);
  else console.warn('[api] no .env file found — using defaults and process environment');
  const app = await buildApp();
  if (process.env.BASTION_AUTO_RECOVERY_EXPERIMENTAL === '1') {
    const maintain = () => {
      void retireStaleRecoveryJobs().then((count) => {
        if (count) app.log.info({ count }, 'Retired stale recovery jobs');
      }).catch((error: unknown) => app.log.error({ error }, 'Recovery maintenance failed'));
    };
    maintain();
    const timer = setInterval(maintain, 60 * 60 * 1000);
    timer.unref();
    app.addHook('onClose', async () => clearInterval(timer));
  }
  await app.listen({ port: env.API_PORT, host: env.API_HOST });
  const shutdown = () => {
    void app.close().then(closePool).catch((err: unknown) => {
      app.log.error(err, 'Shutdown failed');
      process.exitCode = 1;
    });
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
  app.log.info(`${env.PRODUCT_NAME} API listening on ${env.API_HOST}:${env.API_PORT}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
