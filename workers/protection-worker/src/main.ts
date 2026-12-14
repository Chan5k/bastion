import { loadDotEnv } from '@bastion/shared/load-env';

// Must run before anything reads process.env (storage config, API token…).
const envFile = loadDotEnv();

const { ApiClient } = await import('./api-client.js');
const { processBuild } = await import('./process-build.js');

/**
 * Worker main loop: poll → claim → process → repeat. Multiple workers can run
 * concurrently; the API's claim endpoint uses FOR UPDATE SKIP LOCKED so each
 * queued build is handed to exactly one worker.
 */
async function main() {
  const apiUrl = process.env.INTERNAL_API_URL ?? process.env.PUBLIC_API_URL ?? 'http://localhost:4000';
  const token = process.env.WORKER_API_TOKEN ?? 'dev-worker-token';
  const workerId = process.env.WORKER_ID ?? `worker-${process.pid}`;
  const pollMs = Number(process.env.WORKER_POLL_INTERVAL_MS ?? 2000);
  const workspaceRoot = process.env.WORKER_WORKSPACE_ROOT ?? './workspaces';

  const toolchainEnv = {
    r8Jar: process.env.R8_JAR,
    androidJar: process.env.ANDROID_JAR,
    androidSdkRoot: process.env.ANDROID_SDK_ROOT,
    javaHome: process.env.JAVA_HOME,
    gradleUserHome: process.env.GRADLE_USER_HOME,
    minApi: process.env.BUILD_MIN_API ? Number(process.env.BUILD_MIN_API) : undefined,
    stringProtectorHome: process.env.STRING_PROTECTOR_HOME,
  };

  validateWorkerConfig({ apiUrl, token, pollMs, toolchainEnv });

  const api = new ApiClient(apiUrl, token);
  if (envFile) console.log(`[worker] loaded environment from ${envFile}`);
  console.log(`[worker] ${workerId} started; polling ${apiUrl} every ${pollMs}ms`);
  console.log(
    `[worker] R8: ${toolchainEnv.r8Jar ? toolchainEnv.r8Jar : 'not configured'}` +
      `${toolchainEnv.androidSdkRoot ? ' | Android SDK: configured (Gradle path enabled)' : ''}`,
  );

  let running = true;
  process.on('SIGINT', () => (running = false));
  process.on('SIGTERM', () => (running = false));

  let apiWasReachable = true;
  while (running) {
    try {
      const claimed = await api.claim(workerId);
      if (!apiWasReachable) {
        console.log(`[worker] reconnected to API at ${apiUrl}`);
        apiWasReachable = true;
      }
      if (claimed.build && claimed.input) {
        console.log(`[worker] claimed build ${claimed.build.id} (#${claimed.build.build_number})`);
        await processBuild(api, claimed as Required<typeof claimed>, { workspaceRoot, toolchainEnv });
        console.log(`[worker] finished build ${claimed.build.id}`);
        continue; // immediately try for the next job
      }
    } catch (err) {
      // Connection failures (undici) can carry an empty message — describe them.
      const e = err as { message?: string; code?: string; cause?: { code?: string } };
      const cause = e.cause?.code ?? e.code;
      if (cause && ['ECONNREFUSED', 'ECONNRESET', 'ENOTFOUND', 'UND_ERR_SOCKET', 'UND_ERR_CONNECT_TIMEOUT'].includes(cause)) {
        // API not up yet — log once, then poll quietly until it returns.
        if (apiWasReachable) {
          console.error(`[worker] cannot reach API at ${apiUrl} (${cause}). Is 'npm run dev:api' running? Retrying every ${pollMs}ms…`);
          apiWasReachable = false;
        }
      } else {
        console.error('[worker] loop error:', e.message || cause || String(err));
      }
    }
    await sleep(pollMs);
  }
  console.log('[worker] shutting down');
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function validateWorkerConfig(config: {
  apiUrl: string;
  token: string;
  pollMs: number;
  toolchainEnv: { r8Jar?: string; stringProtectorHome?: string };
}) {
  if (!Number.isFinite(config.pollMs) || config.pollMs < 250 || config.pollMs > 300_000) {
    throw new Error('WORKER_POLL_INTERVAL_MS must be between 250 and 300000 milliseconds.');
  }
  if (process.env.NODE_ENV !== 'production') return;
  if (!config.apiUrl.startsWith('https://') && !config.apiUrl.startsWith('http://api:')) {
    throw new Error('Production worker API URL must use HTTPS (the private compose service URL http://api:... is also allowed).');
  }
  if (config.token === 'dev-worker-token' || config.token.length < 24) {
    throw new Error('WORKER_API_TOKEN must be a unique value of at least 24 characters in production.');
  }
  if (!config.toolchainEnv.r8Jar || !config.toolchainEnv.stringProtectorHome) {
    throw new Error('R8_JAR and STRING_PROTECTOR_HOME are required in production.');
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
