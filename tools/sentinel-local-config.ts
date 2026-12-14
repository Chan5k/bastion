import { randomBytes } from 'node:crypto';
import { readFile, writeFile, mkdir, copyFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { loadDotEnv } from '@bastion/shared/load-env';
async function main() {
  const root = process.cwd(),
    envPath = resolve(root, '.env');
  loadDotEnv(root);
  const backup = resolve(root, '.bastion/backups/sentinel-20261015/env.before-sentinel');
  await mkdir(resolve(backup, '..'), { recursive: true });
  try {
    await readFile(backup);
  } catch {
    await copyFile(envPath, backup);
  }
  const values: Record<string, string> = {
    SENTINEL_ENABLED: 'true',
    SENTINEL_WORKER_API_TOKEN:
      process.env.SENTINEL_WORKER_API_TOKEN || randomBytes(36).toString('base64url'),
    SENTINEL_ARTIFACT_ENCRYPTION_KEY:
      process.env.SENTINEL_ARTIFACT_ENCRYPTION_KEY || randomBytes(32).toString('base64'),
    SENTINEL_PARSER_TOKEN:
      process.env.SENTINEL_PARSER_TOKEN || randomBytes(36).toString('base64url'),
    SENTINEL_AI_ENABLED: process.env.SENTINEL_AI_ENABLED ?? 'false',
    SENTINEL_BUCKET_INPUTS: 'bastion-sentinel-inputs',
    SENTINEL_BUCKET_REPORTS: 'bastion-sentinel-reports',
  };
  let source = await readFile(envPath, 'utf8');
  for (const [name, value] of Object.entries(values)) {
    const pattern = new RegExp(`^${name}=.*$`, 'm');
    if (pattern.test(source)) source = source.replace(pattern, `${name}=${value}`);
    else source += `\n${name}=${value}`;
  }
  await writeFile(envPath, source + '\n', { mode: 0o600 });
  const { DATABASE_URL, S3_SECRET_ACCESS_KEY } = process.env;
  if (!DATABASE_URL || !S3_SECRET_ACCESS_KEY) {
    throw new Error('Configure DATABASE_URL and S3_SECRET_ACCESS_KEY in your private local environment.');
  }
  const db = new URL(DATABASE_URL);
  if (db.pathname !== '/bastion')
    throw new Error('Local Sentinel setup expects the inspected bastion database.');
  db.hostname = 'bastion-postgres-1';
  db.port = '5432';
  const worker: Record<string, string> = {
    ...values,
    NODE_ENV: 'development',
    DATABASE_URL: db.toString(),
    INTERNAL_API_URL: 'http://host.docker.internal:4000',
    SENTINEL_PARSER_URL: 'http://bastion-sentinel-parser-local:4200',
    SENTINEL_SANDBOX_CONFIRMED: 'true',
    S3_ENDPOINT: 'http://bastion-minio-1:9000',
    S3_REGION: process.env.S3_REGION ?? 'us-east-1',
    S3_ACCESS_KEY_ID: process.env.S3_ACCESS_KEY_ID ?? 'bastion',
    S3_SECRET_ACCESS_KEY,
    S3_FORCE_PATH_STYLE: 'true',
    SENTINEL_RETENTION_DAYS: process.env.SENTINEL_RETENTION_DAYS ?? '30',
  };
  for (const [name, value] of Object.entries(process.env))
    if (
      value &&
      (name.startsWith('SENTINEL_DEVELOPER_') ||
        name.startsWith('SENTINEL_PROFESSIONAL_') ||
        name.startsWith('SENTINEL_ENTERPRISE_') ||
        name.startsWith('SENTINEL_MAX_') ||
        name === 'SENTINEL_TIMEOUT_MS' ||
        (values.SENTINEL_AI_ENABLED === 'true' &&
          (name.startsWith('SENTINEL_AI_') || name === 'GEMINI_API_KEY')))
    )
      worker[name] = value;
  await mkdir(resolve(root, '.bastion'), { recursive: true });
  await writeFile(
    resolve(root, '.bastion/sentinel-worker.env'),
    Object.entries(worker)
      .map(([k, v]) => `${k}=${v}`)
      .join('\n') + '\n',
    { mode: 0o600 },
  );
  await writeFile(
    resolve(root, '.bastion/sentinel-parser.env'),
    `SENTINEL_PARSER_TOKEN=${values.SENTINEL_PARSER_TOKEN}\n`,
    { mode: 0o600 },
  );
  console.log(
    'Generated private local Sentinel configuration. No secrets printed. Existing Protect configuration retained.',
  );
}
main().catch((error) => {
  console.error(error instanceof Error ? error.message : 'configuration_failed');
  process.exitCode = 1;
});
