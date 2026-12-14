import { randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const template = readFileSync(new URL('../.env.example', import.meta.url), 'utf8');
const envFile = new URL('../.env', import.meta.url);
const databasePassword = randomBytes(24).toString('base64url');
const values = {
  SESSION_SECRET: randomBytes(48).toString('base64url'),
  DATA_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
  WORKER_API_TOKEN: randomBytes(32).toString('base64url'),
  S3_SECRET_ACCESS_KEY: randomBytes(32).toString('base64url'),
  BASTION_SEED_PASSWORD: randomBytes(24).toString('base64url'),
  BASTION_POSTGRES_PASSWORD: databasePassword,
  DATABASE_URL: `postgres://bastion:${databasePassword}@localhost:5432/bastion`,
  BASTION_LOCAL_COMPOSE_DATABASE_URL: `postgres://bastion:${databasePassword}@postgres:5432/bastion`,
};

let source = template;
for (const [name, value] of Object.entries(values)) {
  const setting = new RegExp(`^${name}=.*$`, 'm');
  if (!setting.test(source)) throw new Error(`Missing template field ${name}`);
  source = source.replace(setting, () => `${name}=${value}`);
}

try {
  writeFileSync(envFile, source, { flag: 'wx', mode: 0o600 });
  console.log('Created .env with unique local development credentials.');
} catch (error) {
  if (error.code !== 'EEXIST') throw error;
  console.log('Using the existing .env.');
}
