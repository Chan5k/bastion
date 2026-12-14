import { loadDotEnv } from '@bastion/shared/load-env';
import { closePool, getPool } from './client.js';

loadDotEnv();

async function main() {
  const emails = (process.env.PLATFORM_OWNER_EMAILS ?? '')
    .split(',')
    .map((email) => email.trim().toLowerCase())
    .filter(Boolean);
  if (emails.length === 0) {
    throw new Error('PLATFORM_OWNER_EMAILS must contain at least one existing account email.');
  }

  const client = await getPool().connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query<{ email: string }>(
      `UPDATE users SET is_platform_admin=true, platform_role='owner'
        WHERE lower(email::text)=ANY($1::text[]) RETURNING email::text`,
      [emails],
    );
    const found = new Set(rows.map((row) => row.email.toLowerCase()));
    const missing = emails.filter((email) => !found.has(email));
    if (missing.length > 0) {
      throw new Error(`No registered user exists for: ${missing.join(', ')}`);
    }
    await client.query('COMMIT');
    console.log(`[bootstrap] promoted ${rows.length} platform owner account(s).`);
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

main()
  .catch((err) => {
    console.error(err);
    process.exitCode = 1;
  })
  .finally(() => closePool());
