import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { getPool, closePool } from './client.js';

/**
 * Minimal, dependency-free forward-only migration runner. Each file in
 * migrations/ is applied once, tracked in schema_migrations. Idempotent.
 */
const here = dirname(fileURLToPath(import.meta.url));
const MIGRATIONS_DIR = join(here, 'migrations');

async function ensureTable() {
  await getPool().query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      name       TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )`);
}

export async function migrateUp(): Promise<string[]> {
  await ensureTable();
  const applied = new Set(
    (await getPool().query<{ name: string }>('SELECT name FROM schema_migrations')).rows.map(
      (r) => r.name,
    ),
  );
  const files = readdirSync(MIGRATIONS_DIR)
    .filter((f) => f.endsWith('.sql'))
    .sort();
  const ran: string[] = [];
  for (const file of files) {
    if (applied.has(file)) continue;
    const sql = readFileSync(join(MIGRATIONS_DIR, file), 'utf8');
    const client = await getPool().connect();
    try {
      await client.query('BEGIN');
      await client.query(sql);
      await client.query('INSERT INTO schema_migrations(name) VALUES ($1)', [file]);
      await client.query('COMMIT');
      ran.push(file);
      console.log(`[migrate] applied ${file}`);
    } catch (err) {
      await client.query('ROLLBACK');
      throw new Error(`migration ${file} failed: ${(err as Error).message}`, { cause: err });
    } finally {
      client.release();
    }
  }
  if (ran.length === 0) console.log('[migrate] nothing to apply');
  return ran;
}

async function main() {
  const cmd = process.argv[2] ?? 'up';
  if (cmd !== 'up') {
    console.error('Only "up" is supported (forward-only migrations).');
    process.exit(1);
  }
  try {
    await migrateUp();
  } finally {
    await closePool();
  }
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('migrate.ts')) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
