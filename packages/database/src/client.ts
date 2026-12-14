import pg from 'pg';
import { loadDotEnv } from '@bastion/shared/load-env';

// The module that reads DATABASE_URL is the one that guarantees .env is loaded.
// Safe at import time: existing environment variables are never overridden, so
// Docker/CI values always win over the local file.
loadDotEnv();

const { Pool } = pg;

/**
 * Shared Postgres pool. A single pool per process; the API and worker each
 * create their own. All queries are parameterized ($1, $2…) — never string
 * interpolation — which is the first line of defense for tenant isolation.
 */
export type Sql = pg.Pool;

let pool: pg.Pool | null = null;

export function getPool(connectionString = process.env.DATABASE_URL): pg.Pool {
  if (!connectionString) throw new Error('DATABASE_URL is not set');
  if (!pool) {
    pool = new Pool({
      connectionString,
      max: Number(process.env.DATABASE_POOL_MAX ?? 10),
      connectionTimeoutMillis: 5_000,
      idleTimeoutMillis: 30_000,
    });
  }
  return pool;
}

// Default row type is permissive: callers pass an explicit generic when they
// want a typed row. This keeps route code terse while still allowing typing.
export async function query<T extends pg.QueryResultRow = any>(
  text: string,
  params: unknown[] = [],
): Promise<pg.QueryResult<T>> {
  return getPool().query<T>(text, params as any[]);
}

/** Run a function inside a transaction, rolling back on error. */
export async function withTransaction<T>(fn: (client: pg.PoolClient) => Promise<T>): Promise<T> {
  const client = await getPool().connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

export async function closePool(): Promise<void> {
  if (pool) {
    await pool.end();
    pool = null;
  }
}
