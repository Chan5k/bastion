import { afterEach, describe, expect, it, vi } from 'vitest';

const BASE = { ...process.env };
afterEach(() => {
  process.env = { ...BASE };
  vi.restoreAllMocks();
  vi.resetModules();
});

async function run(overrides: Record<string, string | undefined>) {
  process.env = { ...BASE, ...overrides } as NodeJS.ProcessEnv;
  const exit = vi.spyOn(process, 'exit').mockImplementation((() => { throw new Error('exit'); }) as never);
  vi.spyOn(console, 'error').mockImplementation(() => {});
  const { loadEnv } = await import('./env.js');
  return { loadEnv, exit };
}

describe('production env guard', () => {
  it('exits when secrets are the built-in dev defaults', async () => {
    const { loadEnv, exit } = await run({
      NODE_ENV: 'production',
      SESSION_SECRET: undefined,
      DATA_ENCRYPTION_KEY: undefined,
      WORKER_API_TOKEN: undefined,
      CORS_ORIGINS: 'https://app.example.com',
    });
    expect(() => loadEnv()).toThrow('exit');
    expect(exit).toHaveBeenCalledWith(1);
  });

  it('rejects insecure http CORS origins in production', async () => {
    const { loadEnv, exit } = await run({
      NODE_ENV: 'production',
      SESSION_SECRET: 'x'.repeat(40),
      DATA_ENCRYPTION_KEY: Buffer.alloc(32, 5).toString('base64'),
      WORKER_API_TOKEN: 'y'.repeat(30),
      CORS_ORIGINS: 'http://localhost:3000',
    });
    expect(() => loadEnv()).toThrow('exit');
    expect(exit).toHaveBeenCalled();
  });

  it('accepts strong production configuration', async () => {
    const { loadEnv } = await run({
      NODE_ENV: 'production',
      SESSION_SECRET: 'x'.repeat(40),
      DATA_ENCRYPTION_KEY: Buffer.alloc(32, 5).toString('base64'),
      WORKER_API_TOKEN: 'y'.repeat(30),
      CORS_ORIGINS: 'https://app.example.com',
    });
    const env = loadEnv();
    expect(env.NODE_ENV).toBe('production');
  });

  it('allows dev defaults outside production', async () => {
    const { loadEnv } = await run({ NODE_ENV: 'development', SESSION_SECRET: undefined });
    expect(loadEnv().NODE_ENV).toBe('development');
  });
});
