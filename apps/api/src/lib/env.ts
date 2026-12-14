import { z } from 'zod';

// Built-in development defaults. These are convenient locally but MUST never be
// used in production — see the production guard in `Env` below.
export const DEV_SESSION_SECRET = 'dev-session-secret-change-me!!';
export const DEV_DATA_ENCRYPTION_KEY = Buffer.alloc(32, 7).toString('base64');
export const DEV_WORKER_API_TOKEN = 'dev-worker-token';

/** Validated server configuration. Fails fast at boot on misconfiguration. */
const Env = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    API_PORT: z.coerce.number().default(4000),
    API_HOST: z.string().default('0.0.0.0'),
    API_TRUST_PROXY: z.string().trim().default(''),
    API_ANONYMOUS_RPM: z.coerce.number().int().positive().default(60),
    API_UPLOAD_VERIFY_CONCURRENCY: z.coerce.number().int().min(1).max(16).default(2),
    SESSION_SECRET: z.string().min(16).default(DEV_SESSION_SECRET),
    DATA_ENCRYPTION_KEY: z.string().min(10).default(DEV_DATA_ENCRYPTION_KEY),
    DATABASE_URL: z.string().default('postgres://bastion:bastion@localhost:5432/bastion'),
    CORS_ORIGINS: z.string().default('http://localhost:3000,http://localhost:3002'),
    WORKER_API_TOKEN: z.string().default(DEV_WORKER_API_TOKEN),
    UPLOAD_MAX_BYTES: z.coerce.number().int().positive().default(256 * 1024 ** 2),
    PRODUCT_NAME: z.string().default('Bastion'),
  })
  // In production, refuse to boot on any built-in dev secret or weak value. This
  // is the single most important guard: without it a missing env var silently
  // falls back to a publicly-known secret, allowing session forgery, decryption
  // of stored signing keys, or worker-API takeover.
  .superRefine((env, ctx) => {
    if (env.NODE_ENV !== 'production') return;
    const fail = (path: string, message: string) =>
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: [path], message });

    if (env.SESSION_SECRET === DEV_SESSION_SECRET || env.SESSION_SECRET.length < 32) {
      fail('SESSION_SECRET', 'must be set to a unique random value of at least 32 characters in production.');
    }
    if (env.WORKER_API_TOKEN === DEV_WORKER_API_TOKEN || env.WORKER_API_TOKEN.length < 24) {
      fail('WORKER_API_TOKEN', 'must be set to a unique random value of at least 24 characters in production.');
    }
    if (env.DATA_ENCRYPTION_KEY === DEV_DATA_ENCRYPTION_KEY) {
      fail('DATA_ENCRYPTION_KEY', 'must be set to a unique value in production (the built-in dev key is not allowed).');
    } else {
      const decoded = Buffer.from(env.DATA_ENCRYPTION_KEY, 'base64');
      if (decoded.length !== 32) {
        fail('DATA_ENCRYPTION_KEY', 'must decode from base64 to exactly 32 bytes.');
      }
    }
    if (env.CORS_ORIGINS.split(',').some((value) => {
      const origin = value.trim();
      const url = URL.canParse(origin) ? new URL(origin) : undefined;
      return url?.protocol !== 'https:' || url.origin !== origin;
    })) {
      fail('CORS_ORIGINS', 'must contain explicit HTTPS origins in production.');
    }
    if (env.UPLOAD_MAX_BYTES > 512 * 1024 ** 2) {
      fail('UPLOAD_MAX_BYTES', 'must not exceed 512 MiB in production because upload analysis is memory-bounded.');
    }
  });

export type ServerEnv = z.infer<typeof Env>;

export function loadEnv(): ServerEnv {
  const parsed = Env.safeParse(process.env);
  if (!parsed.success) {
    console.error('Invalid environment:', parsed.error.flatten().fieldErrors);
    process.exit(1);
  }
  return parsed.data;
}
