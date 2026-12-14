import { z } from 'zod';
import { fileURLToPath } from 'node:url';

export function sentinelConfig(env: NodeJS.ProcessEnv = process.env) {
  const config = z
    .object({
      enabled: z.boolean(),
      apiRpm: z.number().int().min(10).max(1000),
      maxInputBytes: z
        .number()
        .int()
        .positive()
        .max(256 * 1024 ** 2),
      maxEntries: z.number().int().positive().max(50000),
      maxEntryBytes: z
        .number()
        .int()
        .positive()
        .max(64 * 1024 ** 2),
      maxExpandedBytes: z
        .number()
        .int()
        .positive()
        .max(1024 ** 3),
      maxRatio: z.number().positive().max(1000),
      maxDepth: z.number().int().min(0).max(5),
      timeoutMs: z.number().int().min(1000).max(900000),
      retentionDays: z.number().int().min(1).max(365),
      encryptionKey: z.string(),
      aiEnabled: z.boolean(),
      aiProvider: z.literal('gemini'),
      aiAccount: z.string().regex(/^[\w.-]{1,120}$/),
      aiModel: z.string().regex(/^[\w.-]+$/),
      aiRpm: z.number().int().positive(),
      aiDaily: z.number().int().positive(),
      aiConcurrent: z.number().int().min(1).max(10),
      aiTokensPerMinute: z.number().int().positive(),
      aiMaxContext: z.number().int().min(1000).max(64000),
      aiPaidTerms: z.boolean(),
      aiPublicTestOnly: z.boolean(),
      geminiKey: z.string(),
      toolHome: z.string(),
    })
    .parse({
      enabled: env.SENTINEL_ENABLED === 'true',
      apiRpm: Number(env.SENTINEL_API_REQUESTS_PER_MINUTE ?? 120),
      maxInputBytes: Number(env.SENTINEL_MAX_INPUT_BYTES ?? 32 * 1024 ** 2),
      maxEntries: Number(env.SENTINEL_MAX_ENTRIES ?? 20000),
      maxEntryBytes: Number(env.SENTINEL_MAX_ENTRY_BYTES ?? 16 * 1024 ** 2),
      maxExpandedBytes: Number(env.SENTINEL_MAX_EXPANDED_BYTES ?? 256 * 1024 ** 2),
      maxRatio: Number(env.SENTINEL_MAX_COMPRESSION_RATIO ?? 200),
      maxDepth: Number(env.SENTINEL_MAX_NESTED_DEPTH ?? 3),
      timeoutMs: Number(env.SENTINEL_TIMEOUT_MS ?? 120000),
      retentionDays: Number(env.SENTINEL_RETENTION_DAYS ?? 30),
      encryptionKey: env.SENTINEL_ARTIFACT_ENCRYPTION_KEY ?? env.DATA_ENCRYPTION_KEY ?? '',
      aiEnabled: env.SENTINEL_AI_ENABLED === 'true',
      aiProvider: env.SENTINEL_AI_PROVIDER ?? 'gemini',
      aiAccount: env.SENTINEL_AI_ACCOUNT_ID ?? 'gemini-default',
      // Verified against official model documentation on 2026-10-15; deployments can override.
      aiModel: env.SENTINEL_AI_MODEL ?? 'gemini-3.8-flash',
      aiRpm: Number(env.SENTINEL_AI_REQUESTS_PER_MINUTE ?? 5),
      aiDaily: Number(env.SENTINEL_AI_REQUESTS_PER_DAY ?? 20),
      aiConcurrent: Number(env.SENTINEL_AI_MAX_CONCURRENT_REQUESTS ?? 1),
      aiTokensPerMinute: Number(env.SENTINEL_AI_TOKENS_PER_MINUTE ?? 16000),
      aiMaxContext: Number(env.SENTINEL_AI_MAX_CONTEXT_CHARS ?? 24000),
      aiPaidTerms: env.SENTINEL_AI_PAID_PROCESSING_APPROVED === 'true',
      aiPublicTestOnly: env.SENTINEL_AI_PUBLIC_TEST_ONLY === 'true',
      geminiKey: env.GEMINI_API_KEY ?? '',
      toolHome:
        env.SENTINEL_TOOL_HOME ??
        fileURLToPath(new URL('../../../tools/sentinel-analyzer/', import.meta.url)),
    });
  if (config.enabled && Buffer.from(config.encryptionKey, 'base64').length !== 32)
    throw new Error('Sentinel requires a 32-byte base64 artifact encryption key.');
  if (config.aiPublicTestOnly && env.NODE_ENV === 'production')
    throw new Error('Public/test-only Gemini mode is restricted to local development.');
  if (config.aiEnabled && (!config.geminiKey || (!config.aiPaidTerms && !config.aiPublicTestOnly)))
    throw new Error(
      'AI requires a server key and approved paid terms or local public/test-only mode.',
    );
  return config;
}
