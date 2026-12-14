import { createHash, randomUUID } from 'node:crypto';
import { encryptArtifact, decryptArtifact } from './crypto.js';
import { Report } from './model.js';
import { ScanInputError } from './archive.js';
import type { sentinelConfig } from './config.js';

/** Dedicated internal service transport: encrypted payloads, fixed deployment URL, no uploaded URL destinations. */
export async function remoteAnalyze(
  input: Buffer,
  kind: 'source' | 'jar' | 'minecraft',
  config: ReturnType<typeof sentinelConfig>,
  signal: AbortSignal,
) {
  const destination = new URL(process.env.SENTINEL_PARSER_URL ?? '');
  if (
    !['http:', 'https:'].includes(destination.protocol) ||
    destination.username ||
    destination.password
  )
    throw new ScanInputError('invalid_parser_configuration');
  const token = process.env.SENTINEL_PARSER_TOKEN ?? '';
  if (token.length < 32) throw new ScanInputError('parser_token_required');
  const key = createHash('sha256').update(token).digest('base64'),
    identity = randomUUID();
  const response = await fetch(new URL('/analyze', destination), {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/octet-stream',
      'x-sentinel-request': identity,
      'x-sentinel-kind': kind,
    },
    body: encryptArtifact(input, key, identity),
    signal,
  });
  if (!response.ok)
    throw new ScanInputError(response.status === 429 ? 'parser_busy' : 'isolated_parser_failed');
  if (!response.body) throw new ScanInputError('parser_empty_response');
  const reader = response.body.getReader(),
    chunks: Buffer[] = [];
  let total = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > 48 * 1024 ** 2) throw new ScanInputError('parser_response_limit');
      chunks.push(Buffer.from(value));
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const report = Report.parse(
    JSON.parse(decryptArtifact(Buffer.concat(chunks), key, identity).toString('utf8')),
  );
  if (report.sha256 !== createHash('sha256').update(input).digest('hex'))
    throw new ScanInputError('parser_digest_mismatch');
  return report;
}
