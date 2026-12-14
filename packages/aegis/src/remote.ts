import { createHash, randomUUID } from 'node:crypto';
import { encryptArtifact, decryptArtifact, Report } from '@bastion/sentinel';
export async function remoteAegisAnalyze(
  input: Buffer,
  kind: 'source' | 'jar' | 'minecraft',
  identity: { tenantId: string; scanId: string },
  signal: AbortSignal,
  settings: { url?: string; token?: string; fetcher?: typeof fetch } = {},
) {
  const destination = new URL(settings.url ?? process.env.SENTINEL_AEGIS_RUNNER_URL ?? ''),
    token = settings.token ?? process.env.SENTINEL_AEGIS_RUNNER_TOKEN ?? '';
  if (
    !['http:', 'https:'].includes(destination.protocol) ||
    destination.username ||
    destination.password ||
    destination.hash ||
    token.length < 32
  )
    throw new Error('invalid_aegis_runner_configuration');
  const requestId = randomUUID(),
    aad = [identity.tenantId, identity.scanId, requestId].join('/'),
    key = createHash('sha256').update(token).digest('base64');
  const response = await (settings.fetcher ?? fetch)(new URL('/analyze', destination), {
    method: 'POST',
    headers: {
      authorization: 'Bearer ' + token,
      'content-type': 'application/octet-stream',
      'x-aegis-tenant': identity.tenantId,
      'x-aegis-scan': identity.scanId,
      'x-aegis-request': requestId,
      'x-aegis-kind': kind,
    },
    body: encryptArtifact(input, key, aad),
    signal,
  });
  if (!response.ok || !response.body)
    throw new Error(response.status === 429 ? 'aegis_runner_busy' : 'aegis_runner_failed');
  const reader = response.body.getReader(),
    chunks: Buffer[] = [];
  let count = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      count += value.length;
      if (count > 48 * 1024 ** 2) throw new Error('aegis_response_budget');
      chunks.push(Buffer.from(value));
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const report = Report.parse(
      JSON.parse(decryptArtifact(Buffer.concat(chunks), key, aad).toString('utf8')),
    ),
    hash = createHash('sha256').update(input).digest('hex');
  if (report.sha256 !== hash || (report.aegis && report.aegis.provenance.artifactHash !== hash))
    throw new Error('aegis_runner_artifact_mismatch');
  return report;
}
