import { createServer } from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, expect, it } from 'vitest';
import { downloadTo } from './process-build.js';

const originalLimit = process.env.BUILD_MAX_INPUT_BYTES;
afterEach(() => {
  if (originalLimit === undefined) delete process.env.BUILD_MAX_INPUT_BYTES;
  else process.env.BUILD_MAX_INPUT_BYTES = originalLimit;
});

it('rejects HTTP failures and oversized inputs without crashing on an abort event', async () => {
  const server = createServer((req, res) => {
    if (req.url === '/missing') {
      res.writeHead(404);
      res.end('object expired');
    } else {
      res.writeHead(200, { 'content-length': '2048' });
      res.end('x'.repeat(2048));
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Test server has no port');
  const temp = await mkdtemp(join(tmpdir(), 'bastion-download-test-'));
  try {
    await expect(
      downloadTo(`http://127.0.0.1:${address.port}/missing`, join(temp, 'missing')),
    ).rejects.toThrow('download failed: 404');
    process.env.BUILD_MAX_INPUT_BYTES = '128';
    await expect(
      downloadTo(`http://127.0.0.1:${address.port}/large`, join(temp, 'large')),
    ).rejects.toThrow('Build input exceeds the worker download limit.');
  } finally {
    await new Promise<void>((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
    await rm(temp, { recursive: true, force: true });
  }
});
