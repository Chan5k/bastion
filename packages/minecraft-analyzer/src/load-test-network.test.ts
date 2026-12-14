import { describe, it, expect, vi } from 'vitest';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Simulate a transient socket reset while provisioning the Paper server.
vi.mock('./server-provisioner.js', () => ({
  resolveServerRuntime: vi.fn(async () => {
    const e = new Error('read ECONNRESET');
    (e as { code?: string }).code = 'ECONNRESET';
    throw e;
  }),
}));

import { runServerLoadTest } from './load-test.js';

describe('runServerLoadTest network resilience', () => {
  it('degrades to a labelled skip (does not fail the build) when server provisioning resets', async () => {
    const res = await runServerLoadTest({
      workDir: join(tmpdir(), 'bastion-lt-net-test'),
      pluginJar: 'nonexistent-plugin.jar',
      pluginName: 'T',
      targetMinecraftVersion: '1.21',
      requiredJavaVersion: '21',
    });
    expect(res.status).toBe('skipped'); // NOT thrown, NOT failed
    expect(res.detail).toMatch(/ECONNRESET/);
    expect(res.detail).toMatch(/NOT verified/i);
  });
});
