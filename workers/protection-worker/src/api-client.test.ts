import { describe, it, expect, vi, beforeEach } from 'vitest';
import { request } from 'undici';
import { ApiClient } from './api-client.js';

vi.mock('undici', () => ({ request: vi.fn() }));
const mockRequest = vi.mocked(request);

function res(statusCode: number, json: unknown = { ok: true }, text = '') {
  return {
    statusCode,
    body: { json: async () => json, text: async () => text },
  } as unknown as Awaited<ReturnType<typeof request>>;
}

describe('ApiClient.complete resilience', () => {
  beforeEach(() => mockRequest.mockReset());

  it('drops the security report when the full payload is rejected as too large', async () => {
    const bodies: string[] = [];
    mockRequest.mockImplementation(async (_url, opts) => {
      if (String(_url).endsWith('/internal/builds/claim')) {
        return res(200, { build: { id: 'b1' }, input: {}, leaseToken: '11111111-1111-4111-8111-111111111111' });
      }
      const body = String((opts as { body?: string } | undefined)?.body ?? '');
      bodies.push(body);
      // Reject any payload that still carries a non-null securityReport.
      if (/"securityReport":\{/.test(body)) {
        return res(500, {}, 'Request body is too large');
      }
      return res(200, { ok: true });
    });

    const api = new ApiClient('http://api', 'tok');
    await api.claim('test-worker');
    await expect(
      api.complete('b1', { status: 'succeeded', report: { a: 1 }, securityReport: { big: 'x'.repeat(50) } }),
    ).resolves.toEqual({ ok: true });

    // First attempt full (rejected), second attempt shrank securityReport to null (accepted).
    expect(bodies.length).toBe(2);
    expect(bodies[0]).toMatch(/"securityReport":\{/);
    expect(bodies[1]).toMatch(/"securityReport":null/);
  });

  it('retries transient socket resets, then succeeds', async () => {
    let calls = 0;
    mockRequest.mockImplementation(async (url) => {
      if (String(url).endsWith('/internal/builds/claim')) {
        return res(200, { build: { id: 'b2' }, input: {}, leaseToken: '22222222-2222-4222-8222-222222222222' });
      }
      calls++;
      if (calls === 1) {
        const e = new Error('read ECONNRESET');
        (e as { code?: string }).code = 'ECONNRESET';
        throw e;
      }
      return res(200, { ok: true });
    });

    const api = new ApiClient('http://api', 'tok');
    await api.claim('test-worker');
    await expect(api.complete('b2', { status: 'succeeded' })).resolves.toEqual({ ok: true });
    expect(calls).toBe(2); // one reset, one success
  });

  it('propagates a non-size HTTP error (no infinite shrinking)', async () => {
    mockRequest.mockImplementation(async (url) =>
      String(url).endsWith('/internal/builds/claim')
        ? res(200, { build: { id: 'b3' }, input: {}, leaseToken: '33333333-3333-4333-8333-333333333333' })
        : res(404, {}, 'not found'),
    );
    const api = new ApiClient('http://api', 'tok');
    await api.claim('test-worker');
    await expect(api.complete('b3', { status: 'failed' })).rejects.toThrow(/404/);
  });
});
