import { describe, expect, it } from 'vitest';
import { recoveryLocalHttpAllowed, recoveryTransportAllowed } from './recovery-transport.js';

describe('recovery transport policy', () => {
  it('requires explicit development configuration for loopback HTTP', () => {
    expect(recoveryLocalHttpAllowed({ NODE_ENV: 'production', BASTION_RECOVERY_ALLOW_LOCAL_HTTP: '1' })).toBe(false);
    expect(recoveryLocalHttpAllowed({ BASTION_RECOVERY_ALLOW_LOCAL_HTTP: '1' })).toBe(false);
    expect(recoveryLocalHttpAllowed({ NODE_ENV: 'development' })).toBe(false);
    expect(recoveryLocalHttpAllowed({ NODE_ENV: 'development', BASTION_RECOVERY_ALLOW_LOCAL_HTTP: '1' })).toBe(true);
    expect(recoveryTransportAllowed('http://localhost:4000')).toBe(false);
    expect(recoveryTransportAllowed('http://localhost:4000', true)).toBe(true);
    expect(recoveryTransportAllowed('http://127.0.0.1:4000', true)).toBe(true);
    expect(recoveryTransportAllowed('http://[::1]:4000', true)).toBe(true);
  });

  it('rejects URL confusion, non-loopback HTTP and non-HTTP protocols', () => {
    for (const url of ['http://localhost.evil:4000', 'http://localhost:4000@evil',
      'http://192.168.1.1', 'ftp://localhost', 'https://user:secret@example.com',
      'https://example.com/#fragment', 'not a URL']) {
      expect(recoveryTransportAllowed(url, true), url).toBe(false);
    }
    expect(recoveryTransportAllowed('https://api.example.com')).toBe(true);
  });
});
