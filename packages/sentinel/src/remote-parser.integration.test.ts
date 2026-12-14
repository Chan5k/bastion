import { it, expect } from 'vitest';
import { fixtureZip } from './test-zip.js';
import { remoteAnalyze, sentinelConfig } from './index.js';
const enabled = process.env.SENTINEL_PARSER_TEST === 'true';
it.skipIf(!enabled)(
  'real isolated container parses encrypted source and JAR requests without application credentials',
  async () => {
    const report = await remoteAnalyze(
      fixtureZip([
        {
          name: 'A.java',
          body: 'import java.security.MessageDigest; class A { void f() throws Exception { MessageDigest.getInstance("MD5"); } }',
        },
      ]),
      'source',
      sentinelConfig(),
      AbortSignal.timeout(30000),
    );
    expect(report.findings.map((f) => f.rule)).toContain('weak-crypto');
    expect(report.coverage.sourceFiles).toBe(1);
    expect(report.classIndex[0]?.name).toBe('A');
    const response = await fetch(new URL('/analyze', process.env.SENTINEL_PARSER_URL!), {
      method: 'POST',
      headers: { authorization: 'Bearer wrong-token' },
      body: 'untrusted',
      signal: AbortSignal.timeout(5000),
    });
    expect(response.status).toBe(401);
  },
  30000,
);
