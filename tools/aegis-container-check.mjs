/* global fetch, AbortSignal, console */
import { readFile, writeFile } from 'node:fs/promises';
import process from 'node:process';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const scan = await promisify(execFile)(
  process.execPath,
  ['--import', 'tsx', 'tools/aegis-scan.ts', 'source', '/input/source.zip', '/results/report.json'],
  { timeout: 40000 },
);
const report = JSON.parse(await readFile('/results/report.json', 'utf8'));
assert.ok(report.report.findings.some((f) => f.cwe === 'CWE-89'));
const status = await readFile('/proc/self/status', 'utf8');
const field = (name) => status.match(new RegExp('^' + name + ':\\s*(.*)$', 'm'))?.[1];
let readOnly = false,
  networkDenied = false;
try {
  await writeFile('/app/aegis-readonly-probe', 'probe');
} catch (e) {
  readOnly = ['EROFS', 'EACCES'].includes(e.code);
}
try {
  await fetch('https://example.com', { signal: AbortSignal.timeout(2000) });
} catch {
  networkDenied = true;
}
const result = {
  scan: JSON.parse(scan.stdout),
  uid: process.getuid(),
  noNewPrivs: field('NoNewPrivs'),
  capEff: field('CapEff'),
  seccomp: field('Seccomp'),
  readOnly,
  networkDenied,
  credentialFree: ![
    'DATABASE_URL',
    'GEMINI_API_KEY',
    'S3_SECRET_ACCESS_KEY',
    'WORKER_API_TOKEN',
    'SENTINEL_WORKER_API_TOKEN',
  ].some((k) => process.env[k]),
  cpuMax: (await readFile('/sys/fs/cgroup/cpu.max', 'utf8')).trim(),
  memoryMax: (await readFile('/sys/fs/cgroup/memory.max', 'utf8')).trim(),
  memoryPeak: (await readFile('/sys/fs/cgroup/memory.peak', 'utf8')).trim(),
};
assert.notEqual(result.uid, 0);
assert.equal(result.noNewPrivs, '1');
assert.equal(result.capEff, '0000000000000000');
assert.equal(result.seccomp, '2');
assert.ok(readOnly && networkDenied && result.credentialFree);
await writeFile('/results/isolation.json', JSON.stringify(result, null, 2));
console.log(JSON.stringify(result));
