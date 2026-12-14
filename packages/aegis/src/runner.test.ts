import { describe, it, expect } from 'vitest';
import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { encryptArtifact, type SentinelReport } from '@bastion/sentinel';
import { createRunnerServer, remoteAegisAnalyze, DockerRunner } from './index.js';
import { fixtureZip } from '../../sentinel/src/test-zip.js';
const token = 'aegis-test-token-'.repeat(4);
const report = (bytes: Buffer): SentinelReport => ({
  schemaVersion: '1.0',
  toolVersion: 'test',
  sha256: createHash('sha256').update(bytes).digest('hex'),
  inputKind: 'jar',
  formats: [],
  coverage: { entries: 0, sourceFiles: 0, classes: 0, methods: 0, failedFiles: 0 },
  stages: [],
  findings: [],
  dependencies: [],
  methods: [],
  classIndex: [],
  limitations: [],
  ai: { status: 'disabled', investigations: [] },
});
describe('tenant-bound hosted runner', () => {
  it('binds encrypted requests and results to tenant, scan and request and rejects substitution and replay', async () => {
    let calls = 0;
    const server = createRunnerServer(
      {
        run: async (bytes, kind, identity) => {
          calls++;
          expect(identity.tenantId).toBe(tenant);
          return report(bytes);
        },
      },
      token,
    );
    const tenant = randomUUID(),
      scan = randomUUID();
    await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('test_server');
    const url = `http://127.0.0.1:${address.port}`;
    try {
      const bytes = Buffer.from('tenant-private-input');
      expect(
        (
          await remoteAegisAnalyze(
            bytes,
            'jar',
            { tenantId: tenant, scanId: scan },
            AbortSignal.timeout(5000),
            { url, token },
          )
        ).sha256,
      ).toBe(report(bytes).sha256);
      expect(calls).toBe(1);
      const request = randomUUID(),
        key = createHash('sha256').update(token).digest('base64'),
        aad = [tenant, scan, request].join('/');
      const body = encryptArtifact(bytes, key, aad),
        headers = {
          authorization: 'Bearer ' + token,
          'x-aegis-tenant': tenant,
          'x-aegis-scan': scan,
          'x-aegis-request': request,
          'x-aegis-kind': 'jar',
        };
      const substitution = await fetch(url + '/analyze', {
        method: 'POST',
        headers: { ...headers, 'x-aegis-tenant': randomUUID() },
        body,
      });
      expect(substitution.status).toBe(422);
      expect(calls).toBe(1);
      await substitution.arrayBuffer();
      const valid = await fetch(url + '/analyze', { method: 'POST', headers, body });
      expect(valid.status).toBe(200);
      await valid.arrayBuffer();
      expect(calls).toBe(2);
      const replay = await fetch(url + '/analyze', { method: 'POST', headers, body });
      expect(replay.status).toBe(409);
      await replay.arrayBuffer();
      expect(calls).toBe(2);
      const denied = await fetch(url + '/analyze', {
        method: 'POST',
        headers: { ...headers, authorization: 'Bearer wrong' },
        body,
      });
      expect(denied.status).toBe(401);
      await denied.arrayBuffer();
    } finally {
      await new Promise<void>((done) => server.close(() => done()));
    }
  });
  it('fails closed on wrong artifact digests and unsupported job identities', async () => {
    const server = createRunnerServer({ run: async () => report(Buffer.from('other')) }, token);
    await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('test_server');
    const url = `http://127.0.0.1:${address.port}`;
    try {
      await expect(
        remoteAegisAnalyze(
          Buffer.from('input'),
          'jar',
          { tenantId: randomUUID(), scanId: randomUUID() },
          AbortSignal.timeout(5000),
          { url, token },
        ),
      ).rejects.toThrow('aegis_runner_failed');
    } finally {
      await new Promise<void>((done) => server.close(() => done()));
    }
    expect(() => new DockerRunner({ root: 'test', image: 'untrusted;image' })).toThrow();
    expect(
      () => new DockerRunner({ root: 'test', image: 'mutable:tag', production: true }),
    ).toThrow();
  });
  it.skipIf(process.env.AEGIS_DOCKER_TEST !== 'true')(
    'runs each scan in a fresh restricted container and removes the container and artifact workspace',
    async () => {
      const root = await mkdtemp(join(tmpdir(), 'aegis-runner-test-'));
      try {
        const driver = new DockerRunner({
          root,
          image: 'bastion-aegis-research:local',
          deadlineMs: 90000,
        });
        const bytes = fixtureZip([
          {
            name: 'Fixture.java',
            body: 'import java.sql.*;class Fixture { void run(Statement s)throws Exception{String x=System.getenv("INPUT");if(x!=null)s.executeQuery(x);}}',
          },
        ]);
        const result = await driver.run(bytes, 'source', {
          tenantId: randomUUID(),
          scanId: randomUUID(),
          requestId: randomUUID(),
        });
        expect(result.aegis?.findings.some((f) => f.cwe === 'CWE-89')).toBe(true);
        expect(result.findings.some((f) => f.cwe === 'CWE-89')).toBe(true);
        expect(result.aegis?.constraintChecks?.[0]?.state).toBe('sat');
        expect(await readdir(root)).toEqual([]);
        expect(
          (
            await promisify(execFile)(
              'docker',
              [
                'ps',
                '-a',
                '--filter',
                'label=bastion.aegis.executor=' + driver.namespace,
                '--format',
                '{{.ID}}',
              ],
              { windowsHide: true },
            )
          ).stdout.trim(),
        ).toBe('');
        expect(await driver.recover()).toEqual({ containers: 0, workspaces: 0 });
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    },
    120000,
  );
  it.skipIf(process.env.AEGIS_DOCKER_TEST !== 'true')(
    'cancels scans and recovers only expired containers bearing this executor identity',
    async () => {
      const root = await mkdtemp(join(tmpdir(), 'aegis-recovery-test-')),
        docker = promisify(execFile),
        owned: string[] = [],
        other: string[] = [];
      try {
        const driver = new DockerRunner({
          root,
          image: 'bastion-aegis-research:local',
          deadlineMs: 90000,
        });
        for (const [namespace, list] of [
          [driver.namespace, owned],
          ['unrelated-executor', other],
        ] as const) {
          const created = await docker(
            'docker',
            [
              'create',
              '--label',
              'bastion.aegis.executor=' + namespace,
              'bastion-aegis-research:local',
            ],
            { windowsHide: true },
          );
          list.push(created.stdout.trim());
        }
        expect(await driver.recover(Date.now() + 150000)).toEqual({ containers: 1, workspaces: 0 });
        expect(
          (await docker('docker', ['inspect', other[0]!], { windowsHide: true })).stdout,
        ).toContain(other[0]!);
        const controller = new AbortController(),
          pending = driver.run(
            fixtureZip([{ name: 'Fixture.java', body: 'class Fixture {}' }]),
            'source',
            { tenantId: randomUUID(), scanId: randomUUID(), requestId: randomUUID() },
            controller.signal,
          );
        const timer = setTimeout(() => controller.abort(), 250);
        try {
          await pending.catch((e) => expect(e.message).toMatch(/cancel|cleanup/));
        } finally {
          clearTimeout(timer);
        }
        expect(await readdir(root)).toEqual([]);
        expect(
          (
            await docker(
              'docker',
              [
                'ps',
                '-a',
                '--filter',
                'label=bastion.aegis.executor=' + driver.namespace,
                '--format',
                '{{.ID}}',
              ],
              { windowsHide: true },
            )
          ).stdout.trim(),
        ).toBe('');
      } finally {
        for (const id of [...owned, ...other])
          await docker('docker', ['rm', '--force', id], { windowsHide: true }).catch(() => {});
        await rm(root, { recursive: true, force: true });
      }
    },
    120000,
  );
});
