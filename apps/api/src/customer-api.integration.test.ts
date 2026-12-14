import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CreateBucketCommand,
  DeleteBucketCommand,
  DeleteObjectCommand,
  ListObjectsV2Command,
  S3Client,
} from '@aws-sdk/client-s3';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { closePool, migrateUp, query } from '@bastion/database';
import { getSentinelStorage, storageConfigFromEnv } from '@bastion/storage';
import { sentinelConfig } from '@bastion/sentinel';
import { fixtureZip } from '../../../packages/sentinel/src/test-zip.js';
import { ApiClient } from '../../../workers/protection-worker/src/api-client.js';
import { processBuild } from '../../../workers/protection-worker/src/process-build.js';
import { processScan } from '../../../workers/sentinel-worker/src/process.js';

const isolatedDb = /\/bastion_sentinel_test_customer_api_[a-z0-9_]+(?:\?|$)/i.test(
  process.env.DATABASE_URL ?? '',
);
const enabled = process.env.BASTION_CUSTOMER_API_E2E === '1' && isolatedDb;
const root = fileURLToPath(new URL('../../../', import.meta.url));
const tool = (...path: string[]) => join(root, 'tools', ...path);
const prefix = '/api/v1';
const workerToken = 'customer-api-test-worker-token-0123456789';
const sentinelToken = 'customer-api-test-sentinel-token-0123456789';
const runId = randomUUID().slice(0, 12);
const scopes = [
  'project:read',
  'project:write',
  'project:delete',
  'build:read',
  'build:start',
  'license:read',
  'billing:read',
  'security:read',
  'sentinel:read',
  'sentinel:write',
  'sentinel:scan',
  'sentinel:delete',
];

describe.runIf(enabled)('Customer API with PostgreSQL, MinIO and real workers', () => {
  let app: FastifyInstance;
  let base: string;
  let workspace: string;
  let aCookie: string;
  let bKey: string;
  let aKey: string;
  let keyId: string;
  let aOrg: string;
  let jar: Buffer;
  let javaHome: string;
  let s3: S3Client;
  const buckets: string[] = [];

  const request = (
    method: 'GET' | 'POST' | 'PATCH' | 'DELETE' | 'PUT',
    path: string,
    auth: { key?: string; cookie?: string },
    payload?: object | Buffer,
    headers: Record<string, string> = {},
  ) =>
    app.inject({
      method,
      url: prefix + path,
      headers: {
        ...(auth.key ? { authorization: `Bearer ${auth.key}` } : {}),
        ...(auth.cookie ? { cookie: auth.cookie } : {}),
        ...headers,
      },
      payload,
    });

  async function issue(cookie: string, extra: object = {}) {
    const result = await request(
      'POST',
      '/api-keys',
      { cookie },
      {
        name: 'CI',
        description: 'E2E key',
        scopes,
        ...extra,
      },
    );
    expect(result.statusCode, result.body).toBe(201);
    return result.json();
  }

  beforeAll(async () => {
    vi.stubEnv('BASTION_DISABLE_RATE_LIMIT', '1');
    vi.stubEnv('LOG_LEVEL', 'silent');
    vi.stubEnv('S3_PUBLIC_ENDPOINT', '');
    vi.stubEnv('SENTINEL_ENABLED', 'true');
    vi.stubEnv('SENTINEL_PARSER_URL', '');
    vi.stubEnv('SENTINEL_AEGIS_RUNNER_URL', '');
    vi.stubEnv('SENTINEL_AI_ENABLED', 'false');
    vi.stubEnv('SENTINEL_AI_PUBLIC_TEST_ONLY', 'false');
    vi.stubEnv('SENTINEL_ARTIFACT_ENCRYPTION_KEY', Buffer.alloc(32, 31).toString('base64'));
    vi.stubEnv('SENTINEL_WORKER_API_TOKEN', sentinelToken);
    vi.stubEnv('WORKER_API_TOKEN', workerToken);
    vi.stubEnv('UPLOAD_MAX_BYTES', String(8 * 1024 ** 2));
    vi.stubEnv('DATA_ENCRYPTION_KEY', Buffer.alloc(32, 19).toString('base64'));
    const storage = storageConfigFromEnv();
    s3 = new S3Client({
      endpoint: storage.endpoint,
      forcePathStyle: storage.forcePathStyle,
      region: storage.region,
      credentials: { accessKeyId: storage.accessKeyId, secretAccessKey: storage.secretAccessKey },
    });
    for (const env of [
      'S3_BUCKET_UPLOADS',
      'S3_BUCKET_ARTIFACTS',
      'SENTINEL_BUCKET_INPUTS',
      'SENTINEL_BUCKET_REPORTS',
    ]) {
      const name = `bastion-v1-test-${buckets.length}-${runId}`;
      await s3.send(new CreateBucketCommand({ Bucket: name }));
      buckets.push(name);
      vi.stubEnv(env, name);
    }
    await migrateUp();
    workspace = await mkdtemp(join(tmpdir(), 'bastion-api-e2e-'));
    const javaInfo = spawnSync('java', ['-XshowSettings:properties', '-version'], {
      encoding: 'utf8',
    });
    javaHome =
      process.env.BASTION_TEST_JAVA_HOME ??
      javaInfo.stderr?.match(/java\.home = ([^\r\n]+)/)?.[1]?.trim() ??
      '';
    if (!javaHome) throw new Error('Set BASTION_TEST_JAVA_HOME to a JDK installation.');
    await writeFile(
      join(workspace, 'DigestFixture.java'),
      `
      import java.security.MessageDigest;
      public final class DigestFixture {
        public static void main(String[] args) throws Exception {
          System.out.println(MessageDigest.getInstance("MD5").getDigestLength());
        }
      }`,
    );
    execFileSync('javac', ['--release', '17', 'DigestFixture.java'], { cwd: workspace });
    jar = fixtureZip([
      {
        name: 'META-INF/MANIFEST.MF',
        body: 'Manifest-Version: 1.0\r\nMain-Class: DigestFixture\r\n\r\n',
      },
      { name: 'DigestFixture.class', body: await readFile(join(workspace, 'DigestFixture.class')) },
    ]);

    const { buildApp } = await import('./app.js');
    app = await buildApp();
    base = await app.listen({ host: '127.0.0.1', port: 0 });
    async function account(name: string) {
      const res = await app.inject({
        method: 'POST',
        url: '/auth/register',
        payload: {
          name,
          email: `${name}-${runId}@example.test`,
          password: 'local-test-password',
          organizationName: `${name}-${runId}`,
        },
      });
      expect(res.statusCode, res.body).toBe(201);
      return {
        cookie: res.headers['set-cookie']!.toString().split(';')[0]!,
        org: res.json().organizationId,
      };
    }
    const a = await account('customer-api-a');
    const b = await account('customer-api-b');
    aCookie = a.cookie;
    aOrg = a.org;
    await query("UPDATE organizations SET plan='enterprise' WHERE id=$1", [aOrg]);
    const aCred = await issue(aCookie);
    aKey = aCred.secret;
    keyId = aCred.apiKey.id;
    bKey = (await issue(b.cookie)).secret;
  }, 30_000);

  afterAll(async () => {
    await app?.close();
    await closePool();
    for (const bucket of buckets) {
      const found = await s3.send(new ListObjectsV2Command({ Bucket: bucket }));
      for (const { Key } of found.Contents ?? []) {
        await s3.send(new DeleteObjectCommand({ Bucket: bucket, Key }));
      }
      await s3.send(new DeleteBucketCommand({ Bucket: bucket }));
    }
    s3?.destroy();
    if (workspace) await rm(workspace, { force: true, recursive: true });
    vi.unstubAllEnvs();
  });

  async function upload(projectId: string, bytes: Buffer, filename = 'fixture.jar') {
    const created = await request(
      'POST',
      '/uploads',
      { key: aKey },
      { projectId, filename, sizeBytes: bytes.length },
    );
    expect(created.statusCode, created.body).toBe(201);
    const { upload, uploadId } = created.json();
    const response = await fetch(upload.url, {
      method: 'PUT',
      headers: { 'content-type': upload.contentType },
      body: new Uint8Array(bytes),
    });
    expect(response.status, await response.text()).toBe(200);
    const hash = createHash('sha256').update(bytes).digest('hex');
    return { upload, uploadId, hash };
  }

  it('protects a real JAR and scans its original bytes through the existing workers', async () => {
    expect((await request('GET', '/ready', {})).statusCode).toBe(200);
    const owner = { key: aKey };
    const tenantB = { key: bKey };
    const project = await request('POST', '/projects', owner, { name: 'Artifact processing' });
    expect(project.statusCode, project.body).toBe(201);
    const id = project.json().project.id;
    expect((await request('GET', `/projects/${id}`, tenantB)).statusCode).toBe(404);
    const badProfile = await request('POST', `/projects/${id}/profiles`, owner, {
      name: 'Bad config',
      config: { target: 'native' },
    });
    expect(badProfile.statusCode).toBe(422);
    const unsafeProfile = await request('POST', `/projects/${id}/profiles`, owner, {
      name: 'File directive',
      config: { target: 'jvm', keepRules: '-printmapping test.txt' },
    });
    expect(unsafeProfile.statusCode).toBe(422);
    const profile = await request('POST', `/projects/${id}/profiles`, owner, {
      name: 'JVM',
      config: { target: 'jvm', code: { stringEncryption: true } },
    });
    expect(profile.statusCode, profile.body).toBe(201);
    const { uploadId, hash, upload: signed } = await upload(id, jar);
    const wrongSize = await fetch(signed.url, {
      method: 'PUT',
      headers: { 'content-type': signed.contentType },
      body: new Uint8Array(jar.length + 1),
    });
    expect(wrongSize.ok).toBe(false);
    const assetStatus = await request('POST', `/uploads/${uploadId}/complete`, owner, {
      sha256: hash,
    });
    expect(assetStatus.statusCode, assetStatus.body).toBe(200);
    expect(
      (await request('POST', `/uploads/${uploadId}/complete`, owner, { sha256: hash })).statusCode,
    ).toBe(200);
    const overwrite = await fetch(signed.url, {
      method: 'PUT',
      headers: { 'content-type': signed.contentType },
      body: new Uint8Array(jar.length),
    });
    expect(overwrite.status).toBe(200);
    const original = await request('GET', `/uploads/${uploadId}/download`, owner);
    expect(original.statusCode).toBe(200);
    expect(Buffer.from(await (await fetch(original.json().url)).arrayBuffer())).toEqual(jar);
    expect((await request('GET', `/uploads/${uploadId}/download`, tenantB)).statusCode).toBe(404);

    const payload = { uploadId, protectionProfileId: profile.json().profile.id };
    const path = `/projects/${id}/builds`;
    const retry = { 'idempotency-key': randomUUID() };
    const queued = await Promise.all([
      request('POST', path, owner, payload, retry),
      request('POST', path, owner, payload, retry),
    ]);
    expect(
      queued.map((result) => result.statusCode).sort(),
      queued.map((r) => r.body).join('\n'),
    ).toEqual([200, 201]);
    const buildId = queued[0]!.json().build.id;
    expect(queued[1]!.json().build.id).toBe(buildId);
    expect(
      (await request('POST', path, owner, { ...payload, skipLoadTest: true }, retry)).statusCode,
    ).toBe(409);
    const worker = new ApiClient(base, workerToken);
    const claimed = await worker.claim('customer-api-e2e');
    expect(claimed.build?.id).toBe(buildId);
    expect((await worker.claim('another-worker')).build).toBeNull();
    const inProgress = await request('GET', `/builds/${buildId}`, owner);
    expect(inProgress.json().build).toMatchObject({ status: 'running' });
    expect(inProgress.json().build).not.toHaveProperty('lease_token');
    expect(inProgress.json().build).not.toHaveProperty('worker_id');
    const legacy = await app.inject({
      url: `/builds/${buildId}`,
      headers: { authorization: `Bearer ${aKey}` },
    });
    expect(legacy.json().build).not.toHaveProperty('lease_token');
    await processBuild(worker, claimed as Required<typeof claimed>, {
      workspaceRoot: join(workspace, 'workspaces'),
      toolchainEnv: {
        javaHome,
        r8Jar: tool('r8', 'r8.jar'),
        androidJar: tool('r8', 'android.jar'),
        stringProtectorHome: tool('string-protector'),
      },
    });
    const complete = await request('GET', `/builds/${buildId}`, owner);
    const logs = await request('GET', `/builds/${buildId}/logs`, owner);
    expect(complete.json().build.status, JSON.stringify(logs.json().logs?.at(-1))).toBe(
      'succeeded',
    );
    const report = await request('GET', `/builds/${buildId}/report`, owner);
    expect(report.json().report.metrics.stringsProtected, report.body).toBeGreaterThan(0);
    const artifact = (await request('GET', `/builds/${buildId}/artifacts`, owner))
      .json()
      .artifacts.find((entry: { kind: string }) => entry.kind === 'protected_jar');
    expect(artifact).toBeDefined();
    const download = await request(
      'GET',
      `/builds/${buildId}/artifacts/${artifact.id}/download`,
      owner,
    );
    expect(download.statusCode).toBe(200);
    const output = Buffer.from(await (await fetch(download.json().url)).arrayBuffer());
    expect(createHash('sha256').update(output).digest('hex')).toBe(artifact.sha256);
    expect((await request('GET', `/builds/${buildId}/report`, tenantB)).statusCode).toBe(404);
    expect((await request('GET', '/usage', owner)).json().usage.build_minutes).toBeGreaterThan(0);
    expect(
      (
        await query(
          "SELECT 1 FROM usage_records WHERE organization_id=$1 AND metric='build_minutes'",
          [aOrg],
        )
      ).rowCount,
    ).toBe(1);
    expect((await request('GET', '/credits/balance', owner)).statusCode).toBe(200);
    expect((await request('GET', '/credits/transactions', owner)).json().transactions).toEqual([]);
    expect((await request('GET', '/usage/history', owner)).json().usage).toHaveLength(1);
    const buildEvents = await request('GET', `/builds/${buildId}/events`, owner);
    expect(buildEvents.headers['content-type']).toContain('text/event-stream');
    expect(buildEvents.body).toContain('"status":"succeeded"');
    expect((await request('GET', `/builds/${buildId}/events`, tenantB)).statusCode).toBe(404);
    expect((await request('POST', `/builds/${buildId}/retry`, owner)).statusCode).toBe(409);

    const sentinel = await request('POST', '/sentinel/projects', owner, { name: 'Static VA' });
    expect(sentinel.statusCode, sentinel.body).toBe(201);
    const sentinelPath = `/sentinel/projects/${sentinel.json().project.id}/scans`;
    const scanHeaders = { 'idempotency-key': randomUUID(), 'x-sentinel-dependencies': 'false' };
    const scan = await request('POST', sentinelPath, owner, { uploadId }, scanHeaders);
    expect(scan.statusCode, scan.body).toBe(202);
    const scanId = scan.json().scanId;
    expect(
      (await request('POST', sentinelPath, owner, { uploadId }, scanHeaders)).json(),
    ).toMatchObject({ scanId, reused: true });
    expect(
      (
        await request(
          'POST',
          sentinelPath,
          owner,
          { uploadId },
          {
            ...scanHeaders,
            'x-sentinel-dependencies': 'true',
          },
        )
      ).statusCode,
    ).toBe(409);
    const workerApi = async (url: string, body: unknown) => {
      const response = await app.inject({
        method: 'POST',
        url,
        headers: { authorization: `Bearer ${sentinelToken}` },
        payload: body as object,
      });
      expect(response.statusCode, response.body).toBe(200);
      return response.json();
    };
    const { scan: claim } = await workerApi('/internal/sentinel/claim', {
      workerId: 'customer-api-e2e',
    });
    expect(claim.id).toBe(scanId);
    await processScan(claim, {
      api: workerApi,
      config: sentinelConfig(),
      storage: getSentinelStorage(),
      controller: new AbortController(),
    });
    const detail = await request('GET', `/sentinel/scans/${scanId}`, owner);
    expect(detail.json().scan.status, detail.body).toBe('succeeded');
    expect(detail.json().summary.coverage.classes).toBeGreaterThan(0);
    const findings = await request('GET', `/sentinel/scans/${scanId}/findings?limit=1`, owner);
    expect(findings.json().findings).toHaveLength(1);
    expect(findings.json().findings[0].evidence.length).toBeGreaterThan(0);
    const sarif = await request('GET', `/sentinel/scans/${scanId}/report?format=sarif`, owner);
    expect(sarif.json().version).toBe('2.1.0');
    expect((await request('GET', `/sentinel/scans/${scanId}/events`, owner)).body).toContain(
      '"status":"succeeded"',
    );
    expect((await request('GET', `/sentinel/scans/${scanId}/findings`, tenantB)).statusCode).toBe(
      404,
    );

    const inline = { uploadId, config: { target: 'jvm', code: { stringEncryption: true } } };
    expect((await request('POST', path, owner, { ...payload, ...inline })).statusCode).toBe(422);
    const missingTool = await request('POST', path, owner, inline);
    expect(missingTool.statusCode).toBe(201);
    expect(missingTool.json().build.profile_id).toBeNull();
    const missingId = missingTool.json().build.id;
    const missingClaim = await worker.claim('customer-api-missing-tool');
    expect(missingClaim.build?.id).toBe(missingId);
    await processBuild(worker, missingClaim as Required<typeof missingClaim>, {
      workspaceRoot: join(workspace, 'workspaces'),
      toolchainEnv: {},
    });
    const unavailable = (await request('GET', `/builds/${missingId}`, owner)).json();
    expect(unavailable.build).toMatchObject({
      status: 'failed',
      error_code: 'toolchain_unavailable',
    });
    expect(unavailable.artifacts).toEqual([]);
    expect((await request('POST', `/builds/${missingId}/retry`, tenantB)).statusCode).toBe(404);
    const retries = await Promise.all([
      request('POST', `/builds/${missingId}/retry`, owner),
      request('POST', `/builds/${missingId}/retry`, owner),
    ]);
    expect(retries.map(({ statusCode }) => statusCode).sort()).toEqual([200, 201]);
    const retried = retries[0]!.json().build;
    expect(retried).toMatchObject({
      retry_of: missingId,
      config_snapshot: unavailable.build.config_snapshot,
    });
    expect(retries[1]!.json().build.id).toBe(retried.id);
    expect((await request('POST', `/builds/${retried.id}/cancel`, owner)).statusCode).toBe(200);
  }, 90_000);

  it('rejects unsafe archives, oversized uploads and out-of-scope operations', async () => {
    const owner = { key: aKey };
    const project = await request('POST', '/projects', owner, { name: 'Untrusted inputs' });
    expect(project.statusCode, project.body).toBe(201);
    const projectId = project.json().project.id;
    for (const bytes of [
      Buffer.from('not-a-jar'),
      fixtureZip([{ name: '../escape.txt', body: 'safe fixture bytes' }]),
      fixtureZip([{ name: 'symbolic.txt', body: 'target', mode: 0o120777 }]),
      fixtureZip([{ name: 'compressed.txt', body: Buffer.alloc(2 * 1024 ** 2) }]),
    ]) {
      const { uploadId, hash } = await upload(projectId, bytes);
      const outcome = await request('POST', `/uploads/${uploadId}/complete`, owner, {
        sha256: hash,
      });
      expect(outcome.statusCode, outcome.body).toBe(422);
      expect((await request('GET', `/uploads/${uploadId}`, owner)).json().upload.status).toBe(
        'failed',
      );
    }
    expect(
      (
        await request('POST', '/uploads', owner, {
          projectId,
          filename: 'large.jar',
          sizeBytes: 9 * 1024 ** 2,
        })
      ).statusCode,
    ).toBe(422);
    expect(
      (
        await request('POST', '/uploads', owner, {
          projectId,
          filename: '../file.jar',
          sizeBytes: 9,
        })
      ).statusCode,
    ).toBe(422);
    const { secret } = await issue(aCookie, { projectId, scopes: ['project:read', 'build:read'] });
    const scoped = { key: secret };
    expect((await request('POST', '/projects', scoped, { name: 'Denied' })).statusCode).toBe(403);
    expect((await request('GET', '/sentinel/projects', scoped)).statusCode).toBe(403);
    expect((await request('GET', '/projects?offset=0', scoped)).json().projects).toHaveLength(1);
    expect(
      (await request('GET', `/builds?projectId=${randomUUID()}`, scoped)).json().builds,
    ).toEqual([]);
    expect(
      (await request('POST', '/api-keys', owner, { name: 'No chaining', scopes })).statusCode,
    ).toBe(403);
  });

  it('hashes, rotates and revokes credentials and rejects expiry', async () => {
    const manager = { cookie: aCookie };
    const list = await request('GET', '/api-keys', manager);
    expect(list.statusCode).toBe(200);
    expect(list.body).not.toContain(aKey);
    const {
      rows: [row],
    } = await query('SELECT key_hash,last_used_at FROM api_keys WHERE id=$1', [keyId]);
    expect(row.key_hash).toBe(createHash('sha256').update(aKey).digest('hex'));
    expect(row.last_used_at).toBeTruthy();
    expect(
      (
        await request('POST', '/api-keys', manager, {
          name: 'Invalid scope',
          scopes: ['apikey:write'],
        })
      ).statusCode,
    ).toBe(403);
    const expiring = await issue(aCookie, {
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    });
    await query("UPDATE api_keys SET expires_at=now()-interval '1 second' WHERE id=$1", [
      expiring.apiKey.id,
    ]);
    expect((await request('GET', '/projects', { key: expiring.secret })).statusCode).toBe(401);
    const rotation = await Promise.all([
      request('POST', `/api-keys/${keyId}/rotate`, manager),
      request('POST', `/api-keys/${keyId}/rotate`, manager),
    ]);
    expect(rotation.map(({ statusCode }) => statusCode).sort()).toEqual([201, 404]);
    const next = rotation.find(({ statusCode }) => statusCode === 201)!.json();
    expect((await request('GET', '/projects', { key: aKey })).statusCode).toBe(401);
    expect((await request('GET', '/projects', { key: next.secret })).statusCode).toBe(200);
    expect((await request('POST', `/api-keys/${next.apiKey.id}/revoke`, manager)).statusCode).toBe(
      200,
    );
    expect((await request('GET', '/projects', { key: next.secret })).statusCode).toBe(401);
    const { rows } = await query('SELECT action FROM audit_logs WHERE organization_id=$1', [aOrg]);
    expect(rows.map((entry) => entry.action)).toEqual(
      expect.arrayContaining(['apikey.created', 'apikey.rotated', 'apikey.revoked']),
    );
  });
});
