import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fixtureZip } from '../packages/sentinel/src/test-zip.js';

const origin = new URL(process.env.BASTION_SMOKE_API_URL ?? 'https://localhost:8447');
assert.equal(origin.protocol, 'https:');
const email = process.env.BASTION_SMOKE_EMAIL;
const password = process.env.BASTION_SMOKE_PASSWORD;
assert.equal(Boolean(email), Boolean(password), 'Supply both preview login fields.');
assert(
  ['localhost', '127.0.0.1'].includes(origin.hostname) || (email && password),
  'Supply a preprovisioned login for an isolated remote preview.',
);

const versioned = '/api/v1';
const tag = randomUUID();

function request(path: string, init: RequestInit = {}) {
  return fetch(new URL(path, origin), { ...init, signal: AbortSignal.timeout(40_000) });
}

async function check(response: Response, status: number) {
  if (response.status !== status) {
    const data = await response.json().catch(() => ({}));
    throw new Error(
      `Expected HTTP ${status}, received ${response.status} (${data.error?.code ?? 'no code'}).`,
    );
  }
  return response;
}

async function post(path: string, payload: unknown, headers: Record<string, string> = {}) {
  return request(path, {
    method: 'POST',
    headers: { ...headers, 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

async function terminal(path: string, key: Record<string, string>, resource: 'scan' | 'build') {
  for (let attempt = 0; attempt < 120; attempt++) {
    const body = await (await check(await request(path, { headers: key }), 200)).json();
    const state = body[resource];
    if (state.status === 'succeeded') return body;
    if (['partial', 'failed', 'cancelled'].includes(state.status)) {
      throw new Error(`${resource} ended as ${state.status} (${state.error_code ?? state.stage}).`);
    }
    await delay(1_000);
  }
  throw new Error(`Timed out waiting for ${resource}.`);
}

async function main() {
  const workspace = await mkdtemp(join(tmpdir(), 'bastion-ingress-smoke-'));
  try {
    await check(await request(versioned + '/ready'), 200);
    await check(await request('/internal/builds/claim', { method: 'POST' }), 404);
    await check(await request('/admin/users'), 404);
    const contract = await (await check(await request(versioned + '/openapi.json'), 200)).json();
    assert.equal(contract.openapi, '3.1.0');

    const account = email
      ? await check(await post('/auth/login', { email, password }), 200)
      : await check(
          await post('/auth/register', {
            email: `ingress-${tag}@example.test`,
            password: randomUUID(),
            name: 'Release rehearsal',
            organizationName: `Release rehearsal ${tag}`,
          }),
          201,
        );
    const cookie = account.headers.getSetCookie().find((value) => value.startsWith('session='));
    assert(cookie?.includes('Secure'));
    const session = { cookie: cookie!.split(';')[0]!, origin: origin.origin };
    if (email) {
      const loginPage = await check(await request('/login'), 200);
      assert.match(await loginPage.text(), /Bastion/i);
      await check(await request('/api/auth/me', { headers: session }), 200);
      await check(await request('/api/admin/users', { headers: session }), 404);
      await check(await post('/auth/register', {}), 404);
    }
    const keyResponse = await check(
      await post(
        versioned + '/api-keys',
        {
          name: 'Release rehearsal',
          scopes: [
            'project:read',
            'project:write',
            'build:start',
            'build:read',
            'license:read',
            'sentinel:read',
            'sentinel:write',
            'sentinel:scan',
          ],
        },
        session,
      ),
      201,
    );
    const key = { authorization: `Bearer ${(await keyResponse.json()).secret}` };
    if (email) {
      const assigned = await check(await request(versioned + '/licenses', { headers: key }), 200);
      assert(
        (await assigned.json()).licenses.some(
          (license: { name: string }) => license.name === 'Preview license',
        ),
      );
    }

    const project = await check(
      await post(versioned + '/projects', { name: `Release fixture ${tag.slice(0, 8)}` }, key),
      201,
    );
    const projectId = (await project.json()).project.id;
    const paperClasspath = process.env.BASTION_SMOKE_PAPER_CLASSPATH;
    const isPlugin = !!paperClasspath;
    const compileArgs = paperClasspath ? ['-cp', paperClasspath] : [];
    const main = isPlugin ? 'extends org.bukkit.plugin.java.JavaPlugin' : '';
    const entry = isPlugin
      ? 'public void onEnable() { getLogger().info("BASTION_RELEASE_FIXTURE_ENABLED " + size()); }'
      : 'public static void main(String[] args) { System.out.println(size()); }';
    await writeFile(
      join(workspace, 'ReleaseFixture.java'),
      `
    import java.security.MessageDigest;
    public final class ReleaseFixture ${main} {
      ${entry}
      private static int size() {
        try { return MessageDigest.getInstance("MD5").getDigestLength(); }
        catch (Exception error) { throw new IllegalStateException(error); }
      }
    }
  `,
    );
    execFileSync('javac', ['--release', '17', ...compileArgs, 'ReleaseFixture.java'], {
      cwd: workspace,
    });
    const original = fixtureZip([
      {
        name: 'ReleaseFixture.class',
        body: await readFile(join(workspace, 'ReleaseFixture.class')),
      },
      isPlugin
        ? {
            name: 'plugin.yml',
            body: 'name: BastionReleaseFixture\nversion: 1.0\nmain: ReleaseFixture\napi-version: "1.20"\n',
          }
        : {
            name: 'META-INF/MANIFEST.MF',
            body: 'Manifest-Version: 1.0\r\nMain-Class: ReleaseFixture\r\n\r\n',
          },
    ]);
    const allocated = await check(
      await post(
        versioned + '/uploads',
        {
          projectId,
          filename: 'release-fixture.jar',
          sizeBytes: original.length,
        },
        key,
      ),
      201,
    );
    const { uploadId, upload } = await allocated.json();
    assert.equal(new URL(upload.url).protocol, 'https:');
    await check(
      await fetch(upload.url, {
        method: 'PUT',
        headers: { 'content-type': upload.contentType },
        body: new Uint8Array(original),
        signal: AbortSignal.timeout(20_000),
      }),
      200,
    );
    await check(
      await post(
        versioned + `/uploads/${uploadId}/complete`,
        {
          sha256: createHash('sha256').update(original).digest('hex'),
        },
        key,
      ),
      200,
    );

    const build = await check(
      await post(
        versioned + `/projects/${projectId}/builds`,
        {
          uploadId,
          config: {
            target: isPlugin ? 'minecraft' : 'jvm',
            code: { stringEncryption: true },
            ...(isPlugin
              ? { minecraft: { platform: 'paper', minecraftVersion: '1.20', loadTest: false } }
              : {}),
          },
        },
        { ...key, 'idempotency-key': randomUUID() },
      ),
      201,
    );
    const buildPath = versioned + `/builds/${(await build.json()).build.id}`;
    const buildEvents = request(buildPath + '/events', { headers: key });
    const protectedBuild = await terminal(buildPath, key, 'build');
    const artifact = protectedBuild.artifacts.find(
      (item: { kind: string }) => item.kind === 'protected_jar',
    );
    assert(artifact, 'Protect worker did not publish a JAR.');
    const signed = await check(
      await request(buildPath + `/artifacts/${artifact.id}/download`, { headers: key }),
      200,
    );
    const { url } = await signed.json();
    const response = await check(await fetch(url, { signal: AbortSignal.timeout(20_000) }), 200);
    const protectedBytes = Buffer.from(await response.arrayBuffer());
    assert.equal(createHash('sha256').update(protectedBytes).digest('hex'), artifact.sha256);
    const unsigned = new URL(url);
    unsigned.search = '';
    await check(await fetch(unsigned, { signal: AbortSignal.timeout(20_000) }), 403);
    const eventText = await (await check(await buildEvents, 200)).text();
    assert.match(eventText, /event: status\ndata: /);
    const output = process.env.BASTION_SMOKE_OUTPUT;
    if (output) {
      await writeFile(join(output, 'release-original.jar'), original, { flag: 'wx' });
      await writeFile(join(output, 'release-protected.jar'), protectedBytes, { flag: 'wx' });
    }

    const sentinelProject = await check(
      await post(
        versioned + '/sentinel/projects',
        { name: `Release static scan ${tag.slice(0, 8)}` },
        key,
      ),
      201,
    );
    const scan = await check(
      await post(
        versioned + `/sentinel/projects/${(await sentinelProject.json()).project.id}/scans`,
        {
          uploadId,
        },
        { ...key, 'x-sentinel-dependencies': 'false' },
      ),
      202,
    );
    const scanPath = versioned + `/sentinel/scans/${(await scan.json()).scanId}`;
    const result = await terminal(scanPath, key, 'scan');
    assert(result.summary.coverage.classes > 0);
    const events = await check(await request(scanPath + '/events', { headers: key }), 200);
    assert.match(await events.text(), /"status":"succeeded"/);
    const report = await check(
      await request(scanPath + '/report?format=sarif', { headers: key }),
      200,
    );
    const sarif = await report.json();
    assert.equal(sarif.version, '2.1.0');
    assert(sarif.runs.some((run: { results: unknown[] }) => run.results.length > 0));
    console.log(
      'HTTPS ingress, private routes, signed storage, Protect worker, Sentinel parser, SARIF, and job streams passed.',
    );
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
}

void main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : 'Smoke test failed.');
  process.exitCode = 1;
});
